//! Live software card. Upstream tokens never cross the APDU pipe.
use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use codex_http_client::{HttpClient, HttpResponse, HttpClientFactory, OutboundProxyPolicy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{io::{self, BufRead, Write}, process::ExitCode, time::{Duration, Instant}};

use crate::{AuthRouteConfig, DEFAULT_ISSUER, create_raw_auth_client, oauth_client_id,
            request_error, request_user_code};

const MODEL_ENDPOINT: &str = "https://chatgpt.com/backend-api/codex/responses";
const CATALOG_ENDPOINT: &str = "https://chatgpt.com/backend-api/codex/models?client_version=0.170.0";
const MAX_BODY: usize = 1024 * 1024;
const CHUNK: usize = 1024;

#[derive(Deserialize)]
struct Grant {
    authorization_code: String,
    code_verifier: String,
}

#[derive(Deserialize)]
struct Tokens {
    access_token: String,
    refresh_token: String,
    id_token: String,
}

struct Card {
    route: AuthRouteConfig,
    client_id: String,
    pending: Option<crate::UserCodeResp>,
    poll_client: Option<HttpClient>,
    next_poll: Instant,
    tokens: Option<Tokens>,
    body: Vec<u8>,
    response: Option<HttpResponse>,
    buffered: Vec<u8>,
    session: String,
}

fn client(route: &AuthRouteConfig, endpoint: &str) -> Result<HttpClient, Value> {
    create_raw_auth_client(endpoint, route).map_err(|_| json!({"error":"http_client_setup"}))
}

fn failure(operation: &str) -> Value {
    json!({"error": operation})
}

fn account_id(token: &str) -> Option<String> {
    let segment = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(segment).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    claims["https://api.openai.com/auth"]["chatgpt_account_id"].as_str().map(str::to_owned)
}

impl Card {
    async fn dispatch(&mut self, ins: u8, value: Value) -> Result<Value, Value> {
        if ins != 0x10 && value["session"].as_str() != Some(&self.session) {
            return Err(failure("invalid_session"));
        }
        match ins {
            0x10 => {
                if self.pending.is_some() || self.tokens.is_some() {
                    return Err(failure("session_exists"));
                }
                let base = format!("{DEFAULT_ISSUER}/api/accounts");
                let http = client(&self.route, &format!("{base}/deviceauth/usercode"))?;
                let code = tokio::time::timeout(Duration::from_secs(20),
                    request_user_code(&http, &base, &self.client_id)).await
                    .map_err(|_| failure("device_timeout"))?
                    .map_err(|err| request_error(&err))?;
                if code.interval == 0 || code.device_auth_id.is_empty() || code.user_code.is_empty() {
                    return Err(failure("device_response_invalid"));
                }
                let reply = json!({"session": self.session, "state":"pending",
                                   "user_code": code.user_code, "interval": code.interval,
                                   "upstream_device_id_present": true});
                self.pending = Some(code);
                self.poll_client = Some(client(&self.route, &format!("{base}/deviceauth/token"))?);
                Ok(reply)
            }
            0x11 => self.poll().await,
            0x12 => Ok(json!({"state": if self.tokens.is_some() {"authorized"} else {"pending"},
                              "token_present": self.tokens.is_some()})),
            0x20 if self.tokens.is_some() => {
                self.body.clear();
                self.buffered.clear();
                self.response = None;
                Ok(json!({}))
            }
            0x21 => {
                let bytes = STANDARD.decode(value["chunk"].as_str().ok_or_else(|| failure("missing_chunk"))?)
                    .map_err(|_| failure("invalid_chunk"))?;
                if bytes.len() > CHUNK || self.body.len() + bytes.len() > MAX_BODY {
                    return Err(failure("request_limit"));
                }
                self.body.extend(bytes);
                Ok(json!({}))
            }
            0x22 => self.send_model().await,
            0x23 => {
                if self.buffered.is_empty() {
                    let response = self.response.as_mut().ok_or_else(|| failure("no_response"))?;
                    if let Some(bytes) = response.chunk().await.map_err(|_| failure("sse_read"))? {
                        self.buffered.extend_from_slice(&bytes);
                    }
                }
                let size = self.buffered.len().min(CHUNK);
                let bytes: Vec<_> = self.buffered.drain(..size).collect();
                Ok(json!({"chunk": STANDARD.encode(bytes)}))
            }
            0x24 => {
                self.response = None;
                self.buffered.clear();
                self.body.clear();
                Ok(json!({}))
            }
            0x25 => self.select_model().await,
            _ => Err(failure("unsupported_instruction")),
        }
    }

    async fn poll(&mut self) -> Result<Value, Value> {
        if self.tokens.is_some() {
            return Ok(json!({"state": "authorized", "access_token_present":true, "refresh_token_present":true}));
        }
        let code = self.pending.as_ref().ok_or_else(|| failure("no_pending_device"))?;
        if Instant::now() < self.next_poll {
            return Ok(json!({"state":"pending"}));
        }
        self.next_poll = Instant::now() + Duration::from_secs(code.interval);
        let endpoint = format!("{DEFAULT_ISSUER}/api/accounts/deviceauth/token");
        let poll_client = self.poll_client.as_ref().ok_or_else(|| failure("no_poll_client"))?;
        let response = poll_client.post(&endpoint).timeout(Duration::from_secs(20))
            .json(&json!({"device_auth_id": code.device_auth_id, "user_code": code.user_code}))
            .send().await;
        let Ok(response) = response else {
            return Ok(json!({"state":"pending", "error":"device_poll_transport_retry"}));
        };
        let status = response.status().as_u16();
        if matches!(status, 403 | 404) {
            let body: Value = response.json().await.unwrap_or(Value::Null);
            let code = body["error"].as_str().or_else(|| body["error"]["code"].as_str())
                .or_else(|| body["code"].as_str());
            let error = match code {
                Some("unsupported_country_region_territory") => "unsupported_country_region_territory",
                Some("access_denied") => "access_denied",
                Some("expired_token") => "expired_token",
                Some("authorization_pending") => "authorization_pending",
                _ => "unclassified_poll_status",
            };
            let result = json!({"state":"pending", "upstream_http":status, "error":error});
            return match error {
                "unsupported_country_region_territory" | "access_denied" | "expired_token" => Err(result),
                _ => Ok(result),
            };
        }
        if !response.status().is_success() {
            return Err(json!({"error":"device_poll_rejected", "upstream_http":status}));
        }
        let grant: Grant = response.json().await.map_err(|_| failure("device_grant_invalid"))?;
        self.pending = None;
        let endpoint = format!("{DEFAULT_ISSUER}/oauth/token");
        let redirect = format!("{DEFAULT_ISSUER}/deviceauth/callback");
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("code", &grant.authorization_code)
            .append_pair("code_verifier", &grant.code_verifier)
            .finish();
        let response = client(&self.route, &endpoint)?.post(&endpoint).timeout(Duration::from_secs(20))
            .header("Content-Type", "application/x-www-form-urlencoded").body(form)
            .send().await.map_err(|_| failure("token_exchange_transport"))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(json!({"error":"token_exchange_rejected", "upstream_http":status}));
        }
        let tokens: Tokens = response.json().await.map_err(|_| failure("token_response_invalid"))?;
        if tokens.access_token.is_empty() || tokens.refresh_token.is_empty() || tokens.id_token.is_empty() {
            return Err(failure("missing_token"));
        }
        self.tokens = Some(tokens);
        Ok(json!({"state":"authorized", "token_http":status, "access_token_present":true,
                  "refresh_token_present":true, "id_token_present":true}))
    }

    async fn send_model(&mut self) -> Result<Value, Value> {
        let tokens = self.tokens.as_ref().ok_or_else(|| failure("not_authorized"))?;
        let account = account_id(&tokens.id_token).or_else(|| account_id(&tokens.access_token))
            .ok_or_else(|| failure("account_id_missing"))?;
        let raw: Value = serde_json::from_slice(&self.body).map_err(|_| failure("invalid_request"))?;
        let model = raw["model"].as_str().ok_or_else(|| failure("model_missing"))?;
        let input: Vec<_> = raw["input"].as_array().into_iter().flatten()
            .filter(|item| item["type"] == "message" && item["role"] == "user")
            .filter_map(|item| {
                let content: Vec<_> = item["content"].as_array()?.iter()
                    .filter_map(|part| part["text"].as_str())
                    .map(|text| json!({"type":"input_text", "text":text}))
                    .collect();
                (!content.is_empty()).then(|| json!({"type":"message", "role":"user", "content":content}))
            }).collect();
        if input.is_empty() { return Err(failure("missing_user_message")); }
        let body = json!({
            "model": model, "instructions": "Follow the user's text-only instruction.",
            "input": input, "stream":true, "store":false, "include":[],
            "tools":[], "tool_choice":"auto", "parallel_tool_calls":false,
            "reasoning":null,
        });
        let response = client(&self.route, MODEL_ENDPOINT)?.post(MODEL_ENDPOINT)
            .timeout(Duration::from_secs(75)).bearer_auth(&tokens.access_token)
            .header("ChatGPT-Account-ID", account).header("originator", "codex_cli_rs")
            .header("Accept", "text/event-stream").json(&body)
            .send().await.map_err(|_| failure("model_transport"))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let body: Value = response.json().await.unwrap_or(Value::Null);
            let detail = body["detail"].as_str().or_else(|| body["error"]["message"].as_str())
                .unwrap_or_default().to_ascii_lowercase();
            let error = if detail.contains("model") && (detail.contains("support") || detail.contains("available")) {
                "model_not_supported"
            } else if detail.contains("instruction") || detail.contains("input") || detail.contains("parameter") {
                "model_payload_rejected"
            } else { "model_rejected" };
            return Err(json!({"error":error, "upstream_http":status}));
        }
        self.response = Some(response);
        Ok(json!({"upstream_http":status, "stream":true}))
    }

    async fn select_model(&self) -> Result<Value, Value> {
        let tokens = self.tokens.as_ref().ok_or_else(|| failure("not_authorized"))?;
        let account = account_id(&tokens.id_token).or_else(|| account_id(&tokens.access_token))
            .ok_or_else(|| failure("account_id_missing"))?;
        let response = client(&self.route, CATALOG_ENDPOINT)?.get(CATALOG_ENDPOINT)
            .timeout(Duration::from_secs(25)).bearer_auth(&tokens.access_token)
            .header("ChatGPT-Account-ID", account).header("originator", "codex_cli_rs")
            .header("Accept", "application/json").send().await
            .map_err(|_| failure("catalog_transport"))?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(json!({"error":"catalog_rejected", "upstream_http":status}));
        }
        let catalog: Value = response.json().await.map_err(|_| failure("catalog_invalid"))?;
        let model = catalog["models"].as_array().into_iter().flatten()
            .filter(|entry| entry["visibility"] == "list")
            .filter_map(|entry| {
                let name = entry["slug"].as_str()?;
                (!name.is_empty() && name.len() <= 128
                    && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
                    .then_some((entry["priority"].as_i64().unwrap_or(i64::MAX), name))
            })
            .min().map(|(_, name)| name).ok_or_else(|| failure("catalog_no_visible_model"))?;
        Ok(json!({"model":model, "upstream_http":status}))
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.trim().as_bytes();
    if bytes.len() % 2 != 0 { return None; }
    bytes.chunks_exact(2).map(|pair| {
        u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()
    }).collect()
}

fn decode_apdu(line: &str) -> Option<(u8, Value)> {
    let bytes = decode_hex(line)?;
    if bytes.len() < 7 || bytes[0] != 0x80 || bytes[2..5] != [0, 0, 0]
        || usize::from(u16::from_be_bytes([bytes[5], bytes[6]])) != bytes.len() - 7 {
        return None;
    }
    Some((bytes[1], serde_json::from_slice(&bytes[7..]).ok()?))
}

pub async fn run() -> ExitCode {
    let session = format!("se-live-{}", std::process::id());
    let mut card = Card {
        route: AuthRouteConfig::from_http_client_factory(HttpClientFactory::new(OutboundProxyPolicy::ReqwestDefault)),
        client_id: oauth_client_id(), pending: None, poll_client: None,
        next_poll: Instant::now(), tokens: None,
        body: Vec::new(), response: None, buffered: Vec::new(), session,
    };
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { return ExitCode::FAILURE; };
        let (data, status) = match decode_apdu(&line) {
            Some((ins, value)) => match card.dispatch(ins, value).await {
                Ok(data) => (data, "9000"),
                Err(data) => (data, "6985"),
            },
            None => (failure("invalid_apdu"), "6700"),
        };
        let hex: String = data.to_string().bytes().map(|byte| format!("{byte:02x}")).collect();
        if writeln!(io::stdout(), "{hex}{status}").is_err() || io::stdout().flush().is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
