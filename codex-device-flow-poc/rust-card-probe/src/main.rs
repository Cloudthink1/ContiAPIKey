use codex_http_client::{
    BuildRouteAwareHttpClientError, ClientRouteClass, HttpClient, HttpClientFactory, HttpError,
    OutboundProxyPolicy,
};
use http::StatusCode;
use outbound_proxy::AuthRouteConfig;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::process::ExitCode;
use std::time::Duration;

include!(concat!(env!("OUT_DIR"), "/codex_device_request.rs"));

mod live;

fn request_error(error: &io::Error) -> Value {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<HttpError>())
    {
        return json!({"verified": false, "error": "codex_http_transport"});
    }
    let status = if error.kind() == io::ErrorKind::NotFound {
        Some(404)
    } else {
        error.to_string()
            .strip_prefix("device code request failed with status ")
            .and_then(|status| status.split_whitespace().next())
            .and_then(|status| status.parse::<u16>().ok())
    };
    match status {
        Some(code) => json!({"verified": false, "error": "non_success_response", "http_status": code}),
        None => json!({"verified": false, "error": "invalid_device_response"}),
    }
}

async fn probe() -> Value {
    let auth_base = format!("{}/api/accounts", DEFAULT_ISSUER.trim_end_matches('/'));
    let endpoint = format!("{auth_base}/deviceauth/usercode");
    let route =
        AuthRouteConfig::from_http_client_factory(HttpClientFactory::new(OutboundProxyPolicy::ReqwestDefault));
    let client = match create_raw_auth_client(&endpoint, &route) {
        Ok(client) => client,
        Err(_) => return json!({"verified": false, "error": "tls_client_setup"}),
    };
    let client_id = oauth_client_id();
    match tokio::time::timeout(
        Duration::from_secs(20),
        request_user_code(&client, &auth_base, &client_id),
    )
    .await
    {
        Ok(Ok(code)) => {
            let device_auth_id_present = !code.device_auth_id.trim().is_empty();
            let user_code_present = !code.user_code.trim().is_empty();
            // Codex defaults a missing interval to zero. Only a positive value is usable evidence.
            let interval_seconds = (code.interval > 0).then_some(code.interval);
            json!({
                "verified": device_auth_id_present && user_code_present && interval_seconds.is_some(),
                "device_auth_id_present": device_auth_id_present,
                "user_code_present": user_code_present,
                "interval_seconds": interval_seconds,
            })
        }
        Ok(Err(error)) => request_error(&error),
        Err(_) => json!({"verified": false, "error": "timeout"}),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--apdu") {
        return live::run().await;
    }
    let mut report = probe().await;
    report["process"] = json!("rust_software_card_probe");
    report["endpoint"] = json!(format!("{DEFAULT_ISSUER}/api/accounts/deviceauth/usercode"));
    report["distribution"] = json!(std::env::var("WSL_DISTRO_NAME").ok());
    report["implementation"] = json!("Codex rust-v0.170.0: codex-http-client, create_raw_auth_client, request_user_code");
    println!("{report}");
    if report["verified"] == true {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
