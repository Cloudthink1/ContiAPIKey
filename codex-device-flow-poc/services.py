"""Loopback authorization/model fixtures and the Codex compatibility proxy."""

import hashlib
import hmac
import json
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from ipaddress import ip_address
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from wire import (APPEND, BEGIN, CHUNK, CLOSE, DEVICE_TTL, MARKER, MAX_REQUEST, POLL, READ, REVOKE,
                  SEND, START, b64, encode, request_summary, unb64)


def random_value(prefix):
    return prefix + secrets.token_urlsafe(24)


def url64(data):
    return b64(data).rstrip("=").replace("+", "-").replace("/", "_")


def pkce(verifier):
    return url64(hashlib.sha256(verifier.encode()).digest())


def local_id_token():
    # This fixture exists solely to satisfy Codex's local identity-file format.
    header = url64(encode({"alg": "none", "typ": "JWT"}))
    claims = url64(encode({"email": "poc@example.invalid", "https://api.openai.com/auth":
                          {"chatgpt_account_id": "poc-local-account", "chatgpt_plan_type": "plus"}}))
    return ".".join((header, claims, url64(b"local-test")))


def make_certificate(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Device Flow Lab")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "server.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def log_error(self, *_args):
        pass

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_REQUEST or self.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("Unsupported request body")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete body")
        return body

    def form(self):
        return {key: values[0] for key, values in parse_qs(self.body().decode("utf-8")).items()}

    def send_body(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def reply(self, status, data):
        self.send_body(status, encode(data), "application/json")

    def page(self, status, markup):
        self.send_body(status, markup.encode("utf-8"), "text/html; charset=UTF-8")

    def do_POST(self):
        try:
            self.route_post(urlsplit(self.path).path)
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "Invalid laboratory request"})
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except (OSError, RuntimeError):
            self.reply(502, {"error": "Laboratory service unavailable"})


class UpstreamState:
    def __init__(self, trace):
        self.trace = trace
        self.devices = {}
        self.issued = []
        self.current = None
        self.generation = 0
        self.lock = threading.Lock()

    def new_tokens(self):
        self.generation += 1
        self.current = dict(access_token=random_value("up-access-"),
                            refresh_token=random_value("up-refresh-"),
                            generation=self.generation, expires_in=3600)
        self.issued.extend(self.current[key] for key in ("access_token", "refresh_token"))
        return self.current


class Upstream(Handler):
    def route_post(self, path):
        state = self.server.state
        rid = self.headers.get("X-Request-Id", "approval")
        if path == "/responses":
            self.model(state, rid)
            return
        args = json.loads(self.body())
        with state.lock:
            status, data = self.authorization(state, path, args, rid)
        self.reply(status, data)

    def authorization(self, state, path, args, rid):
        if path == "/device_authorization":
            code = random_value("up-device-")
            user_code = secrets.token_hex(4).upper()
            state.issued.append(code)
            state.devices[code] = {"user_code": user_code, "state": "pending",
                                   "expires": time.monotonic() + DEVICE_TTL}
            state.trace.log("模拟授权服务", "SE", "device.issued", "pending", rid,
                            device_code_present=True, user_code_present=True, interval_seconds=1)
            return 200, {"device_code": code, "user_code": user_code, "interval": 1}
        if path == "/approve":
            entry = next((item for item in state.devices.values()
                          if item["user_code"] == args.get("user_code") and item["state"] == "pending"
                          and time.monotonic() < item["expires"]), None)
            if not entry or args.get("decision") not in ("approved", "denied"):
                return 400, {"error": "invalid_user_code"}
            entry["state"] = args["decision"]
            state.trace.log("模拟授权服务", "浏览器", "user.decision", entry["state"], rid)
            return 200, {"state": entry["state"]}
        if path == "/device_token":
            entry = state.devices.get(args.get("device_code"))
            if not entry or time.monotonic() >= entry["expires"]:
                result = "expired_token"
            elif entry["state"] == "approved":
                entry["state"] = "consumed"
                tokens = state.new_tokens()
                state.trace.log("模拟授权服务", "SE", "device.poll", "authorized", rid,
                                token_generation=tokens["generation"])
                return 200, tokens
            else:
                result = {"pending": "authorization_pending", "denied": "access_denied",
                          "consumed": "expired_token"}[entry["state"]]
            state.trace.log("模拟授权服务", "SE", "device.poll", result, rid)
            return 400, {"error": result}
        if path in ("/refresh", "/revoke"):
            if not state.current or state.current["refresh_token"] != args.get("refresh_token"):
                return 400, {"error": "invalid_grant"}
            if path == "/refresh":
                tokens = state.new_tokens()
                state.trace.log("模拟授权服务", "SE", "token.rotate", "ok", rid,
                                token_generation=tokens["generation"])
                return 200, tokens
            state.trace.log("模拟授权服务", "SE", "token.revoke", "ok", rid,
                            token_generation=state.current["generation"])
            state.current = None
            return 200, {}
        return 404, {"error": "unknown_route"}

    def model(self, state, rid):
        body = self.body()
        with state.lock:
            token = state.current
            expected = "Bearer " + token["access_token"] if token else ""
            supplied = self.headers.get("Authorization", "")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                self.reply(401, {"error": "invalid_token"})
                return
            generation = token["generation"]
        summary = request_summary(body)
        state.trace.log("模拟模型服务", "SE", "model.accept", "ok", rid,
                        token_generation=generation, **summary)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        reply = {"id": "resp_" + rid, "object": "response", "model": summary["model"],
                 "status": "completed", "output": []}
        item = {"id": "msg_" + rid, "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": MARKER, "annotations": []}]}
        events = [
            {"type": "response.created", "response": {**reply, "status": "in_progress"}},
            {"type": "response.output_item.added", "output_index": 0, "item": {**item, "content": []}},
            *({"type": "response.output_text.delta", "item_id": item["id"], "output_index": 0,
               "content_index": 0, "delta": part} for part in ("DEVICE_FLOW_", "POC_OK")),
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": {**reply, "output": [item],
                "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                          "input_tokens_details": {"cached_tokens": 0},
                          "output_tokens_details": {"reasoning_tokens": 0}}}},
        ]
        for item in events:
            state.trace.log("模拟模型服务", "SE", "sse.event", "sent", rid, event_type=item["type"])
            self.wfile.write(b"event: " + item["type"].encode() + b"\ndata: " + encode(item) + b"\n\n")
            self.wfile.flush()
            time.sleep(0.025)


class ProxyState:
    def __init__(self, trace, card, approval, official_device_url=None):
        self.trace, self.card, self.approval = trace, card, approval
        self.lock = threading.Lock()
        self.ready_for_approval = threading.Event()
        self.flow = None
        self.local_secrets = []
        self.official_device_url = official_device_url
        self.completed = []


class Proxy(Handler):
    @property
    def state(self):
        return self.server.state

    def login_sender(self):
        return "验收器" if self.headers.get("X-Request-Id") == "deny-test" else "Codex CLI"

    def log_http(self, sender, rid, path, payload=None, fields=(), **details):
        self.trace_http = (sender, rid, path, "http-" + secrets.token_hex(5))
        content_type = self.headers.get_content_type()
        if content_type not in ("application/json", "application/x-www-form-urlencoded"):
            content_type = "other" if self.headers.get("Content-Type") else None
        self.state.trace.log(
            sender, "Host", "http.request", "received", rid,
            http_id=self.trace_http[3], method=self.command, path=path,
            content_type=content_type,
            content_length=int(self.headers.get("Content-Length", "0")) if self.command == "POST" else 0,
            fields=[name for name in fields if isinstance(payload, dict) and name in payload],
            bearer_present=self.headers.get("Authorization", "").startswith("Bearer "), **details)

    def send_response(self, code, message=None):
        if hasattr(self, "trace_http"):
            sender, rid, path, http_id = self.trace_http
            self.state.trace.log("Host", sender, "http.response", "sent", rid, http_id=http_id,
                                 method=self.command, path=path, http_status=code)
            del self.trace_http
        super().send_response(code, message)

    def do_GET(self):
        if urlsplit(self.path).path == "/codex/device":
            flow = self.state.flow or {}
            sender = "验收器" if self.headers.get("X-Request-Id") == "test-approval" else "浏览器"
            self.log_http(sender, flow.get("rid", "approval"), "/codex/device")
            if self.state.official_device_url:
                self.send_response(302)
                self.send_header("Location", self.state.official_device_url)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.page(200, """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>本机设备授权实验</title><h1>本机设备授权实验</h1>
<p>输入本轮实验显示的用户码。此页面只使用模拟凭据。</p>
<form method="post" action="/codex/device">
<label>用户码 <input name="user_code" required autocomplete="off"></label>
<button name="decision" value="approved">确认授权</button>
<button name="decision" value="denied">拒绝授权</button>
</form></html>""")
        else:
            self.reply(404, {"error": "unknown_route"})

    def route_post(self, path):
        routes = {"/api/accounts/deviceauth/usercode": self.begin,
                  "/api/accounts/deviceauth/token": self.poll,
                  "/oauth/token": self.exchange, "/codex/device": self.approve,
                  "/v1/responses": self.inference, "/lab/logout": self.logout}
        route = routes.get(path)
        if route:
            route()
        else:
            self.reply(404, {"error": "unknown_route"})

    def begin(self):
        args = json.loads(self.body())
        state = self.state
        with state.lock:
            rid = "login-" + secrets.token_hex(4)
            sender = self.login_sender()
            self.log_http(sender, rid, "/api/accounts/deviceauth/usercode", args, ("client_id",))
            if state.flow and state.flow["state"] in ("pending", "authorized"):
                self.reply(409, {"error": "session_exists"})
                return
            state.trace.log(sender, "Host", "device.begin", "received", rid)
            card = state.card.call(BEGIN, rid)
            flow = dict(device_id=random_value("local-device-"), user_code=card["user_code"],
                        device_ref="device-" + secrets.token_hex(6), session=card["session"],
                        state="pending", rid=rid, client_id=args["client_id"])
            state.flow = flow
            state.local_secrets.extend((flow["user_code"], flow["device_id"]))
            state.ready_for_approval.clear()
            state.trace.log("Host", sender, "device.map_local_id", "pending", rid,
                            local_device_ref=flow["device_ref"], session=flow["session"],
                            user_code_present=True)
            self.reply(200, {"device_auth_id": flow["device_id"], "user_code": flow["user_code"],
                             "interval": str(card.get("interval", 1))})

    def poll(self):
        args = json.loads(self.body())
        state = self.state
        with state.lock:
            flow = state.flow
            rid = flow["rid"] if flow else "login-unmatched"
            sender = self.login_sender()
            self.log_http(sender, rid, "/api/accounts/deviceauth/token", args,
                          ("device_auth_id", "user_code"))
            if not flow or args.get("device_auth_id") != flow["device_id"] or args.get("user_code") != flow["user_code"]:
                self.reply(400, {"error": "invalid_device"})
                return
            state.trace.log(sender, "Host", "device.poll_local", "received", rid,
                            local_device_ref=flow["device_ref"], session=flow["session"])
            result = state.card.call(POLL, rid, session=flow["session"])["state"]
            flow["state"] = result
            if result == "pending":
                self.reply(403, {"error": "authorization_pending"})
                state.trace.log("Host", sender, "device.poll_result", "pending", rid)
                state.ready_for_approval.set()
            elif result == "authorized" and not flow.get("access"):
                if "code" not in flow:
                    flow.update(code=random_value("local-code-"), verifier=random_value("local-pkce-"))
                    state.local_secrets.extend((flow["code"], flow["verifier"]))
                self.reply(200, {"authorization_code": flow["code"], "code_verifier": flow["verifier"],
                                 "code_challenge": pkce(flow["verifier"])})
                state.trace.log("Host", sender, "device.poll_result", "authorized", rid,
                                local_authorization_code_present=True)
            else:
                self.reply(400, {"error": {"denied": "access_denied", "expired": "expired_token"}
                                 .get(result, "invalid_grant")})
                state.trace.log("Host", sender, "device.poll_result", result, rid)

    def exchange(self):
        form = self.form()
        state = self.state
        with state.lock:
            flow = state.flow or {}
            self.log_http(self.login_sender(), flow.get("rid", "login-unmatched"), "/oauth/token", form,
                          ("grant_type", "code", "redirect_uri", "client_id", "code_verifier"),
                          authorization_code_grant=form.get("grant_type") == "authorization_code",
                          redirect_matches_local=form.get("redirect_uri") == self.server.origin + "/deviceauth/callback")
            if (flow.get("state") != "authorized" or not flow.get("code")
                    or form.get("grant_type") != "authorization_code"
                    or form.get("client_id") != flow["client_id"]
                    or form.get("redirect_uri") != self.server.origin + "/deviceauth/callback"
                    or form.get("code") != flow["code"] or form.get("code_verifier") != flow["verifier"]):
                self.reply(400, {"error": "invalid_grant"})
                return
            flow.pop("code")
            flow.pop("verifier")
            flow.update(access=random_value("local-access-"), refresh=random_value("local-refresh-"),
                        id_token=local_id_token())
            state.local_secrets.extend(flow[key] for key in ("access", "refresh", "id_token"))
            state.trace.log("Host", "Codex CLI", "oauth.local_token_issue", "ok", flow["rid"],
                            session=flow["session"], local_access_present=True, pkce_checked=True)
            self.reply(200, {"access_token": flow["access"], "refresh_token": flow["refresh"],
                             "id_token": flow["id_token"]})

    def approve(self):
        if self.state.official_device_url:
            self.reply(405, {"error": "official_approval_required"})
            return
        form = self.form()
        state = self.state
        with state.lock:
            flow = state.flow or {}
            rid = flow.get("rid", "approval")
            sender = "验收器" if self.headers.get("X-Request-Id") == "test-approval" else "浏览器"
            self.log_http(sender, rid, "/codex/device", form, ("user_code", "decision"))
            state.trace.log(sender, "Host", "user.confirm", "received", rid, user_code_present=True)
            state.trace.log("Host（授权页面）", "模拟授权服务", "user.forward_decision", "sent", rid,
                            user_code_present=True)
            status, _ = state.approval("/approve", rid, form)
        self.page(status, "<meta charset=utf-8><p>" +
                  ("已提交实验授权结果，可以关闭页面。" if status == 200 else "无法提交，请检查实验用户码。") + "</p>")

    def authenticated(self, flow):
        supplied = self.headers.get("Authorization", "")
        return (flow and flow["state"] == "authorized" and flow.get("access")
                and hmac.compare_digest(supplied.encode(), ("Bearer " + flow["access"]).encode()))

    def inference(self):
        body = self.body()
        state = self.state
        rid = "model-" + secrets.token_hex(4)
        with state.lock:
            flow = state.flow
            sender = "Codex CLI / 验收器"
            self.log_http(sender, rid, "/v1/responses")
            if not self.authenticated(flow):
                state.trace.log("Host", "Codex CLI / 验收器", "model.authenticate_local", "rejected", rid)
                self.reply(401, {"error": "invalid_local_credential"})
                return
            summary = request_summary(body)
            state.trace.log("Codex CLI", "Host", "model.authenticate_local", "ok", rid,
                            session=flow["session"], **summary)
            self.forward(state, flow["session"], rid, body)

    def forward(self, state, session, rid, body):
        card = state.card
        first_response = False
        event_tail = b""
        try:
            card.call(START, rid, session=session)
            for offset in range(0, len(body), CHUNK):
                card.call(APPEND, rid, session=session, chunk=b64(body[offset:offset + CHUNK]))
            card.call(SEND, rid, session=session)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            first_response = True
            while chunk := card.call(READ, rid, session=session)["chunk"]:
                data = unb64(chunk)
                state.trace.log("Host", "Codex CLI", "sse.forward", "ok", rid,
                                bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                self.wfile.write(data)
                self.wfile.flush()
                event_tail += data
                if b'"response.completed"' in event_tail:
                    if rid not in state.completed:
                        state.completed.append(rid)
                        state.trace.log("SE", "Codex CLI", "sse.completed", "ok", rid)
                event_tail = event_tail[-64:]
        except (OSError, RuntimeError):
            if not first_response:
                self.reply(502, {"error": "card_request_failed"})
            self.close_connection = True
        finally:
            card.call(CLOSE, rid, session=session)

    def logout(self):
        state = self.state
        with state.lock:
            flow = state.flow
            rid = "logout"
            self.log_http("验收器", rid, "/lab/logout")
            if not self.authenticated(flow):
                self.reply(401, {"error": "invalid_local_credential"})
                return
            flow["state"] = "revoked"
            for key in ("access", "refresh", "id_token", "device_id", "user_code"):
                flow.pop(key, None)
            state.trace.log("Host", "Host", "logout.clear_mapping", "revoked", rid, session=flow["session"])
            result = state.card.call(REVOKE, rid, session=flow["session"])
            self.reply(200, result)
