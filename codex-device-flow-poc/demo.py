"""Run the original Codex CLI against a fully local device-flow laboratory."""

import argparse
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import webbrowser
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

from services import Proxy, ProxyState, Upstream, UpstreamState, make_certificate
from wire import (ADVANCE_CLOCK, APPEND, DEVICE_TTL, MARKER, PROMPTS, READ, STATUS, b64, encode, event,
                  frame, unb64)

ROOT = Path(__file__).resolve().parent
LOGIN_FLAGS = ("--device-auth", "--experimental_issuer")
MODEL = "gpt-5.4"

SUMMARY_OPERATIONS = {
    "http.request": "本机代理收到 HTTP 请求",
    "http.response": "本机代理返回 HTTP 响应",
    "device.begin": "发起设备登录",
    "device.map_local_id": "本地设备映射到 SE 会话",
    "device.poll": "授权服务返回卡侧轮询结果",
    "device.poll_result": "代理返回 CLI 轮询结果",
    "user.confirm": "提交本机授权决定",
    "se.keep_credentials": "软件卡暂存上游凭据",
    "oauth.local_token_issue": "代理签发本机替代凭据",
    "cli.persist_credentials": "原版 CLI 保存本机凭据",
    "model.authenticate_local": "代理校验本机凭据并收到请求",
    "se.reassemble_json": "软件卡将 APDU 分片重组为 JSON",
    "token.rotate": "上游签发新一代凭据",
    "model.accept": "模型服务校验令牌并收到请求",
    "cli.print_answer": "原版 CLI 输出完整回复",
    "logout.clear_mapping": "代理清除会话映射",
    "token.revoke": "模拟上游撤销令牌",
    "se.clear_session": "软件卡清除凭据",
    "assert.logout": "确认退出和旧凭据失效",
    "assert.denied_cannot_exchange": "确认拒绝授权后无法换票",
    "assert.credential_boundary": "检查凭据流向",
    "assert.cli_login_http": "核对原版 CLI 的设备登录 HTTP 请求和响应",
    "test.result": "验收结果",
}


class Trace:
    def __init__(self, trace_id):
        self.id = trace_id
        self.entries = []
        self.lock = threading.Lock()

    def add(self, record):
        with self.lock:
            self.entries.append(record)

    def log(self, sender, receiver, op, status, rid, **data):
        self.add(event(self.id, sender, receiver, op, status, rid, **data))

    def snapshot(self):
        with self.lock:
            return self.entries.copy()

    def render(self):
        entries = sorted(self.snapshot(), key=lambda item: item["time_ns"])
        lines = []
        for item in entries:
            item["time"] = datetime.fromtimestamp(item["time_ns"] / 1e9, timezone.utc).isoformat()
            operation = item["operation"]
            if operation not in SUMMARY_OPERATIONS:
                continue
            data = item["data"].copy()
            if operation == "cli.print_answer":
                same_request = [entry for entry in entries if entry["request_id"] == item["request_id"]]
                data["APDU 请求分片数"] = sum(entry["operation"] == "apdu.send" and
                                             entry["data"]["ins"] == f"{APPEND:02X}" for entry in same_request)
                data["SSE 返回块数"] = sum(entry["operation"] == "sse.forward" for entry in same_request)
            lines.append(f'- `{item["request_id"]}` · {item["sender"]} → {item["receiver"]} · '
                         f'{SUMMARY_OPERATIONS[operation]} · `{item["status"]}` · `{encode(data).decode()}`')
        header = ("# 设备授权实验时序\n\n"
                  f"本轮 trace_id `{self.id}`。下列内容按时间排序。\n\n"
                  "登录条目记录本地设备标识到 SE 会话的映射。按 request_id 查找推理，"
                  "可用 SHA-256 对照 Host 收包、SE 重组和模型服务接收的 JSON。"
                  "完整的 UTC 时间、APDU 分片和 SSE 回传长度见同目录的 `trace.jsonl`。\n\n")
        return (b"\n".join(encode(item) for item in entries) + b"\n",
                (header + "\n".join(lines) + "\n").encode("utf-8"))


class CardClient:
    def __init__(self, origin, cert, trace, capture_apdu=False, *, command=None):
        self.trace = trace
        self.wire = []
        self.frames = [] if capture_apdu else None
        self.lock = threading.Lock()
        self.process = subprocess.Popen(
            command or [sys.executable, "-B", str(ROOT / "card.py"), origin, str(cert), trace.id],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.reader = threading.Thread(target=self.read_events)
        self.reader.start()

    def read_events(self):
        for line in self.process.stderr:
            try:
                self.trace.add(json.loads(line))
            except ValueError:
                self.trace.log("SE", "验收器", "se.diagnostic", "omitted", "setup")

    def call(self, ins, rid, **args):
        with self.lock:
            data = frame(ins, {"request_id": rid, **args})
            self.wire.append(data)
            metadata = {"ins": f"{ins:02X}", "frame_bytes": len(data), "fields": sorted(args)}
            if ins == APPEND:
                chunk = unb64(args["chunk"])
                self.wire.append(chunk)
                metadata.update(chunk_bytes=len(chunk), chunk_sha256=hashlib.sha256(chunk).hexdigest())
            self.trace.log("Host", "SE", "apdu.send", "ok", rid, **metadata)
            if self.frames is not None:
                self.frames.append(event(self.trace.id, "Host", "SE", "apdu.send", "ok", rid,
                                         ins=metadata["ins"], raw=data, payload={"request_id": rid, **args}))
            self.process.stdin.write(data.hex().encode() + b"\n")
            self.process.stdin.flush()
            result = bytes.fromhex(self.process.stdout.readline().decode("ascii"))
            self.wire.append(result)
            if len(result) < 2:
                raise RuntimeError("Software card stopped")
            payload = json.loads(result[:-2])
            metadata = dict(ins=f"{ins:02X}", status_word=result[-2:].hex().upper(),
                            frame_bytes=len(result), fields=sorted(payload))
            if ins == READ and "chunk" in payload:
                chunk = unb64(payload["chunk"])
                self.wire.append(chunk)
                metadata.update(chunk_bytes=len(chunk), chunk_sha256=hashlib.sha256(chunk).hexdigest())
            self.trace.log("SE", "Host", "apdu.receive", metadata["status_word"], rid, **metadata)
            live_status = self.live_status(payload)
            if live_status:
                self.trace.log("SE", "Host", "upstream.result", metadata["status_word"], rid,
                               **live_status)
            if self.frames is not None:
                self.frames.append(event(self.trace.id, "SE", "Host", "apdu.receive",
                                         metadata["status_word"], rid, ins=metadata["ins"],
                                         raw=result, payload=payload))
            if result[-2:] != b"\x90\x00":
                raise RuntimeError("Software card rejected APDU")
            return payload

    @staticmethod
    def live_status(payload):
        status = {key: payload[key] for key in ("upstream_http", "token_http", "upstream_device_id_present",
                                                 "interval", "access_token_present", "refresh_token_present",
                                                 "id_token_present", "http_status") if key in payload}
        if isinstance(payload.get("error"), str) and re.fullmatch(r"[a-z_]{1,40}", payload["error"]):
            status["error"] = payload["error"]
        return status

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.reader.join()
        self.process.stdout.close()
        self.process.stderr.close()


@contextmanager
def serve(handler, state, tls=None):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.state = state
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.origin = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.origin
        finally:
            server.shutdown()
            thread.join()


def request(origin, path, body=None, *, context=None, content_type="application/json",
            bearer=None, request_id=None):
    port = urlsplit(origin).port
    connection = (http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=12)
                  if context else http.client.HTTPConnection("127.0.0.1", port, timeout=12))
    headers = {"Content-Type": content_type}
    if request_id:
        headers["X-Request-Id"] = request_id
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    try:
        connection.request("POST" if body is not None else "GET", path, body, headers)
        reply = connection.getresponse()
        return reply.status, reply.read()
    finally:
        connection.close()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def codex_env(home):
    env = dict(os.environ)
    for key in list(env):
        if key.upper().startswith(("OPENAI_", "CODEX_", "CHATGPT_")) or key.upper() in (
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            del env[key]
    env.update(CODEX_HOME=str(home), HTTP_PROXY="http://127.0.0.1:1",
               HTTPS_PROXY="http://127.0.0.1:1", ALL_PROXY="http://127.0.0.1:1",
               NO_PROXY="127.0.0.1,localhost", NO_COLOR="1", PYTHONUTF8="1")
    return env


def config(home, origin):
    home.mkdir()
    (home / "config.toml").write_text(f"""model_provider = "lab"
model = "{MODEL}"
chatgpt_base_url = "{origin}/backend-api"
cli_auth_credentials_store = "file"
web_search = "disabled"
check_for_update_on_startup = false
approval_policy = "never"
sandbox_mode = "read-only"

[analytics]
enabled = false

[feedback]
enabled = false

[features]
apps = false
plugins = false
remote_models = false
memories = false
shell_tool = false
tool_search = false
skill_mcp_dependency_install = false

[model_providers.lab]
name = "Local Device Flow Lab"
base_url = "{origin}/v1"
wire_api = "responses"
requires_openai_auth = true
supports_websockets = false
request_max_retries = 0
stream_max_retries = 0
""", encoding="utf-8")


def redact(data, secrets):
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            data = data.replace(secret.encode(), b"[REDACTED]")
    data = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data)
    return data.decode("utf-8", errors="replace").strip()


class Experiment:
    def __init__(self, codex, work, trace, card, upstream, proxy, origin, browser):
        self.codex, self.work, self.trace, self.card = codex, work, trace, card
        self.upstream, self.proxy, self.origin, self.browser = upstream, proxy, origin, browser
        self.home = work / "cli-home"
        config(self.home, origin)
        self.env = codex_env(self.home)
        self.outputs = []
        self.auth_bytes = b""

    def run_cli(self, *args, timeout=40, expected_success=True, stdout_only=False):
        result = subprocess.run([self.codex, *args], cwd=self.work, env=self.env,
                                capture_output=True, timeout=timeout)
        output = result.stdout + b"\n" + result.stderr
        self.outputs.append(output)
        if (result.returncode == 0) != expected_success:
            safe = redact(output, self.proxy.local_secrets + self.upstream.issued)
            raise RuntimeError(f"Codex {' '.join(args[:2])} exited {result.returncode}: {safe[-2200:]}")
        return result.stdout if stdout_only else output

    def approval(self, user_code, decision):
        form = urlencode({"user_code": user_code, "decision": decision}).encode()
        status, _ = request(self.origin, "/codex/device", form,
                            content_type="application/x-www-form-urlencoded", request_id="test-approval")
        check(status == 200, "Local approval form did not accept the decision")

    def handle_login_approval(self, flow):
        if self.browser:
            url = self.origin + "/codex/device"
            print(f"请打开 {url}，输入本次实验用户码 {flow['user_code']} 并确认。", flush=True)
            webbrowser.open(url)
        else:
            status, html = request(self.origin, "/codex/device", request_id="test-approval")
            check(status == 200 and b'name="user_code"' in html, "Approval page did not render")
            self.trace.log("验收器", "浏览器授权页", "test.submit_approval_form", "ok", flow["rid"])
            self.approval(flow["user_code"], "approved")

    def login(self):
        print("原版 Codex CLI 正在发起本地设备登录。", flush=True)
        with subprocess.Popen([self.codex, "login", LOGIN_FLAGS[0], LOGIN_FLAGS[1], self.origin],
                              cwd=self.work, env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as cli:
            try:
                if not self.proxy.ready_for_approval.wait(40 if self.proxy.official_device_url else 12):
                    detail = ""
                    if cli.poll() is not None:
                        stdout, stderr = cli.communicate()
                        self.outputs.extend((stdout, stderr))
                        detail = redact(stdout + stderr, self.proxy.local_secrets + self.upstream.issued)
                    raise RuntimeError("Codex did not reach the local pending poll. " + detail[-1500:])
                flow = self.proxy.flow
                user_code = flow["user_code"]
                self.handle_login_approval(flow)
                stdout, stderr = cli.communicate(timeout=DEVICE_TTL if self.browser else 20)
                self.outputs.extend((stdout, stderr))
                check(cli.returncode == 0, "Codex device login failed: " +
                      redact(stdout + stderr, self.proxy.local_secrets + self.upstream.issued)[-1600:])
                check((self.origin + "/codex/device").encode() in stdout and user_code.encode() in stdout,
                      "Codex did not print the actual verification URL and user code")
            finally:
                if cli.poll() is None:
                    cli.kill()
                    cli.communicate()
        self.trace.log("Codex CLI", "验收器", "cli.device_login", "ok", flow["rid"],
                       url_displayed=True, user_code_displayed=True,
                       approval_mode="browser" if self.browser else "automatic_form")
        output = self.run_cli("login", "status")
        check(b"logged in" in output.lower(), "Codex login status did not report active login")
        self.trace.log("Codex CLI", "验收器", "cli.login_status", "logged_in", flow["rid"])
        self.auth_bytes = (self.home / "auth.json").read_bytes()
        tokens = json.loads(self.auth_bytes)["tokens"]
        check(tokens["access_token"] == flow["access"] and tokens["refresh_token"] == flow["refresh"]
              and tokens["id_token"] == flow["id_token"], "Codex did not save the local fixture credentials")
        self.trace.log("Codex CLI", "本地实验认证文件", "cli.persist_credentials", "ok", flow["rid"],
                       credential_kind="local_only", access_present=True, refresh_present=True)
        return flow["access"], flow["session"]

    def verify_requests(self):
        entries = self.trace.snapshot()
        self.verify_login_http(entries)
        accepted = [entry for entry in entries if entry["operation"] == "model.accept"]
        check([entry["data"]["token_generation"] for entry in accepted] == [1, 2],
              "Model did not validate generations 1 then 2")
        for prompt, item in zip(PROMPTS, accepted):
            rid = item["request_id"]
            related = [entry for entry in entries if entry["request_id"] == rid]
            summaries = [entry["data"] for entry in related if entry["operation"] in
                         ("model.authenticate_local", "se.reassemble_json", "model.accept")]
            check(len(summaries) == 3 and len({data["sha256"] for data in summaries}) == 1
                  and all(data["test_message"] == prompt for data in summaries),
                  "Request JSON or test text changed between hops")
            check(any(entry["operation"] == "sse.event" and
                      entry["data"]["event_type"] == "response.completed" for entry in related)
                  and sum(entry["operation"] == "sse.forward" for entry in related) >= 2,
                  "SSE did not complete across multiple chunks")
            self.trace.log("验收器", "日志", "assert.request_matches", "pass", rid,
                           hops=3, same_sha256=True, test_message=prompt)

    def verify_login_http(self, entries):
        rid = self.proxy.flow["rid"]
        expected = {
            "/api/accounts/deviceauth/usercode": (["client_id"], [200]),
            "/api/accounts/deviceauth/token": (["device_auth_id", "user_code"], [403, 200]),
            "/oauth/token": (["grant_type", "code", "redirect_uri", "client_id", "code_verifier"], [200]),
        }
        requests = [item["data"] for item in entries if item["request_id"] == rid
                    and item["operation"] == "http.request" and item["sender"] == "Codex CLI"]
        responses = {item["data"]["http_id"]: item["data"]["http_status"] for item in entries
                     if item["request_id"] == rid and item["operation"] == "http.response"}
        for path, (fields, statuses) in expected.items():
            matching = [request for request in requests if request["path"] == path]
            observed = [responses.get(request["http_id"]) for request in matching]
            check(matching and all(request["method"] == "POST" and request["fields"] == fields
                                   for request in matching)
                  and all(status in observed for status in statuses),
                  f"Missing native CLI HTTP trace for {path}")
        self.trace.log("验收器", "日志", "assert.cli_login_http", "pass", rid)

    def deny(self):
        status, body = request(self.origin, "/api/accounts/deviceauth/usercode",
                               encode({"client_id": "test-deny"}), request_id="deny-test")
        check(status == 200, "Could not start denied authorization test")
        data = json.loads(body)
        self.approval(data["user_code"], "denied")
        poll, result = request(self.origin, "/api/accounts/deviceauth/token",
                               encode({key: data[key] for key in ("device_auth_id", "user_code")}),
                               request_id="deny-test")
        check(poll == 400 and json.loads(result)["error"] == "access_denied",
              "Denied authorization did not propagate")
        status, _ = request(self.origin, "/oauth/token", b"grant_type=authorization_code",
                            content_type="application/x-www-form-urlencoded", request_id="deny-test")
        check(status == 400, "Denied authorization issued local credentials")
        self.trace.log("验收器", "Host", "assert.denied_cannot_exchange", "pass", self.proxy.flow["rid"])

    def run(self):
        version = self.run_cli("--version").decode("utf-8", errors="replace").splitlines()[0]
        self.trace.log("验收器", "Codex CLI", "cli.version", "ok", "setup", version=version)
        local_access, session = self.login()
        for index, prompt in enumerate(PROMPTS, 1):
            if index == 2:
                self.card.call(ADVANCE_CLOCK, "refresh-test", session=session)
            output = self.run_cli("exec", "--ephemeral", "--skip-git-repo-check", "-m", MODEL, prompt,
                                  stdout_only=True)
            clean = redact(output, self.proxy.local_secrets + self.upstream.issued)
            check(any(line.strip() == MARKER for line in clean.splitlines()),
                  "Codex did not return the standalone model answer: " + clean[-1600:])
            check((self.home / "auth.json").read_bytes() == self.auth_bytes,
                  "Codex's local credentials changed between requests")
            latest = [item for item in self.trace.snapshot() if item["operation"] == "model.accept"][-1]
            self.trace.log("Codex CLI", "用户", "cli.print_answer", "ok", latest["request_id"],
                           text=MARKER, round=index)
            print(f"第 {index} 轮原版 Codex 回复 {MARKER}", flush=True)
        self.verify_requests()
        status, body = request(self.origin, "/lab/logout", b"{}", bearer=local_access)
        check(status == 200 and json.loads(body) == {"state": "revoked", "token_present": False},
              "Card did not clear credentials")
        check(self.card.call(STATUS, "logout", session=session)["token_present"] is False
              and self.upstream.current is None, "Credential revocation did not clear state")
        self.run_cli("logout")
        status_output = self.run_cli("login", "status", expected_success=False)
        check(b"not logged in" in status_output.lower(), "Codex did not confirm it was logged out")
        status, _ = request(self.origin, "/v1/responses", b"{}", bearer=local_access)
        check(status == 401, "Old local credential was still accepted")
        self.trace.log("验收器", "Host", "assert.logout", "pass", "logout",
                       cli_logged_out=True, card_token_present=False, old_local_bearer_http=status)
        self.deny()


def render_apdu(frames, secrets):
    lines = []
    for number, item in enumerate(frames, 1):
        raw = item["data"]["raw"]
        payload = item["data"]["payload"].copy()
        byte_redacted = any(secret in raw for secret in secrets)
        details = {"ins": item["data"]["ins"], "frame_bytes": len(raw)}
        if "chunk" in payload:
            chunk = unb64(payload["chunk"])
            clean = chunk
            for secret in secrets:
                clean = clean.replace(secret, b"[REDACTED]")
            if clean != chunk:
                byte_redacted = True
                payload["chunk"] = b64(clean)
            details["chunk_text"] = clean.decode("utf-8", errors="replace")
        for key, value in payload.items():
            if key in {"user_code", "device_code", "device_auth_id", "access_token",
                       "refresh_token", "authorization_code", "code_verifier"} or (
                    isinstance(value, str) and any(secret in value.encode() for secret in secrets)):
                payload[key] = "[REDACTED]"
                byte_redacted = True
        details.update(payload=payload, frame_hex=None if byte_redacted else raw.hex(),
                       redacted=byte_redacted)
        lines.append(encode({**item, "sequence": number, "data": details}))
    return b"\n".join(lines) + (b"\n" if lines else b"")


def audit_and_save(trace, out, experiment, upstream, proxy, card):
    # Inspect real values in memory, with no credential values emitted in either log.
    jsonl, summary = trace.render()
    upstream_secrets = [value.encode() for value in upstream.issued]
    public_logs = [value.encode() for value in proxy.local_secrets]
    apdu = None if card.frames is None else render_apdu(
        card.frames, sorted(set(upstream_secrets + public_logs), key=len, reverse=True))
    logs = (jsonl, summary) if apdu is None else (jsonl, summary, apdu)
    public = logs + (experiment.auth_bytes, *experiment.outputs, *card.wire)
    safe = (all(value not in channel for value in upstream_secrets for channel in public)
            and all(value not in channel for value in public_logs for channel in logs))
    trace.log("验收器", "日志", "assert.credential_boundary", "pass" if safe else "fail", "audit",
              inspected_channels=["cli_auth_file", "cli_stdout_stderr", "raw_apdu", "logs"])
    check(safe, "Credential audit failed. No trace files were written.")
    jsonl, summary = trace.render()
    (out / "trace.jsonl").write_bytes(jsonl)
    (out / "时序摘要.md").write_bytes(summary)
    if apdu is not None:
        (out / "apdu-payloads.jsonl").write_bytes(apdu)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--codex", default="codex", help="Path or command name of the original Codex CLI")
    parser.add_argument("--browser", action="store_true", help="Approve the test manually in a browser")
    parser.add_argument("--log-apdu", action="store_true",
                        help="Write all offline Host/card APDU payloads with credential fields redacted")
    args = parser.parse_args()
    codex = shutil.which(args.codex)
    if not codex:
        parser.error("Original Codex CLI not found")
    trace = Trace(uuid4().hex)
    out = ROOT / "runs" / trace.id
    out.mkdir(parents=True)
    print(f"日志目录 {out}", flush=True)
    with tempfile.TemporaryDirectory(prefix="codex-device-flow-") as directory:
        work = Path(directory)
        cert, key = make_certificate(work)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(cert, key)
        client_tls = ssl.create_default_context(cafile=str(cert))
        upstream = UpstreamState(trace)
        with serve(Upstream, upstream, server_tls) as tls_origin:
            card = CardClient(tls_origin, cert, trace, args.log_apdu)
            try:
                def approve(path, rid, form):
                    return request(tls_origin, path, encode(form), context=client_tls, request_id=rid)

                proxy = ProxyState(trace, card, approve)
                with serve(Proxy, proxy) as local_origin:
                    experiment = Experiment(codex, work, trace, card, upstream, proxy,
                                            local_origin, args.browser)
                    try:
                        experiment.run()
                    except Exception as error:
                        trace.log("验收器", "日志", "test.result", "fail", "result",
                                  error_type=type(error).__name__)
                        raise
                    else:
                        trace.log("验收器", "日志", "test.result", "pass", "result")
            finally:
                card.close()
                if "experiment" in locals():
                    audit_and_save(trace, out, experiment, upstream, proxy, card)
    print("验收通过。", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        print(f"实验失败 {error}", file=sys.stderr)
        sys.exit(1)
