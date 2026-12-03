"""One real device-flow and text inference from WSL, with metadata-only logs."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
from uuid import uuid4

from demo import CardClient, Experiment, MARKER, PROMPTS, ROOT, Trace, audit_and_save, check, serve
from services import Proxy, ProxyState

OFFICIAL = "https://auth.openai.com/codex/device"


class LiveExperiment(Experiment):
    def report(self, state):
        with self.progress.open("a", encoding="utf-8") as output:
            print(json.dumps({"state": state}), file=output)

    def handle_login_approval(self, flow):
        print(f"请在浏览器打开 {OFFICIAL}，输入本次发起的用户码 {flow['user_code']}。", flush=True)
        print("确认授权后，本终端会继续本地登录和真实推理。", flush=True)
        self.trace.log("验收器", "用户", "official.approval_wait", "pending", flow["rid"])
        self.report("awaiting_official_approval")

    def run(self):
        self.login()
        self.report("cli_logged_in")
        if self.model is None:
            self.model = self.card.call(0x25, "model-list", session=self.proxy.flow["session"])["model"]
            self.trace.log("SE", "Host", "model.selected", "ok", "model-list", model=self.model)
        output = self.run_cli("exec", "--ephemeral", "--skip-git-repo-check", "-m",
                              self.model, PROMPTS[0], timeout=100, stdout_only=True)
        check(any(line.strip() == MARKER.encode() for line in output.splitlines()),
              "Codex did not receive the expected real model answer")
        check(len(self.proxy.completed) == 1, "Upstream SSE completion missing")
        check((self.home / "auth.json").read_bytes() == self.auth_bytes,
              "Local credentials unexpectedly changed")
        self.trace.log("Codex CLI", "用户", "cli.print_answer", "ok", self.proxy.completed[0], text=MARKER)
        print(f"真实模型 {self.model} 回复 {MARKER}", flush=True)
        self.report("real_inference_completed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--card", type=Path, required=True)
    parser.add_argument("--model")
    args = parser.parse_args()
    codex = shutil.which("codex")
    if not codex:
        parser.error("Original WSL Codex CLI was not found")
    trace = Trace(uuid4().hex)
    out = ROOT / "runs" / ("live-" + trace.id)
    out.mkdir(parents=True)
    print(f"脱敏日志目录 {out}", flush=True)
    with tempfile.TemporaryDirectory(prefix="codex-live-device-") as temp:
        card = CardClient(None, None, trace, command=[str(args.card.resolve()), "--apdu"])
        proxy = ProxyState(trace, card, None, official_device_url=OFFICIAL)
        upstream = SimpleNamespace(issued=[])
        try:
            with serve(Proxy, proxy) as origin:
                experiment = LiveExperiment(codex, Path(temp), trace, card, upstream, proxy, origin, True)
                experiment.model = args.model
                experiment.progress = out / "progress.jsonl"
                experiment.report("starting")
                try:
                    experiment.run()
                except BaseException as error:
                    experiment.report("failed")
                    trace.log("验收器", "日志", "test.result", "fail", "result",
                              error_type=type(error).__name__)
                    raise
                else:
                    trace.log("验收器", "日志", "test.result", "pass", "result")
        finally:
            card.close()
            if "experiment" in locals():
                audit_and_save(trace, out, experiment, upstream, proxy, card)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"联调失败。请检查脱敏日志中的最后一个状态。错误类型 {type(error).__name__}")
