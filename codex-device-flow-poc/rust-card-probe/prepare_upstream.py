"""Stage the production HTTP client sources from the official Codex 0.170.0 tag."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import tempfile
import time
from urllib.request import Request, urlopen

RELEASE = "rust-v0.170.0"
API = "https://api.github.com/repos/openai/codex/contents/"
RAW = f"https://raw.githubusercontent.com/openai/codex/{RELEASE}/"
HERE = Path(__file__).resolve().parent


def fetch(url):
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": "codex-device-flow-poc"}), timeout=20) as response:
                return response.read()
        except OSError:
            if attempt == 2:
                raise
            time.sleep(1)


def source_files(path):
    for item in json.loads(fetch(f"{API}{path}?ref={RELEASE}")):
        name = item["name"]
        if item["type"] == "dir" and name not in ("tests", "test_support", "fixtures"):
            yield from source_files(item["path"])
        if item["type"] == "file" and not name.endswith(("_tests.rs", ".snap")):
            yield item["path"]


def main():
    destination = HERE / ".upstream"
    if destination.exists():
        if (destination / "codex-rs/http-client/Cargo.toml").is_file():
            return
        raise RuntimeError("An incomplete .upstream cache already exists")

    manifest = fetch(RAW + "codex-rs/Cargo.toml").decode()
    provider = re.search(r'^codex-utils-rustls-provider = \{ path = "([^"]+)"', manifest, re.M)[1]
    manifest = re.sub(r"(?ms)^members = \[.*?^\]", f'members = ["http-client", "{provider}"]', manifest, count=1)
    manifest = re.sub(r"(?ms)^default-members = \[.*?^\]\n", "", manifest, count=1)
    manifest = re.sub(r"(?ms)^\[patch[^\n]*\].*?(?=^\[|\Z)", "", manifest)
    component_workspaces = {
        "codex-rs/http-client/Cargo.toml": "..",
        f"codex-rs/{provider}/Cargo.toml": "../..",
    }
    paths = {
        "codex-rs/http-client/Cargo.toml",
        "codex-rs/login/src/device_code_auth.rs",
        "codex-rs/login/src/auth/manager.rs",
        "codex-rs/login/src/auth/default_client.rs",
        "codex-rs/login/src/server.rs",
        "codex-rs/login/src/outbound_proxy.rs",
        *source_files("codex-rs/http-client/src"),
        *source_files("codex-rs/" + provider),
    }
    with tempfile.TemporaryDirectory(prefix=".probe-source-", dir=HERE) as temporary:
        staged = Path(temporary) / ".upstream"

        def save(path):
            data = fetch(RAW + path)
            if path in component_workspaces:
                text = data.decode().replace(
                    "[package]\n", f'[package]\nworkspace = "{component_workspaces[path]}"\n', 1)
                text = re.sub(r"(?ms)^\[dev-dependencies\]\n.*?(?=^\[|\Z)", "", text)
                data = text.encode()
            target = staged / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(save, sorted(paths)))
        (staged / "codex-rs/Cargo.toml").write_text(manifest, encoding="utf-8")
        staged.rename(destination)
    print(f"Staged official Codex {RELEASE} production sources.")


if __name__ == "__main__":
    main()
