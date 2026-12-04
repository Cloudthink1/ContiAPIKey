import getpass
import json
import os
from pathlib import Path
import urllib.error
import urllib.request
OPENAI = "https://api.openai.com/v1/chat/completions"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def send(opener, url, token, body):
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    })
    try:
        with opener.open(request, timeout=60) as response:
            status, raw = response.status, response.read(1024 * 1024)
    except urllib.error.HTTPError as error:
        print(f"HTTP {error.code} {http_hint(error.code)}")
        error.close()
        return
    except (OSError, ValueError) as error:
        print(f"请求失败（{type(error).__name__}）")
        return
    try:
        result = json.loads(raw)
    except ValueError:
        result = None
    choices = result.get("choices") if isinstance(result, dict) else None
    if isinstance(choices, list) and choices:
        print(f"HTTP {status}，模型请求完成")
    else:
        print(f"HTTP {status}，但没有收到模型回复")

def http_hint(code):
    if 300 <= code < 400:
        return "收到重定向，凭据未被转发"
    return {
        400: "请求格式或参数不被接受",
        401: "该接口拒绝了本次认证",
        403: "该访问被拒绝",
        404: "请核对接口路径和模型",
        429: "请核对限流或额度",
    }.get(code, "")

def read_access_token():
    directory = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    try:
        auth = json.loads((directory / "auth.json").read_text(encoding="utf-8-sig"))
        token = auth["tokens"]["access_token"]
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit("无法从本机 Codex auth.json 读取登录令牌。")
    return validate_token(token)

def validate_token(token):
    if (not isinstance(token, str) or not token
            or any(not 33 <= ord(char) <= 126 for char in token)):
        raise SystemExit("凭据为空或包含无效字符。")
    return token

def main():
    print("1. OpenAI API key 模式")
    print("2. Codex 登录令牌模式")
    mode = input("请选择 1 或 2：").strip()
    if mode not in {"1", "2"}:
        raise SystemExit("请输入 1 或 2。")

    default_model = "gpt-6.1-sol"
    model = input(f"模型名 [{default_model}]：").strip() or default_model
    if mode == "1":
        token = validate_token(getpass.getpass("OpenAI API key：").strip())
    else:
        token = read_access_token()

    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": "Hello!"}],
    }).encode("utf-8")

    opener = urllib.request.build_opener(NoRedirect())
    send(opener, OPENAI, token, body)


if __name__ == "__main__":
    main()
