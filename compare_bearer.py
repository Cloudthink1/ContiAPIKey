import getpass
import json
import os
from pathlib import Path
import urllib.error
import urllib.request
from urllib.parse import urlsplit

GOODIX = "https://aigateway.goodix.com/v1/responses"
OPENAI = "https://api.openai.com/v1/responses"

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
    if (isinstance(result, dict) and result.get("object") == "response"
            and result.get("status") == "completed"):
        print(f"HTTP {status}，模型请求完成")
    else:
        print(f"HTTP {status}，但没有得到已完成的 Responses API 响应")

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

def goodix_url(value):
    try:
        parts = urlsplit(value)
        if (parts.scheme == "https"
                and parts.netloc.lower() == "aigateway.goodix.com"
                and parts.path.startswith("/") and parts.path != "/"
                and not parts.query and not parts.fragment):
            return value
    except ValueError:
        pass
    raise SystemExit("请输入 Goodix 域名下的完整 HTTPS 接口地址。")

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
    print("1. API key 模式（Goodix 网关）")
    print("2. OpenAI 授权模式（本机 Codex 登录）")
    mode = input("请选择 1 或 2：").strip()

    if mode == "1":
        url = goodix_url(input(f"Goodix 接口 [{GOODIX}]：").strip() or GOODIX)
    elif mode == "2":
        url = OPENAI
    else:
        raise SystemExit("请输入 1 或 2。")

    model = input("模型名：").strip()
    if not model:
        raise SystemExit("模型名不能为空。")

    if mode == "1":
        token = validate_token(getpass.getpass("Goodix API key：").strip())
    else:
        token = read_access_token()

    body = json.dumps({
        "model": model,
        "input": "Reply with exactly: OK",
        "stream": False,
    }).encode("utf-8")

    opener = urllib.request.build_opener(NoRedirect())
    send(opener, url, token, body)

if __name__ == "__main__":
    main()
