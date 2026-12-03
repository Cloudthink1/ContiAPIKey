# Codex 设备授权链路实验

这个 Windows 实验用原版 Codex CLI 验证设备登录、软件芯片持有上游凭据、两轮流式推理、凭据刷新和注销。所有服务监听本机回环地址，使用合成凭据和固定模型响应。实验结束会清理临时 CLI 配置和 TLS 私钥。

## 运行

需要 Python 3.10 或更新版本、可在终端调用的原版 Codex CLI，以及 `cryptography`。首次准备 Python 依赖时，安装命令会下载依赖并写入项目的虚拟环境。

```powershell
Set-Location 'E:\Project\毕业设计\codex-device-flow-poc'
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

运行下面这条命令，验收器会在原版 CLI 第一次轮询进入等待状态后，自动提交本地实验表单。

```powershell
.\.venv\Scripts\python.exe -B demo.py
```

要亲自在浏览器中确认授权，可加 `--browser`。实验页只需要终端提示的本轮模拟用户码。

```powershell
.\.venv\Scripts\python.exe -B demo.py --browser
```

也可以使用已安装依赖的全局 Python，直接运行 `python -B demo.py`。`--codex` 可指定 CLI 可执行文件。所选原版 CLI 需要支持 `login --device-auth --experimental_issuer`，实验会检查实际登录结果。通过时，两轮都会输出 `DEVICE_FLOW_POC_OK`，终端最后显示“验收通过”。

## 从日志跟一条消息

终端会打印 `runs/<trace_id>` 的完整路径。打开 `时序摘要.md` 逐行阅读，或用 `trace.jsonl` 按字段筛选。

需要查看 Host 和软件卡之间的每条 APDU 时，用 `python -B demo.py --log-apdu`。同一目录会增加 `apdu-payloads.jsonl`。每行记录收发方、序号、指令、载荷和状态。分片同时提供 Base64 和可读文本。未脱敏帧提供原始十六进制，含授权字段的帧保留字段位置并省略原始十六进制。这份日志包含业务请求与响应文本，请仅用于测试数据。

| 要核对的现象 | 查找日志操作 |
|---|---|
| 原版 CLI 向本机代理发送了哪些登录请求 | `http.request` 记录方法、路由、长度和已知字段名。用同一 `http_id` 对照 `http.response` 的状态码。设备号、用户码、授权码、verifier 和认证头的值都只在运行时处理。 |
| CLI 的本地设备标识映射到软件芯片会话 | `device.map_local_id`。日志使用专用的设备引用显示映射，供授权请求使用的标识单独保留。 |
| 授权前等待，批准后卡侧换票，CLI 取得本地凭据 | `device.poll`、`se.keep_credentials`、`oauth.local_token_issue`、`cli.persist_credentials` |
| 一条推理请求穿过 Host、APDU、芯片和上游 | 从 `model.authenticate_local` 找到 `request_id`，对照 `apdu.send`、`se.reassemble_json`、`model.accept` 的长度和哈希。三个 JSON 节点应有同一个 SHA-256。 |
| 多段 SSE 以原版 CLI 的终端回复结束 | 同一 `request_id` 下的 `sse.event`、`sse.forward`、`cli.print_answer` |
| 卡内轮换后继续用原本机凭据，注销后旧凭据失效 | `test.advance_card_clock`、`token.rotate`、`model.accept` 的凭据代次、`assert.logout` |
| 批准前等待、拒绝后无法换票，凭据未从指定接口出现 | `device.poll_result`、`assert.denied_cannot_exchange`、`assert.credential_boundary` |

软件卡用自己的 TLS 客户端校验本轮证书。Host 与软件卡之间使用子进程管道传输 APDU。上游设备码查询的节奏由软件卡控制，实验用 CLI 的状态查询触发一次到期检查。第二轮前通过测试指令推进卡内时钟。上游 Token 只通过模拟上游与卡之间的 TLS 交换。原版 CLI 按其设备登录协议完成本地兼容换票，CLI 保存的身份字段以及 Access/Refresh Token 都是实验数据。

实验验证单卡单账号、进程间数据边界和原版 CLI 的兼容行为。真实 OpenAI 授权服务兼容性、实体芯片的安全隔离与性能需单独实测。同一 Windows 用户仍能访问其权限允许的进程和文件。

## 在 WSL 验证官方设备码申请

在你已经能运行原版 Codex 的 WSL 终端，进入本项目目录。下面的命令编译并启动独立的 Rust 软件卡探测进程，可能下载依赖并向 OpenAI 创建一次短期授权会话。需要 Rust 1.93 或更新版本、C 编译器和 OpenSSL 开发文件。

```bash
bash rust-card-probe/run.sh
```

启动器获取官方 `rust-v0.170.0` 源码。探测程序链接该版本的 `codex-http-client`，并在编译时直接复用设备码请求、响应解析及认证客户端构造函数。它继承当前 WSL 终端的代理和证书环境，采用 Codex 的默认认证路由。JSON 报告保存在 `runs/`，只输出设备授权标识和用户码是否存在、轮询间隔或脱敏错误类别。验收范围仅包含申请设备码。默认的 `demo.py` 提供独立的离线端到端实验。

## 用官方服务联调

在能运行原版 Codex 的 WSL 交互终端中，从项目目录构建软件卡并启动联调。下列第二条命令会发起真实设备授权，并在用户确认后发出一次订阅推理。请读取本轮终端中显示的用户码，只在官方授权页输入。

```bash
cargo build --manifest-path rust-card-probe/Cargo.toml
python3 -B live_demo.py --card rust-card-probe/target/debug/codex-rust-card-probe
```

若设置过 `CARGO_TARGET_DIR`，请将 `--card` 指向实际生成的二进制。首次构建前需按上节完成一次源码准备。CLI 使用临时配置和本机替代凭据。Rust 软件卡持有真实令牌，并在本轮进程退出时释放内存。真实联调记录脱敏 HTTP 与 APDU 元数据、卡侧换票结果和 SSE 完成状态。
