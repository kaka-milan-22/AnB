# AnB v5 · Single Identity

Alice 是唯一受支持的客户端，Bob 是唯一授权中心。每个环境注册一个 Identity。同一 UID 下的用户、脚本和 AI 工具使用相同的命令和权限。当前源码使用 **wire / Policy 401**，首次从单体 Alice 迁移需重新 enrollment，之后兼容的 CLI 可独立升级。

## v5.1.0

[下载与校验](https://github.com/kaka-milan-22/AnB/releases/tag/v5.1.0) · [版本记录](CHANGELOG.md) · [升级与回滚](docs/upgrade.md) · [裸机恢复](docs/disaster-recovery.md)

**v5.1.0** 在 Apple Silicon Mac 上新增 [Device Password](docs/cryptokit.md)。无 Touch ID 的 Mac mini 可在新设备 enrollment 时指定 `--approval-mode device-password`，通过 macOS 系统窗口输入登录密码。默认仍为 Touch ID。需要新版 Alice 和 signer 1.1.0。未在无 Touch ID 的 Mac mini 上实测，正式使用前请完成 [Mac mini 实机验收](docs/acceptance.md)。Windows 和 Linux 仅预留 [Provider 接口](docs/roadmap.md)。

Key 保留原名并严格区分大小写。`OPENAI_API_KEY`、`openai_api_key` 和 `OPENAI-API-KEY` 可以同时存在。支持 `KEY` 和 `NAMESPACE.KEY`，每段允许 ASCII 大小写字母、数字、下划线和内部连字符，完整名称最多 128 字节。旧 Key 原样保留，无需迁移 Vault。

```text
Alice CLI → IPC v1 → alice-signer → mTLS / Wire 401 → Bob
```

| 操作 | 授权 |
|---|---|
| status、list、has、Metadata、脱敏 audit、新增 | mTLS，无需审批 |
| exec | Bob 注册的固定 Executor ID，未命中直接拒绝 |
| 覆盖、删除、reveal、import | 原生确认 + 每次独立使用已登记的 Touch ID 或 Device Password |
| 文件和进程明文操作 | 额外要求 isolated_console |
| Policy、证书和 Allowlist | 离线 Administrator |

macOS arm64 提供硬件客户端。Bob 支持 Linux arm64 和 amd64。Wire 401 是协议编号，与产品版本独立。旧 Wire 4 部署先读 [迁移指南](docs/operations.md)，备份并验证恢复。兼容的 CLI 可以独立升级。**不要直接覆盖已绑定 Keychain ACL 的 signer**。同版本重新构建也可能改变 CDHash。

## 安装与升级

**首次安装**　先独立核对 SHA256SUMS 的摘要和对应平台归档，再解压到 Administrator 保护的目录。按顺序准备 [Docker Bob](docs/docker.md)、[Policy](docs/configuration.md)、[signer 与 CLI](docs/signer.md) 和 [Enrollment](docs/cryptokit.md)。macOS 包采用 ad-hoc 签名，未经 notarization。核对包内 `alice-signer.sha256` 与独立记录的 signer 摘要。

**从 v5.0.5 升级**　使用 Device Password 需要更换 signer 并重新 enrollment。先验证完整备份和隔离恢复，再按[升级与回滚](docs/upgrade.md)核对新公钥、签发证书和轮换 Policy。只更新 CLI 即可使用新的 list 默认范围。

**从 v5.0.3 升级**　Alice、signer 和 Bob 都会检查 Key。旧 signer 1.0.1 不支持新名称。请按[升级与回滚手册](https://github.com/kaka-milan-22/AnB/blob/v5.0.5/docs/upgrade.md)安排 Administrator 重新 enrollment，确认三者都升级后再写入新名称。macOS arm64 Release 同时是恢复工具包。独立保管包的 SHA-256、age identity、Bob 和 CA 口令、Google 账户恢复方式。

**更早版本**　signer 1.0.0 会丢弃部分错误分类。更换 signer 前先核对[兼容性](docs/cli-messages.md)和[迁移流程](docs/signer.md)。

## CLI

从 v5.1.0 开始，`alice list` 和 `alice list --json` 只列出 `default` Namespace。已发布的 v5.0.5 安装包默认列出全部 Namespace。需要跨版本保留全量结果的脚本请显式加 `-a`。

```sh
alice status
alice policy check
alice list                   # 只列出 default Namespace
alice list -a                # 所有 Namespace，显示完整 Key，同 --all
alice list -ns dev           # 同 alice list --namespace dev，只显示短名称
alice list --namespace default  # 只列出没有前缀的 Key
alice list --namespace dev --json  # 筛选 dev，JSON 保留完整 Key
alice list --json            # 只返回 default Namespace
alice list -a --json         # 返回所有 Namespace，保留完整 Key
alice list --help            # 所有参数和示例
alice has dev.example
alice get dev.example
alice set dev.example
alice set OPENAI_API_KEY
alice has OPENAI_API_KEY
alice audit
alice exec --operation github-api
alice get --reveal dev.example
alice set --force dev.example
alice rm dev.example
alice --profile test status
```

[`alice list`](docs/cli-messages.md#alice-list) 精确匹配 Namespace。`dev` 不会匹配 `Dev`、`development` 或 `devops`。筛选 `dev` 时，`dev.API_Key` 的文本输出为 `API_Key`，JSON 保留 `dev.API_Key`。`--namespace` 与 `--all` 互斥，`--json` 可放在筛选参数前后。空结果正常退出。Alice 仅在本地筛选一次 `list` 返回的 Metadata，授权范围不变。

默认环境为 `prod`。仅 `--profile NAME` 选择其他环境，忽略旧 `ANB_PROFILE`。普通 get 返回 Metadata。只有明确的 `key not found` 才能确认 Key 缺失，其他非零退出需按[错误分类](docs/cli-messages.md)排查。set 交互读取新值，也可使用 `--stdin` 或 `--generate`。新增只允许 insert，覆盖只允许替换已有项。exec 的 ID 必须由 Administrator 在 Bob 注册。敏感操作每次显示原生确认窗口并要求使用已登记的认证方式。收到 OUTCOME_UNKNOWN 后先核对结果，不要自动重试。

`alice get KEY --reveal` 与 `alice get --reveal KEY` 等价。核对原生窗口并完成系统认证后，结果只在当前前台终端显示一次。三路标准流必须属于同一交互式 TTY。请留意 scrollback 和受其他程序控制的 PTY。升级前阅读 [终端输出与 401 兼容性](docs/terminal-reveal.md)，只有持有 Keychain ACL 的 signer 更换构建才涉及硬件凭据迁移。

## 独立构建

日常入口是纯 Go Alice。每次远程操作只启动一次固定路径的 alice-signer，通过私有管道发送单个 IPC v1 请求。signer 负责 Profile、Keychain、Secure Enclave、原生确认、完整 mTLS 和敏感结果交付。Bob 继续强制 Wire 401 授权。help、version、gen 留在本地。

```sh
mkdir -p bin
go build -o bin/alice ./cmd/alice
scripts/cryptokit.sh signer-build bin/alice-signer
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/bob ./cmd/bob
```

仅更新 CLI 时只运行第一条 go build。signer-build 要求新输出路径，使用 Apple Silicon、Command Line Tools 和系统 codesign，无需 Apple Developer 订阅。构建不会安装。先阅读 [首次迁移与日常升级](docs/signer.md)。禁止部署测试 overlay、anb_v3_test 或未核验的构建。

```sh
alice version
alice doctor --installation
alice doctor
go test ./...
go test -race ./...
go vet ./...
scripts/cryptokit.sh local-test ./internal/hardware ./cmd/alice ./cmd/alice-signer
```

## 运维与排障

| 任务 | 文档 |
|---|---|
| 备份、恢复与年度演练 | [加密备份](docs/backup.md) · [灾备手册](docs/disaster-recovery.md) |
| 启动与诊断 | [Bob 日志和密码提示](docs/bob-logging.md) · [CLI 错误](docs/cli-messages.md) |
| 理解授权边界 | [架构图](docs/Architecture.html) · [Threat Model](SECURITY.md) · [授权矩阵](docs/ADR-001.md) · [Approval](docs/ADR-002-approval-ux.md) |
| 自动化和测试 | [Agent 使用规范](docs/agents.md) · [隔离测试与硬件验收](docs/acceptance.md) |

遇到连接问题，先运行 `alice doctor --installation` 检查签名与 IPC，再运行 `alice doctor` 核对硬件、Profile 和连接。Profile 保护检查失败时，核查父目录的 Administrator 所有权与 ACL。Bob 已停止时，从交互终端运行 `scripts/anb-start.command`。遇到 checkpoint 不匹配或恢复中断时，停止写入，按灾备手册处理。
