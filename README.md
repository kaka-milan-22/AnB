# AnB v5 · Single Identity

Alice 是唯一受支持的客户端，Bob 是唯一授权中心。每个环境注册一个 Identity。同一 UID 下的用户、脚本和 AI 工具使用相同的命令和权限。当前源码使用 **wire / Policy 401**，首次从单体 Alice 迁移需重新 enrollment，之后兼容的 CLI 可独立升级。

## v5.0.3

[下载与校验](https://github.com/kaka-milan-22/AnB/releases/tag/v5.0.3) · [Docker](docs/docker.md) · [备份与恢复](docs/backup.md) · [升级说明](docs/release.md)

```text
Alice CLI → IPC v1 → alice-signer 1.0.1 → mTLS / Wire 401 → Bob
```

| 操作 | 授权 |
|---|---|
| status、list、has、Metadata、脱敏 audit、新增 | mTLS，免 Touch ID |
| exec | Bob 注册的固定 Executor ID，未命中直接拒绝 |
| 覆盖、删除、reveal、import | 原生确认 + 每次独立 Touch ID |
| 文件和进程明文操作 | 额外要求 isolated_console |
| Policy、证书和 Allowlist | 离线 Administrator |

macOS arm64 提供硬件客户端。Bob 支持 Linux arm64 和 amd64。Wire 401 是协议编号，与产品版本独立。旧 Wire 4 部署先读 [迁移指南](docs/operations.md)，备份并验证恢复。兼容的 CLI 可以独立升级。**不要直接覆盖已绑定 Keychain ACL 的 signer**。同版本重新构建也可能改变 CDHash。

### 从 v5.0.2 升级

使用 [upgrade.sh 和 rollback.sh](docs/upgrade.md) 管理标准 OrbStack 部署。保留现有官方 signer 1.0.1。CLI 和 Bob 可分别升级，无需重新 enrollment。macOS arm64 Release 同时是离线恢复包。请独立保管包的 SHA-256，以及 age identity、Bob 和 CA 口令、Google 账户恢复方式。

[安装](docs/installation.md) · [升级](docs/upgrade.md) · [完整备份](docs/backup.md) · [裸机恢复](docs/disaster-recovery.md) · [年度演练](docs/annual-drill.md) · [排障](docs/troubleshooting.md)

[架构](docs/architecture.md) · [安全边界](docs/security.md) · [CLI 用法](docs/cli.md)

### 从 v5.0.0 升级

只更新 CLI 即可获得英文终端提示。要让 `alice has dev.test` 和 `alice get dev.test` 对缺失的 Key 都返回 `alice: key not found: dev.test`，需要 Bob v5.0.1 和 signer 1.0.1。旧 signer 已丢弃的错误原因无法恢复，CLI 会返回 `alice: operation refused`。两种结果均以非零状态退出，不会触发 Touch ID 或额外查询。

升级 signer 前先验证备份和恢复，保留旧 signer 原件。新 CDHash 需要安排新的 Dual Key enrollment、离线签发和更高 revision 的 Policy 切换，同时吊销旧凭据。Vault 格式、Wire 401、IPC 1 和 Executor Allowlist 保持不变。详见 [错误分类与升级](docs/cli-messages.md) 和 [signer 安装](docs/signer.md)。

## CLI

```sh
alice status
alice policy check
alice list                   # 默认每行一个 Key，管道和重定向相同
alice list --json            # 需要结构化输出时显式指定
alice has dev.example
alice get dev.example
alice set dev.example
alice audit
alice exec --operation github-api
alice get --reveal dev.example
alice set --force dev.example
alice rm dev.example
alice --profile test status
```

默认环境为 `prod`。仅 `--profile NAME` 选择其他环境，忽略旧 `ANB_PROFILE`。普通 get 返回 Metadata。set 交互读取新值，也可使用 `--stdin` 或 `--generate`。新增只允许 insert，覆盖只允许替换已有项。exec 的 ID 必须由 Administrator 在 Bob 注册。敏感操作每次显示原生确认窗口并使用 Touch ID。收到 OUTCOME_UNKNOWN 后先核对结果，不要自动重试。

`alice get KEY --reveal` 与 `alice get --reveal KEY` 等价。核对原生窗口并通过 Touch ID 后，结果只在当前前台终端显示一次。三路标准流必须属于同一交互式 TTY。请留意 scrollback 和受其他程序控制的 PTY。升级前阅读 [终端输出与 401 兼容性](docs/terminal-reveal.md)，只有持有 Keychain ACL 的 signer 更换构建才涉及硬件凭据迁移。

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

## 运维文档

[Architecture](docs/Architecture.html) · [Threat Model](SECURITY.md) · [ADR 和授权矩阵](docs/ADR-001.md) · [Approval](docs/ADR-002-approval-ux.md) · [Policy](docs/configuration.md) · [Enrollment](docs/cryptokit.md) · [Migration 和 Rollback](docs/operations.md) · [自动化](docs/agents.md) · [验收](docs/acceptance.md)

[Bob TLS 日志分级、密码提示、Docker 升级和 Rollback](docs/bob-logging.md)
