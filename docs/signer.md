# ADR 003 · 稳定的 alice-signer

## 信任边界

Alice CLI 保留帮助、参数、Profile 名、输入与公开结果展示。version、help、gen 本地执行。每次远程请求由 CLI 启动固定的 /Library/AnB/bin/alice-signer。signer 持有整条 mTLS Session，拒绝外部 TLS transcript、任意签名或解密请求。它从 /Library/AnB/profiles/NAME 读取 Administrator 固定的 profile.json、ca.crt 和 client.crt，按 sealed_sha256 读取 Keychain，核对证书公钥。启动路径、目录链、owner、mode、ACL、签名、Hardened Runtime 与独立 SHA-256 pin 均需通过检查。安装只接受 root:wheel 0755 的本地 signer，不接受 Symlink、调试 entitlement、PATH 或环境替换。

同 UID 的程序可直接调用 signer。CLI 的名称、签名、Parent PID 和环境不授予权限。Bob 校验证书、Identity、配额、Allowlist 与隔离条件。signer 用 access.Call 核对实际 TLS Channel、Identity、Operation、Target、Parameters、Nonce、时限、Revision 和 Snapshot，使用已验证的 Challenge 和本地 Profile 环境生成原生确认。每次明确确认后独立使用新的 LAContext 和绑定 biometryCurrentSet 或 devicePasscode 的 Approval Key。Bob 在锁内复查实时 Policy、Vault Snapshot、Proof 和单次消费。客户端不能独立证明 Bob 的存储状态或用户意图。

## IPC v1

fd 0–2 保留标准流。fd 3 是请求管道，fd 4 是响应管道，fd 5 只监测调用方退出。三者均为匿名管道，设 close-on-exec，signer 清理其他继承的非 CLOEXEC FD。每个方向仅接受一个 uint32 big-endian 长度、一个严格 UTF-8 JSON 和 EOF。请求上限 2 MiB，响应上限 8 MiB，Bob 原有更小的请求限制仍生效。拒绝空帧、重复或未知字段、大小写别名、null、多帧和多余参数。只允许显式业务操作。请求读取 10 秒、业务处理 190 秒、响应写入 5 秒，CLI 总时限 210 秒。CLI 退出会取消 signer，无法撤销 Bob 已提交的操作。超时或响应丢失后按 RetrySafety 返回 OUTCOME_UNKNOWN 或连接失败，不自动重试。禁止记录 IPC 内容。

```json
{"version":1,"operation":"reveal","profile":"prod","key":"dev.example"}
```

signer 自行填入 Wire 401 和 Interactive Terminal。IPC 与 Wire 独立演进。旧 signer 不支持新 operation 或 IPC 代际时返回 this operation requires a newer alice-signer。新增 CLI 格式和已有业务的组合不需要升级 signer。新增签名语义、原生确认内容、交付方式或协议能力必须重新评估 signer。

| 操作 | 数据流 |
|---|---|
| status、list、has、metadata、audit、doctor | 仅返回显式公开 Result，doctor 额外报告设备、Profile 和 Keychain 能力 |
| create、overwrite、import、delete | 新值经私有管道提交，响应不含值。仅 create 免审批 |
| exec | 只提交已注册 ID，Bob 控制上游、Secret、参数与输出，无需交互审批 |
| reveal | signer 固定并复查同一前台 TTY，安全转义后显示一次，IPC 仅返回成功状态 |
| template、write | 隔离控制台和审批，signer 持有目标目录 FD，在该目录以 0600 原子替换 |
| run、shell | 隔离控制台和审批，signer 复查可执行文件，直接执行绝对路径。只有被批准的目标进程接收指定环境变量 |
| read、redact、scan | 隔离控制台和审批，signer 直接向复查过的前台终端写入处理结果 |
| enrollment | 独立交互入口生成新 Dual Key 和待审核 CSR，不能通过业务 IPC 操作。证书、Policy 和吊销由离线 Administrator 处理 |

标准流由调用方提供。PTY、录屏、scrollback 和同 UID 进程仍可能保留已授权的输出。仅批准自己刚发起的操作。隔离控制台必须真正控制文件系统、进程、工作目录和可执行文件，路径复核不能防御已失陷的 OS。CLI 可见用户提交的新值，避免把 Secret 写入命令行。参阅 [Threat Model](../SECURITY.md) 与 [终端边界](terminal-reveal.md)。

## 构建和安装

从已审查源码在 Apple Silicon 使用 Command Line Tools 和 Go 构建，无需 Developer 订阅或完整 Xcode。signer 使用独立版本、trimpath、禁用 VCS stamp、去除 Go build ID、固定 identifier、ad-hoc signing、Hardened Runtime 和无时间戳签名。构建脚本拒绝已存在的 signer 输出。普通 CLI 构建不需要 Swift。保留已安装的签名原件，不能依赖重构建恢复 CDHash。

```sh
mkdir -p bin
go build -o bin/alice ./cmd/alice
scripts/cryptokit.sh signer-build bin/alice-signer
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/bob ./cmd/bob
```

使用 Release 中的 scripts/install.sh 和 scripts/alice。安装前须从独立可信渠道核对安装工具、launcher、CLI 与 signer 的 SHA-256。将已审查副本放进 Administrator 保护的 staging 目录。禁止以 root 直接执行用户可写的工作树。下列变量指向已核验的副本和独立记录的摘要。首次安装不覆盖同名 signer 或 launcher。

```sh
sudo "$INSTALL" signer-init "$SIGNER" "$SIGNER_SHA256"
sudo "$INSTALL" launcher-init "$LAUNCHER" "$LAUNCHER_SHA256"
sudo "$INSTALL" cli "$CLI" "$CLI_SHA256"
/Library/AnB/bin/alice doctor --installation
```

独立 pin 为 /Library/AnB/alice-signer.sha256。稳定 launcher /Library/AnB/bin/alice 读取 root 保护的 /Library/AnB/cli.sha256，在执行前校验 bin/alice-完整摘要。日常使用该 launcher 作为 alice。安装流程仅运行版本及离线安装检查。普通用户执行 alice doctor 后才连接 Bob，验证 Keychain、Secure Enclave、注册、Wire 与 Policy revision。诊断无需交互审批。新版 CLI 先在本地核对 signer 版本。signer 1.1.0 通过 doctor-approval 返回 approval_mode 和可用性，只向 Bob 发送一次 status 请求。旧版 doctor 响应保持原样。

## 首次从单体 401 迁移

1. 先完成[隔离测试和所选模式的实机验收](acceptance.md)。保留原 Alice、公开 Profile、容器定义、镜像、脚本和受保护 pin。确认备份可恢复，冻结业务写入，记录当前 Vault 和 Envelope 摘要、Key 数、Epoch、Policy 与吊销集合。
2. 在隔离环境验证 Bob 支持 Terminal Reveal，再切换至核验过的镜像。保持原 Volume、端口、UID、安全选项与唯一 writer，不迁移或重建 Vault。验证旧客户端查询。此次 signer 拆分不要求进一步变更 Bob。
3. 安装固定 signer 和 CLI，使用 [Enrollment](cryptokit.md) 的独立 staging 名称如 prod-next 和 operator CN，核对可信原生窗口中的 CA、Bob 地址、Approval mode、TLS SPKI、Approval 公钥与 sealed pin。由离线 Administrator 签发新证书。不要复用或修改旧 Keychain item。
4. 在维护窗口通过更高 revision 的 policy-apply 替换唯一 operator。当前 revision 2 时新 revision 至少为 3。保留历史吊销项，并在这一次变更中吊销原叶证书。401 不允许新旧 operator 同时注册，也不允许替换后再补吊销。保持 Executor、配额、隔离规则不变。安装核验后的公开 Profile 到 prod，核对证书与 Policy。
5. 将 deployment.sh 作为受保护的 /Library/AnB/scripts/deployment.sh 安装，目录及文件 root 所有，禁止用户写、Symlink 和额外 ACL。/Library/AnB/deployment 是 root 保护的单行文本，空格分隔完整容器 ID、sha256:镜像ID、operator 叶证书 SHA-256、最低 revision。用实际核验值，不要沿用旧证书或容器 ID。anb-start.command 仍核对原 Volume、创建时间、端口、TTY、身份与配额。使用 --check 先验证。完整备份使用受保护 Release 中的 scripts/vault.sh backup-all。保留 Go module 及 scripts/backup，先在隔离环境验证恢复。
6. 验证 doctor、policy check、Metadata、已授权测试 Key、旧证书拒绝、审计和 Vault 完整性再开放写入。单独切换用户入口，不自动改写任何调用工具的权限或配置。

## 三种升级和回退

**只改 CLI**。构建并核验新文件。以下命令只切换 CLI manifest，保留 signer、证书、ACL、Profile、Bob、Policy 与数据。使用完整 SHA-256 回退到先前已安装的分离版 CLI。

```sh
sudo "$INSTALL" cli "$NEW_CLI" "$NEW_SHA256"
alice doctor --installation
alice doctor
sudo "$INSTALL" rollback "$PREVIOUS_SHA256"
```

**只改 Bob**。先验证 Wire 401、Terminal Target、错误代码和快照锁兼容性。按单 writer 顺序替换容器并更新 deployment 的容器、镜像 pin。保持同一 Vault、签名器与 Identity。回退到兼容镜像时同步恢复对应容器和镜像 pin，不能回滚 Policy 或 Vault。旧 8d3ff23d18c6 不支持终端 reveal。

**变更 signer**。独立 Administrator 维护窗口。相同 identifier 并不能授权新 CDHash。没有验证过能保持等强 ACL、无双重信任且可原子回退的迁移方法。默认按新 Dual Key、重新 enrollment、签发和登记处理。保留原件，在客户端停用期间由 Administrator 复核并更换固定文件和独立 pin，重新验证安装。禁止 Always Allow、放宽 ACL、导出 sealed state 或文件私钥。CLI 安装脚本无权自动执行此流程。

切换 Identity 前可恢复旧文件、Profile 与旧服务。旧证书被吊销后，不能靠恢复旧二进制重新启用它。需要恢复旧 signer 或单体时，用已核验原件重新登记并以更高 revision 吊销替换中的证书。不得降低 revision 或删除吊销项。
