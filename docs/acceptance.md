# 401 验收

## 自动化验收

在源码隔离目录按 README 执行完整 Go、Race、Vet 和 CryptoKit tagged 测试。internal/access 使用临时 CA、内存模拟签名、loopback mTLS、临时 Vault 和模拟 HTTP transport。检查操作矩阵、缺失 Proof、错误签名、过期、跨请求及跨操作复用、参数和快照变化、并发插入、旧 wire、吊销、配额和 OUTCOME_UNKNOWN。检查无效 Allowlist 不使用旧缓存、未授权字段和票据均拒绝。cmd/bob 使用临时材料验证密文迁移和状态锁。测试不操作生产服务。

升级测试验证旧 checkpoint 到新 Policy 的转换、吊销传递、Vault 字节相等、同代配置回退和拒绝混用。实际旧二进制整套恢复仍须在隔离环境独立演练。硬件 UI、签名、Docker 部署与外部 API 不由上述测试证明。硬件验收步骤见下文。

在独立的 arm64 Docker 测试机上运行以下命令。冷恢复测试会创建合成归档、移除测试镜像、从归档重新加载镜像，并在隔离 Volume 验证 Policy 轮换和 Bob 启动。它不会代替真实设备的 Touch ID 验收。

```sh
uv run --no-project --python 3.13 scripts/test-backup-sets.py
uv run --no-project --python 3.13 scripts/test-anb-recovery.py
```

## Signer 与 CLI 回滚

使用临时 CA、独立 Bob Volume 和测试 Profile。Docker 测试使用独立核验的本地 Image ID 设置 `ANB_TEST_IMAGE`。测试构建仅用于隔离环境。

记录正式 signer 和 CLI A 的 SHA-256、CDHash、证书指纹和 Policy revision。在测试账户完成一次 enrollment，验证连接、新增、Metadata 查询，取消覆盖后确认原 Metadata 未变。用 Administrator 安装工具切到不同构建的 CLI B，再回退至 A，每次都复核相同的 signer、证书、revision 和 Bob 实例。期间不应出现重复 enrollment、ACL 变更或新 Keychain item。

## 无 Touch ID 的 Mac mini 人工验收

在独立 Apple Silicon Mac mini 的测试账户中设置登录密码，不连接 Touch ID 键盘。在本机 GUI 会话执行以下命令。此测试不读取生产 Profile，不把 sealed pair 保存到 Keychain，使用临时 CA、loopback Bob 和合成值。

```sh
out=$(mktemp -d)
scripts/cryptokit.sh build -o "$out/smoke" ./scripts/cryptokit-smoke &&
  "$out/smoke" --approval-mode device-password --ux
```

首次创建 Approval Key 时核对 Device Password，预期一次系统密码认证。随后 CSR、TLS、create 和查询应静默完成。overwrite、reveal、delete 各需独立确认和一次 macOS 登录密码，合计四次密码认证。连续操作也必须各自认证。检查密码只由系统收取，值不打印。另在配有 Touch ID 或 Apple Watch 的测试机上排除其他认证方式。任何静默成功或替代认证均不通过验收。

分别取消确认、取消系统提示、输入错误密码和等待过期。确认无有效 Proof、无明文交付、Vault 未被该操作修改。按[注册流程](cryptokit.md)在独立环境继续验收真实 Keychain、重启、改密、import、锁定、换机恢复和旧凭据吊销。用 `alice --profile mini doctor` 核对模式与可用性。自动化和离屏 UI 测试不能证明真实密码提示次数。

## Touch ID 人工验收

在独立 GUI 测试账户、Apple Silicon 与已配置 Touch ID 的 Mac 上执行。不要使用生产 Profile、Vault、端口、凭据或 Keychain。记录 macOS、签名、构建、提示次数、审计结果和失败后的 Vault 摘要，不记录值。

```sh
out=$(mktemp -d)
scripts/cryptokit.sh build -o "$out/smoke" ./scripts/cryptokit-smoke
"$out/smoke" --ux
```

smoke 使用内存 sealed pair、临时 CA 和 loopback Bob，不验证正式 Keychain group。确认 enrollment 窗口后，CSR、TLS、create、status、list、has、audit、metadata 均应零 Touch ID。overwrite、reveal、delete 每次应有一次原生确认、一次 Touch ID。连续批准两次也必须重新验证。检查操作、Key、目标、影响和倒计时。smoke 不打印明文。

本地构建额外运行 `scripts/local-acl-check/check.sh`。它创建并删除临时 file-based Keychain，只用合成字节。验证原程序跨进程读取成功、相同 identifier 的不同构建读取失败、锁定后拒绝、解锁后恢复。此测试不向默认 Keychain 写入。运行前请注意系统可能暂时登记该临时 Keychain。随后用安装路径的本地 Alice 在独立测试账户验证实际 enrollment、重启和签名升级。不要接受任何要求更改 ACL 的弹窗。

按 [Enrollment](cryptokit.md) 在独立测试环境核对本地 signer 的签名及 pin，确认不同 CDHash 的副本无法恢复同一 Keychain item。测试 alice --profile test get --reveal dev.example 只在当前交互式终端显示一次结果，重启 Alice 后 TLS 仍无提示。测试环境注册固定 github-api，使用合成上游测试或受控测试服务验证命中与未命中均零提示，不泄露响应体。检查错误 ID、额外参数、损坏 Policy 与旧 approve 不触发 UI。

分别测试取消窗口、Escape、关闭、Touch ID 取消、失败、锁定、超时与 Bob 重启。每次用合成 overwrite 或 delete 验证旧值和 Epoch 未变，无密码 fallback、无复用、无自动重试。在专用可重置测试设备验证变更指纹集合后旧 Approval 无效。隔离控制台另验文件路径和完整命令，普通工作站必须直接拒绝隔离操作。

## Terminal reveal 验收

使用独立 test 环境和合成值，禁止在生产 Profile 测试。先执行 `alice --profile test get dev.example`，确认仅返回 Metadata 且无认证。分别执行 `alice --profile test get --reveal dev.example` 和 `alice --profile test get dev.example --reveal`。每次核对原生确认中的 Reveal Secret、dev.example、Interactive Terminal、test 与 scrollback 风险提示，窗口中不得出现值。每次确认后独立 Touch ID 一次，终端只出现一行，不出现明文窗口、JSON 或 Clipboard 写入。

用合成值测试 ESC、OSC 52、换行和 Unicode。取消窗口、取消 Touch ID、失败、锁定或超时均无明文。分别追加 `>/dev/null`、`2>/dev/null`、`</dev/null`、`| cat` 或使用 Command Substitution，确认非零退出、无窗口、无 Touch ID、无对应 Bob 请求。用不存在的 Key 验证已认证 operator 得到 key not found 且无审批。检查 Audit 仅记录结果，不含原值或编码。仅批准自己主动发起的请求，参阅 [PTY 边界与回滚](terminal-reveal.md)。
