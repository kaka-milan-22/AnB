# 人工验收 · 仅测试设备和合成数据

当前使用独立 signer，先完成 [隔离验收](signer-acceptance.md)，再在独立账户执行下列 Touch ID 步骤。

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
