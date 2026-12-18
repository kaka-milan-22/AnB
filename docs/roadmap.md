# AnB 开发计划

## v5.1 · 跨平台统一审批

**第一阶段仅实现 Apple Silicon Mac。** `main` 已加入 [Device Password enrollment](cryptokit.md)、Profile 绑定、逐次审批、诊断和换机恢复。尚未发布，待在无 Touch ID 的 Mac mini 上完成[实机验收](acceptance.md)。Windows 和 Linux 暂时只保留 `hardware.Provider` 接口，缺少原生实现时拒绝 enrollment 和签名。

### 用户体验

| 认证模式 | 适用场景 | 每次敏感操作 |
|---|---|---|
| Touch ID | 已配置 Touch ID 的 Mac | 核对操作后，通过 Touch ID 授权 |
| Device Password | 无 Touch ID 的 Mac mini，Windows 和 Linux 待实现 | 核对操作后，在系统认证窗口输入当前用户的登录密码 |

在 enrollment 时明确选择模式，由 Administrator 核对后固定到受保护的 Profile 和对应的 Approval Key。现有 Touch ID Profile 保留原行为。切换模式需要重新 enrollment 和轮换凭据。运行时禁止通过参数、环境变量或认证失败自动切换模式。

### 统一实现

1. **Alice CLI** 在各平台提供一致的 enrollment、Help 和错误提示。`alice doctor` 显示已登记的模式、硬件能力和不可用原因。系统登录密码仅由操作系统处理，Alice、alice-signer 和 Bob 均不得接收、记录或保存密码。Bob master password 和离线 CA 口令用途不变。
2. **alice-signer** 共用一套 Go 审批流程。校验 Bob Challenge 后展示操作、Key、目标和影响。平台适配层负责系统认证、受保护的密钥存储和单次签名。认证必须绑定本次 Approval Key 签名，禁止把可复用的认证成功标志当作签名授权。保留独立的 TLS Key 和 Approval Key。
3. **Bob** 继续统一验证 mTLS、Policy、Challenge、Nonce、有效期和签名。沿用[授权矩阵](ADR-001.md)，查询和普通新增不增加审批，覆盖、删除、import 和 reveal 逐次审批，隔离操作继续要求 `isolated_console`。目标是兼容 Wire 401、IPC 1 和现有 Vault。签名只能证明持钥，不能让 Bob 远程判定用户使用了哪种认证方式。

### 平台验证

| 平台 | 需要验证的实现路径 | 验收重点 |
|---|---|---|
| macOS | Secure Enclave、Keychain 和 [devicePasscode](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/devicepasscode) | 在没有指纹和外接 Touch ID 的 Mac mini 上完成注册、恢复和逐次签名。另验有指纹或 Apple Watch 时也只能使用密码。 |
| Windows | 系统账户认证与 TPM 支持的签名密钥 | 验证当前账户、硬件密钥和本次请求的绑定。[Windows Hello](https://learn.microsoft.com/windows/apps/develop/security/windows-hello) 的 PIN 或生物认证不能代替登录密码验收，排除纯软件密钥回退。 |
| Linux | 系统认证代理、PAM 与 TPM 2.0 | 验证当前账户的密码认证只授权本次签名。排除 [polkit 缓存授权](https://polkit.pages.freedesktop.org/polkit/polkit.8.html)、其他管理员代验和任意同 UID 进程直接调用密钥。 |

上述路径均需实机验证。平台无法保证指定认证方式、硬件密钥保护或逐次授权时，明确报告不支持并拒绝该模式。禁止静默改用其他认证方式、文件私钥或无人值守审批。

### 验收清单

- [ ] 用同一套合成数据和测试向量验证三端的命令、错误语义、审批内容和签名验证。拒绝请求篡改、跨操作复用、重放和过期 Challenge。
- [ ] 三端分别完成首次 enrollment、重启、正常操作、改密和换机恢复。连续两次敏感操作必须各自认证，旧设备凭据在轮换后失效。
- [ ] 取消、密码错误、超时、锁定、缺少可信交互会话或硬件不可用时，不提交有效 Proof、不修改 Vault、不交付明文。
- [ ] 在原有 Touch ID 设备上回归测试，确认禁用或锁定 Touch ID 不会触发 Device Password。同步更新 CLI Help、安装、迁移、灾备与[硬件验收](acceptance.md)文档。
