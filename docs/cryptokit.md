# Enrollment · macOS Apple Silicon

## 个人 Mac 本地构建

在 Apple Silicon 使用 Command Line Tools、Go 和系统 codesign 执行 `scripts/cryptokit.sh signer-build NEW_PATH`。签名标识为 org.anb.alice.signer，开启 Hardened Runtime，拒绝额外 entitlements。先按 [安装指南](signer.md) 固定最终 signer 与独立 pin，再用 Alice CLI 发起 enrollment。CLI 不链接 Swift。不要用临时验收构建注册长期 Identity。

Profile 的 provider 必须是 cryptokit-local-acl。signer 在 file-based Keychain 新建 generic password item，仅信任该 signer。账户名是 sealed pair 的 SHA-256，写入后回读核验。读失败、锁定或签名不匹配时停止，禁止 Always Allow、扩大 ACL、文件 fallback 和导出。相同 identifier 的其他 ad-hoc 构建无法保证访问。普通 CLI 变化不影响 ACL。旧 Data Protection Keychain 构建不能直接复用。

## 选择审批方式

v5.1 开发版要求 Apple Silicon、Secure Enclave 和本机交互式 macOS 会话。执行 `alice identity enroll --help` 查看参数。默认的 `touch-id` 继续使用 `biometryCurrentSet`。无 Touch ID 的 Mac mini 使用新版 CLI 和 signer 1.1.0，在新 Profile 上执行以下测试环境示例。

```sh
alice --profile mini identity enroll --name operator --bob 127.0.0.1:9443 \
  --server-name localhost --ca ./ca.crt --approval-mode device-password
```

核对原生窗口后，只在 macOS 系统认证窗口输入当前用户的登录密码。signer 使用带 `privateKeyUsage` 和 [`devicePasscode`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/devicepasscode) 的 Approval Key，在写入 Keychain 前先验证一次本地签名。密码不经过 Alice 或 Bob。Bob master password 和离线 CA 口令仍各自独立。取消、认证失败或检测到可静默签名时，停止 enrollment。

在管理员安装的 Profile 和由 SHA-256 固定的 sealed pair 内同时记录 `approval_mode`。两者必须匹配，旧记录缺少字段时按 Touch ID 处理。显式空值和未知值会被拒绝。禁用或锁定 Touch ID 不会切换到密码。切换方式需新 enrollment、核验两把公钥、重新签发和轮换 Policy，禁止手改 Profile。更换 ad-hoc signer 前先看[升级流程](upgrade.md)。

## 注册流程

从独立渠道核验单一 ML-DSA-65 CA。使用新环境名或空的 staging 目录。下面是测试环境示例，生产切换前按 Migration Guide 调整环境和地址。

```sh
alice --profile test identity enroll --name operator --bob 127.0.0.1:9443 --server-name localhost --ca ./ca.crt
```

该步骤只创建待注册材料。CryptoKit 生成不可导出的两把 Secure Enclave P-256 Key。TLS 签 CSR 无交互，Approval 使用选定的认证方式。signer 用 SecItemAdd 将设备绑定材料写入本地受限 Keychain。账户名为 pair 的 SHA-256，普通文件中只有 pin 和公开材料。检查原生窗口内的 CN、CA、Approval mode、TLS SPKI、Approval public point 和 sealed pin。通过受信渠道独立核对，不信任终端转述。失败可能留下未注册 Keychain item，不能凭存在性视为注册成功。

Administrator 在离线 CA 环境验证 CSR、见证的 SPKI 和设备后执行下列命令。OFFLINE 保有独立受保护的 CA 与当前 wrapped envelope。证书有效期 90 天。

```sh
bob sign-operator --dir "$OFFLINE" --spki "$SPKI" --out client.crt client.csr
bob inspect client.crt
```

将核对后的证书指纹、SPKI 与 Approval public point 登记到 Bob Policy。Administrator 审核 ~/.anb-v4/profiles/test/ 下的 profile.json、ca.crt、client.csr。核实地址、SAN、CN、provider、version、approval_mode 及 sealed_sha256。只将核验过的 profile.json、ca.crt、client.crt 安装到 /Library/AnB/profiles/test/。文件及父目录必须 root 所有、不可由组或其他人写入、无 symlink 或可写 ACL。不要直接以 root 信任用户可修改的 staging 文件。运行时不从 staging 目录读取凭据。环境切换不影响权限计算。

运行 alice --profile test policy check，核对 version、revision、身份、叶证书摘要和状态。完整验收见 [硬件检查](acceptance.md)。
