# Enrollment · macOS Apple Silicon

## 个人 Mac 本地构建

在 Apple Silicon 使用 Command Line Tools、Go 和系统 codesign 执行 `scripts/cryptokit.sh signer-build NEW_PATH`。签名标识为 org.anb.alice.signer，开启 Hardened Runtime，拒绝额外 entitlements。先按 [安装指南](signer.md) 固定最终 signer 与独立 pin，再用 Alice CLI 发起 enrollment。CLI 不链接 Swift。不要用临时验收构建注册长期 Identity。

Profile 的 provider 必须是 cryptokit-local-acl。signer 在 file-based Keychain 新建 generic password item，仅信任该 signer。账户名是 sealed pair 的 SHA-256，写入后回读核验。读失败、锁定或签名不匹配时停止，禁止 Always Allow、扩大 ACL、文件 fallback 和导出。相同 identifier 的其他 ad-hoc 构建无法保证访问。普通 CLI 变化不影响 ACL。旧 Data Protection Keychain 构建不能直接复用。

## 注册流程

从独立渠道核验单一 ML-DSA-65 CA。使用新环境名或空的 staging 目录。下面是测试环境示例，生产切换前按 Migration Guide 调整环境和地址。

```sh
alice --profile test identity enroll --name operator --bob 127.0.0.1:9443 --server-name localhost --ca ./ca.crt
```

该步骤只创建待注册材料。CryptoKit 生成不可导出的两把 Secure Enclave P-256 Key。TLS 签 CSR 无交互，Approval 使用当前生物识别集合。signer 用 SecItemAdd 将设备绑定材料写入本地受限 Keychain。账户名为 pair 的 SHA-256，普通文件中只有 pin 和公开材料。检查原生窗口内的 CN、CA、TLS SPKI、Approval public point 和 sealed pin。通过受信渠道独立核对，不信任终端转述。失败可能留下未注册 Keychain item，不能凭存在性视为注册成功。

Administrator 在离线 CA 环境验证 CSR、见证的 SPKI 和设备后执行下列命令。OFFLINE 保有独立受保护的 CA 与当前 wrapped envelope。证书有效期 90 天。

```sh
bob sign-operator --dir "$OFFLINE" --spki "$SPKI" --out client.crt client.csr
bob inspect client.crt
```

将核对后的证书指纹、SPKI 与 Approval public point 登记到 Bob Policy。Administrator 审核 ~/.anb-v4/profiles/test/ 下的 profile.json、ca.crt、client.csr。核实地址、SAN、CN、provider、version 及 sealed_sha256。只将核验过的 profile.json、ca.crt、client.crt 安装到 /Library/AnB/profiles/test/。文件及父目录必须 root 所有、不可由组或其他人写入、无 symlink 或可写 ACL。不要直接以 root 信任用户可修改的 staging 文件。运行时不从 staging 目录读取凭据。环境切换不影响权限计算。

运行 alice --profile test policy check，核对 version、revision、身份、叶证书摘要和状态。完整验收见 [硬件检查](approval-acceptance.md)。
