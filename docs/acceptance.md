# 401 验收

独立 signer 的设备、Docker 及 CLI 回退验收见 [验收记录](signer-acceptance.md)。

在源码隔离目录按 README 执行完整 Go、Race、Vet 和 CryptoKit tagged 测试。internal/access 使用临时 CA、内存模拟签名、loopback mTLS、临时 Vault 和模拟 HTTP transport。检查操作矩阵、缺失 Proof、错误签名、过期、跨请求及跨操作复用、参数和快照变化、并发插入、旧 wire、吊销、配额和 OUTCOME_UNKNOWN。检查无效 Allowlist 不使用旧缓存、未授权字段和票据均拒绝。cmd/bob 使用临时材料验证密文迁移和状态锁。测试不操作生产服务。

升级测试验证旧 checkpoint 到新 Policy 的转换、吊销传递、Vault 字节相等、同代配置回退和拒绝混用。实际旧二进制整套恢复仍须在隔离环境独立演练。硬件 UI、签名、Docker 部署与外部 API 不由上述测试证明。见 [人工验收](approval-acceptance.md)。
