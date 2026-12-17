# Migration 与 Rollback

从单体 Wire 401 升级或仅变更 CLI 时按 [signer 迁移指南](signer.md) 执行，禁止重复迁移 Vault。以下跨代迁移步骤仅适用于相应旧版本。

## 准备

以下均为 Administrator 人工执行步骤。禁止原地试验。先在隔离副本完成演练，使用独立服务账户、独立端口和测试 Identity。保护 Docker daemon、服务目录与备份，限制出站流量。旧生产 Alice  的 TLS ACL 要求生物认证，无法直接满足新设计。旧 Approval 即使已绑定 biometryCurrentSet，也可能有同 UID 可读的 sealed 副本。此次升级强制重建两把 Key，禁止复用。迁移不重新加密 Vault。

1. 登记旧 Human、Agent 及所有独立客户端的 leaf fingerprint、TLS SPKI、历史 revoked、旧 revision、Executor 定义与使用方。记录 vault.json、envelope.json、policy.json 与 policy.sha256 的独立完整性摘要、存量 Key 数和 Epoch。保护所有历史解密所需的 wrapped keys、服务证书和完整备份，离线 CA 单独保管。
2. 依 [Enrollment](cryptokit.md) 生成新 Key 和 CSR，签发带 401 标记的 client.crt，准备独立受保护的 prod Profile。不要覆盖旧安装。按 [Policy 模板](configuration.md) 新建更高 revision，删除旧 scope，只登记一个新 Identity。revoked 必须包含历史集合和每个旧 Identity 的 leaf 及 TLS SPKI 两个摘要。旧 codex-prod、claude-prod、human 等 Profile 不再使用。先以空 executors 上线，再逐项审查所需的固定操作。旧 ticket 授权没有自动转换路径。
3. 在维护窗口冻结所有写入，停止旧服务后制作一致性快照。恢复到新的 SERVICE 目录，保留原始加密 Vault、envelope、Bob 证书、服务私钥、公开 CA、旧 Policy 和配套 checkpoint。禁止把 CA 私钥放进 SERVICE。目录 0700、敏感文件 0600，归服务账户所有。不要让两个 Bob 共享可写卷。

## 离线切换

```sh
bob policy-check ./next.json
bob policy-upgrade --dir "$SERVICE" ./next.json
```

policy-check 只做新 Schema 校验。policy-upgrade 需要管理员 TTY、master password、显式确认、Policy 排他锁和服务状态锁。它检查旧 checkpoint、版本、revision、吊销历史和新旧 Key，安装新 Policy 和 pin。普通 policy-apply 不接受旧 checkpoint。升级仅修改 Policy 对，不改 Vault。新建空环境使用 bob ca init 与 bob init 在离线目录生成材料，将服务所需文件单独移交，使用 bob migrate-v4 --dir "$SERVICE" "$SNAPSHOT" 将已认证的 Vault 复制到空目标，再用 policy-apply 初始化 401。只有新建环境可从空 Vault 开始。

在隔离网络启动新版 Bob。macOS 原生服务使用 bob serve --dir "$SERVICE" --workstation-uid "$UID_OF_WORKSTATION" --addr 127.0.0.1:9443。Docker 部署使用匹配 CPU 的新版 Linux Bob 和隔离卷，确认运行 UID 与卷权限。启动时 CheckVault 逐项验证规范 Key 和密文认证。核对切换前后 Vault、envelope 字节摘要、Key 数和 Epoch，确认新旧协议互拒、旧证书拒绝、日常查询、验收专用 Key 和审计记录。逐项核验 Executor 上游与凭据来源，通过更高 revision 的 bob policy-apply --dir "$SERVICE" ./reviewed.json 登记。通过验收后才开放写入。隔离旧服务和旧 Profile，清理旧调用配置、ANB_PROFILE 及专属入口。旧安装按备份保留策略封存，不得再作为生产 fallback。

## 撤销与 Rollback

紧急吊销用 bob revoke --dir "$SERVICE" operator。该操作推进 revision 并移除唯一 Identity，所有客户端停用。遗失设备、指纹集合变化或凭据泄漏后重新见证 enrollment，核实新 pin 和历史吊销集合，必要时轮换上游 token。正常更新使用单次更高 revision 替换，旧 leaf 必须加入 revoked。

切换前演练失败时，隔离测试副本，核对原服务快照与旧 checkpoint，保留原环境。切换后先冻结写入、隔离故障服务、保存最新完整快照并核对 OUTCOME_UNKNOWN。优先使用验证过的同代 401 构建，按更高 revision 恢复上一份业务配置，保留当前 pin、全部吊销记录和最新 Vault。Policy 双文件写入中断时从可信备份成对恢复并离线补齐最新 revision 和吊销，不得用未知文件重算 checkpoint。

如果只有旧 wire 4 构建可用，保持服务离线。必须在隔离副本验证最新 Vault 与全部 Epoch，独立审批旧安全模型、重新签发旧代专用凭据、重建旧代 Policy 并保留吊销历史后才可考虑整套回切。不得重新启用已吊销身份，也不得恢复过期快照覆盖后续写入。无法证明一致性时保持停机。无 v3 fallback。
