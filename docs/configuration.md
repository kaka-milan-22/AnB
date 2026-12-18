# Policy 与 wire 401

编码为 major × 100 + generation。401 表示 v4 的第 1 代新协议，与产品 SemVer v4.0.1 无关。原 wire 4 使用独立的旧 Schema。Profile、请求、响应、Challenge、Proof、Policy 和专用 operator 证书标记必须匹配，新旧组合直接失败。Vault 格式仍为 1。Policy revision 是独立、单调递增的安装序号。

## 最小 Policy 模板

下方占位符必须替换为独立验证的公开值。新部署可设置空 executors 对象。旧环境升级必须按 [迁移步骤](operations.md) 保留全部吊销记录。

```json
{
  "version": 401,
  "revision": 1,
  "default": "deny",
  "identities": {
    "operator": {
      "role": "operator",
      "spki_sha256": "<TLS SPKI SHA-256>",
      "sha256": "<leaf DER SHA-256>",
      "approval_key": "<uncompressed P-256 point in hex>",
      "rate_limit": 60
    }
  },
  "executors": {
    "github-api": {"kind":"github-read","key":"dev.github-token","repo":"owner/repository"}
  },
  "revoked": []
}
```

identities 的唯一名称必须等于证书 CN。role 固定为 operator。TLS 和 Approval 公钥不能相同。指纹为小写 hex。每分钟共享配额 1–10000。ttl_seconds 默认 30，最大 120。isolated_console 默认 false，属于 Identity 字段。log_keys 默认 false，属于顶层字段。删除 executors 字段、损坏 checkpoint、重复字段、null、旧 require_approval、非法 repo 或未知字段都会关闭授权。最多 128 个 Executor。更新通过 bob policy-apply，精确字节摘要由 policy.sha256 固定。独立保护这两个文件，禁止在线手改。

## 业务规则

Key 使用 `KEY` 或 `NAMESPACE.KEY`，整名最多 128 字节。每段非空，支持 ASCII 大小写字母、数字、下划线和内部连字符。普通 namespace 无需配置。两段均严格区分大小写，`Dev_App.Token_1`、`dev_app.Token_1` 和 `Dev_App.token_1` 可共存。JSON import、占位符、审批和备份保留原名。Executor 的 `key` 必须精确匹配。Profile、Identity 和 Executor ID 仍使用原有小写规则。

旧的 `default.Key` 查询别名仍指向 `Key`。写入时直接使用 `Key`，显式 `default.` 前缀、路径、空白及非 ASCII 字符会被拒绝。create 继续保护 system、sys、admin、anb、executor、internal、policy、root namespace 的所有大小写写法以及 Executor 引用的精确 Key。

单值最多 65536 字节。create 在已有 4096 项或插入后密文总字节超过 32 MiB 时拒绝。import 单次最多 128 项，同名碰撞时整个请求失败。请求帧小于 1 MiB。全库扫描审批最多 256 个 Key，Challenge 最大 32 KiB，超限拒绝。
