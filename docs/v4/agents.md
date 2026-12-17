# 统一 CLI 与自动化

任何自动化只调用已部署的 Alice CLI。默认 prod，测试环境显式使用 alice --profile test。无专属 Identity、SDK、进程识别或本地规则。

```sh
alice policy check
alice get dev.example
alice exec --operation github-api
```

exec 只发送版本、操作名和已登记 ID。Bob 内置 github-read 仅执行一次 HTTPS GET 到 https://api.github.com/repos/OWNER/REPO。唯一可用凭据由 Policy 的 key 决定。没有外部 executable、argv、Shell、环境变量注入、Working Directory、PATH 查找、代理、重定向、Cookie 或用户指定 URL。超时 8 秒，响应头上限 32 KiB。仅 200 返回 accessible，其他结果只返回固定错误或 OUTCOME_UNKNOWN。响应体丢弃，不转发 stdout 或 stderr。

禁止将旧 ticket 规则直接转换为免审批授权。只有 Administrator 能显式注册自动执行的 ID。调用失败时不请求 Touch ID，不换 Profile，不降级，不自动重试。任何新 Executor 类型需独立实现和审查。
