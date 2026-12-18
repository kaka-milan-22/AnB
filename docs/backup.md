# AnB v5 在线热备份、离线备份与恢复

## 完整备份到 Google Drive

v5.1 开发版的 codec 兼容未声明 approval_mode 的旧 Profile。新 Profile 和 signer 1.1.0 应使用配套的新备份与恢复工具。operator 归档仅记录认证模式等公开信息，不含登录密码或 Secure Enclave 私钥。换机时必须重新 enrollment。以下已发布版本说明适用于 v5.0.5。

在核验过的 v5.0.5 Darwin Release 目录执行。此模式面向 OrbStack 的 anb-bob-prod、root 保护的 deployment、随包签名的 signer 1.0.2、Policy revision 至少 4，以及受信的 v5.0.1、v5.0.2、v5.0.3 或 v5.0.5 arm64 Bob。备份期间暂停证书和 Policy 变更。仍在用 signer 1.0.1 时，先用原版本的工具完成升级前备份。

v5.0.5 codec 按原始字节保存 Key，大小写不同的名称分别保留。Vault 或 Policy 已含大写字母或下划线的 Key 时，请使用 v5.0.5 或支持相同规则的更新版本恢复。

```sh
export ANB_BACKUP_REMOTE='gdrive:Backups'
export ANB_AGE_IDENTITY=/Volumes/Recovery/age-identity.txt
export ANB_AGE_RECIPIENT="$(age-keygen -y "$ANB_AGE_IDENTITY")"
./scripts/vault.sh backup-all --check
./scripts/vault.sh backup-all
./scripts/anb-restore.command list
```

`--check` 检查身份文件路径、依赖和远端目录读取权限。只有完整备份才会实测解密、上传与回读。

使用 age 1.4 的 PQ recipient。建议另设 ANB_OFFLINE_AGE_IDENTITY 和 ANB_OFFLINE_AGE_RECIPIENT 保护 CA。完整包包含 Bob、operator、离线 CA、部署材料、Image 和日志。上传到 remote 下的 AnB-401-full，回读匹配后保留 10 套，清除本次本地 staging。失败时检查残留密文和远端状态。记录外层 SHA-256 和 Policy checkpoint，照[灾备手册](disaster-recovery.md)运行 verify。普通 backup 子命令有独立的本地保留策略。

热备份在读取快照前最多等待 500 ms 获取 Policy 共享锁。若仍返回 `policy busy`，暂停写入后重新备份，核对远端摘要后再升级。

## 单项归档

分离版切换后使用 [运维脚本与部署清单](signer.md)。单体启动命令只适用于切换前。CLI 升级不改变备份格式或镜像 pin。单独保留 signer 二进制和校验记录，归档不得包含 Keychain item。

在 AnB 仓库根目录运行 `scripts/vault.sh`。发布包已含 codec。源码运行需保留仓库、Go 工具链和依赖缓存，脚本按需编译 `scripts/backup`。当前项目使用 Go 1.27.5。依赖 Bash、age 1.4、shasum。可选上传需要 rclone 和已配置的 remote。Docker 操作还需要本机 Docker CLI 和本地 Linux 镜像。不要以管理员身份执行可被 Agent 修改的代码。先在受保护的目录中核对源码和二进制。

## 生产启动与检查

运行 `scripts/anb-start.command --check` 核对本机容器、镜像、Volume、端口、Alice 和 operator 证书。无参数时，若容器已停止，脚本启动并附加 TTY。只在 `Bob master password: ` 提示处输入密码。看到 SERVING 后按 Ctrl+P 再按 Ctrl+Q。脚本不会重启运行中的容器。

新归档使用 `anb-401-` 前缀，保留策略不会删除旧 `anb-v4-` 文件。旧协议归档应使用原 wire 4 工具在隔离环境中校验、恢复。禁止用旧 Policy 覆盖当前生产卷。

## 范围

| KIND | 来源 | 归档内容 |
| --- | --- | --- |
| bob | 在线 Docker Bob、已停止的服务目录或 Docker Volume | vault.json、envelope.json、policy.json、policy.sha256、ca.crt、server.crt、server.key |
| offline | 独立管理员目录 | ca.crt、ca.key、envelope.json |
| operator | 管理员安装的单个 401 Profile | profile.json、client.crt、ca.crt，仅用于登记信息核对 |

Bob Policy 内含 Identity、授权和撤销记录。日志、临时文件和审计历史单独保留。离线 CA 归档和 Bob 归档分开保管，建议指定不同的 PQ recipient。轮换 Master Key 后同步更新离线 Envelope。

operator 归档不包含 Secure Enclave 私钥或 Keychain 中的 sealed state，无法在新设备直接恢复身份。设备丢失时先撤销旧证书，再重新登记 TLS 和 Approval Key，独立核验两个公钥。不要把恢复目录直接放进正在使用的 Profile 路径。

## 备份

用现有 shell 环境变量 ANB_AGE_RECIPIENT 指定单个 age1pq1 开头的公钥，ANB_AGE_IDENTITY 指向对应私钥文件。脚本不读取 shell 配置或额外的密钥清单。-r 显式指定公钥，-i 显式指定私钥路径，可重复。妥善保管历代私钥和 Bob Master Password。v3 归档继续使用原版 v3 工具。

### Docker Bob 在线热备份

在可信的 Docker 管理终端运行。保持 Bob 运行，无需输入 Bob Master Password。使用与该实例原有备份相同的本地和远端目录，以便统一保留最近 10 份。

```bash
V4=./scripts/vault.sh
"$V4" backup bob --container anb-bob \
  -o "$HOME/anb-backups/v4/production" \
  --upload remote:archives/AnB-v4-production -k 10
```

仅支持已核验的 wire 401 Linux image、单一普通 local Docker Volume 挂载到 /state、/bob serve --dir /state --addr :8443（也支持 127.0.0.1:8443）。不要在备份期间进行管理变更、直接修改 Volume 或替换容器。脚本在采集前后核对实例和 Volume 使用者。检测到变化、锁冲突或校验失败时丢弃临时归档，不上传、不清理历史版本。排除冲突后重新执行。不要为运行备份给 Agent 开放 Docker 权限。

Helper 只读挂载 Volume，检查 Bob 的独占目录锁，持有共享 policy.lock 并最后打开 vault.json。此时为快照时间点。wire 401 通过原子 rename 更新 Vault，已打开的文件描述符保留当时的版本。释放 Policy 锁后再读取、校验、加密和上传。后续写入留给下一份备份。切换其他 image 前须重新核对写入和锁协议。归档格式及恢复命令与离线模式相同，恢复到新目录或新 Volume。

### 离线备份

使用 `--dir` 或 `--volume` 时先冻结写入及管理变更，手动停止相应服务。脚本不会停服、重启或修改现有 Policy。默认仅写入 ~/anb-backups/v4。仅在显式配置 ANB_BACKUP_REMOTE 或 --upload 时上传。本地可通过 -o 或 ANB_V4_BACKUP_DIR 指定独立受保护目录。不要把输出放进源目录。

```bash
V4=./scripts/vault.sh
"$V4" --help
"$V4" backup bob --volume "$BOB_VOLUME"
"$V4" list
```

### Google Drive 和版本保留

沿用 v3 的 `ANB_BACKUP_REMOTE` 和命令行选项。显式设置空变量或传入 `--no-upload` 关闭上传。只发送 .tar.age 密文，使用 rclone copyto 的 --checksum 和 --immutable，不做双向同步。年、月、日和时间均使用 UTC。

| 选项 | 行为 |
| --- | --- |
| 默认 | 本地和远端各保留 10 份，按目录和 KIND 分别计数 |
| `--upload gdrive:other` | 指定本次上传目录 |
| `--no-upload` | 只保存在本地，本地仍保留 10 份 |
| `-k 30` | 两端各保留 30 份 |
| `-k 0` | 禁用本地和远端清理，仍按配置上传 |

只清理符合 `anb-401-KIND-YYYYMMDDTHHMMSSZ-12位十六进制摘要.tar.age` 的普通版本，保留本次归档，其余按文件名降序保留。不同机器、Volume 或多个同类 Profile 应分别指定 -o 和 --upload，避免共享同一份额。不要并发向同一目录写入。Google Drive 的过期文件移入回收站，本地过期文件直接删除。其他 remote 的回收站取决于其后端。上传失败、列举失败或列表缺少新文件时返回非零，保留本地副本且不执行清理。远端删除失败时停止后续清理，已移入回收站的文件不会自动还原。

```bash
"$V4" backup bob --volume "$BOB_VOLUME" --no-upload -k 0
"$V4" backup bob --volume "$BOB_VOLUME" -o "$HOME/anb-backups/v4/production" --upload remote:archives/production -k 10
```

BOB_VOLUME 必须是已确认的 Wire 401 服务 Volume 名。Docker 默认使用 docker，可设置 ANB_V4_DOCKER 为本机 CLI 包装器的绝对路径。仅使用可信本地 daemon，容器禁网，仍需信任 Docker 管理员。发布包只信任 scripts/trusted-images.txt 中列出的平台与镜像 ID。源码使用者须独立核验后设置 ANB_V4_BACKUP_IMAGE。

本地目录模式仅在各自的可信操作环境执行。OFFLINE_RECIPIENT 应由独立保管人控制。

```bash
"$V4" backup bob --dir "$SERVICE"
"$V4" backup offline --dir "$OFFLINE" -r "$OFFLINE_RECIPIENT" -o "$OFFLINE_BACKUPS" --no-upload -k 0
"$V4" backup operator --dir /Library/AnB/profiles/prod --no-upload
```

仅接受固定清单中的普通文件，拒绝软链接和多重硬链接。整个未加密 tar 上限 256 MiB，处理时需预留额外内存。加密后才发布归档。另存命令输出的完整 SHA-256、Policy Revision、Checkpoint 和 Vault 摘要到独立可信记录。文件名仅含摘要前缀。公钥持有人都可以生成新密文，不能只信任与归档同处的摘要。备份后在有解密权限的环境立即验证。

## 从 Google Drive 恢复到另一台 Mac 或 Linux

需要可信的 Wire 401 源码和工具链、匹配的 age 私钥、独立记录的 SHA-256，以及启动服务时使用的 Bob Master Password。age 私钥通过独立渠道提供。仅有 Google Drive 归档无法解密。下载到新目录，远端路径和文件名按实际备份选择。

```bash
V4=./scripts/vault.sh
REMOTE=remote:archives
rclone lsf --files-only --max-depth 1 -- "$REMOTE"
# 设置 FILE 为所选归档的文件名，SHA256 为独立记录的完整摘要。
RESTORE_DIR=$(mktemp -d)
ARCHIVE="$RESTORE_DIR/${FILE:?}"
rclone copyto --checksum --immutable -- "$REMOTE/$FILE" "$ARCHIVE"
"$V4" verify bob "$ARCHIVE" --sha256 "${SHA256:?}"
```

本地模式跨平台使用相同归档，恢复后的目录归当前用户所有。请用目标 Bob 服务账户在其受保护的父目录下执行。Docker 模式需在目标主机预先准备可信的 Bob 镜像，脚本不从网络拉取。Linux amd64 需要指定对应镜像，脚本按其架构编译 Linux helper。

```bash
export ANB_V4_BACKUP_IMAGE="$(docker image inspect --format '{{.Id}}' "$TRUSTED_BOB_IMAGE")"
"$V4" restore bob "$ARCHIVE" --sha256 "$SHA256" --new-volume
```

恢复后的 Docker 文件属主为 65532:65532。若服务地址变化，检查证书 SAN，必要时用离线 CA 重新签发服务证书。已有 Mac 仍可通过受信任的网络连接 Linux Bob，并在 Mac 上使用已登记的审批方式。迁移 Bob 无需将 Mac 的 operator 私钥导出到 Linux。

## 验证与恢复

ARCHIVE 指向归档，SHA256 是独立记录的完整密文摘要。恢复时必须提供。历史 401 归档使用当时的 age identity，例如 `-i "$OLD_IDENTITY"`。需要使用多把私钥时重复传入 -i。

```bash
"$V4" verify bob "$ARCHIVE" --sha256 "$SHA256"
"$V4" restore bob "$ARCHIVE" --sha256 "$SHA256" --new-volume
```

恢复到本地时改用以下形式，目标路径必须不存在，父目录须受保护。

```bash
"$V4" restore bob "$ARCHIVE" --sha256 "$SHA256" --dir "$NEW_DIRECTORY"
```

恢复前校验完整 age 流、内部 SHA-256 Manifest、类型和文件集合。Bob 还检查证书与私钥配对、Policy Checkpoint、Envelope 结构及 Vault 引用的 Epoch。过期证书需更新。验证不解锁 Master Key。只有实际启动隔离 Bob 才能验证密码、所有 Epoch 解包及逐条密文认证。

Docker 恢复先在主机验证，再次解密并传给禁网容器，硬件 identity 可能需要两次认证。新卷带有 anb.restore=quarantine 标签，脚本输出其名称，不发布端口。写入中断时保留隔离的新卷或目录，确认完整前禁止使用。对照最新独立记录核对证书有效期、撤销列表、Policy 和数据新鲜度，防止回滚到已撤销身份仍有效的历史状态。通过隔离启动、mTLS 和权限测试后再计划切换。保留原服务和最后一个已验证恢复点。

## 合成测试

```bash
go test ./scripts/backup
ANB_TEST_V4_CLI=1 go test -count=1 -race ./scripts/backup
```

第二条命令使用 age-keygen、age-inspect 和 rclone。测试将 gdrive 映射到临时本地目录，禁用真实 rclone 配置，覆盖上传、保留、失败和回读。显式设置 ANB_V4_DOCKER 后还会创建独立测试 Volume、启动无网络的合成 Bob、验证 --volume 拒绝在线源、--container 完成热备、恢复文件逐字节一致、第二个 Bob 启动成功且源实例保持运行，最后回收测试容器与卷。无需真实身份或生产数据。
