# MFA 服务使用手册

> 企业级 TOTP 多因素认证服务（`github.com/cmzhaopeng/zp` → `mfa-service/`）
>
> 版本：基于当前代码库（Go 1.22）· 文档语言：简体中文

---

## 目录

1. [基本原理](#1-基本原理)
2. [部署方式](#2-部署方式)
3. [数据结构](#3-数据结构)
4. [Secret 存储位置](#4-secret-存储位置)
5. [安全性论证](#5-安全性论证)
6. [可以使用的认证 App](#6-可以使用的认证-app)
7. [操作使用步骤](#7-操作使用步骤)
8. [附录：接口速查与故障排查](#8-附录接口速查与故障排查)

---

## 1. 基本原理

本服务实现基于 **TOTP（Time-based One-Time Password，基于时间的一次性口令）** 的多因素认证，遵循 RFC 6238 的时间步进思想，但**哈希算法采用 HMAC-SHA256**（而非 RFC 默认的 SHA1）。

### 1.1 TOTP 核心算法

口令由「共享密钥 + 当前时间」计算得出，服务端与用户手机上的认证 App 各自独立计算，无需联网比对即可得到相同结果。

计算流程（对应 `internal/crypto/totp.go`）：

```
T = floor(unix_time / period)          # 时间步（period 默认 30 秒）
msg = big_endian_uint64(T)             # 8 字节时间步计数器
hmac = HMAC-SHA256(key, msg)           # key = base32 解码后的密钥字节
offset = hmac[last_byte] & 0x0F        # 动态截断偏移
code = big_endian_uint32(hmac[offset:offset+4]) & 0x7FFFFFFF
otp  = code % 10^digits                # digits 默认 6，得到 6 位数字
```

关键参数（`DefaultTOTPConfig`）：

| 参数 | 默认值 | 含义 |
|------|--------|------|
| Period | 30 秒 | 每个动态码的有效时间步长 |
| Digits | 6 | 动态码位数 |
| Window | 1 | 校验时容许前后各 1 个时间步的漂移（应对手机与服务器时钟误差） |
| 算法 | HMAC-SHA256 | 摘要算法 |

### 1.2 密钥（Secret）的产生

绑定（enroll）时，服务端用 `crypto/rand` 生成 **20 字节随机熵**，再用 **Base32（无填充）** 编码为字符串密钥（对应 `internal/domain/totp/service.go` 的 `Enroll`）。该密钥同时：

- 加密后落库（供服务端后续校验）；
- 拼进 `otpauth://` URI（供用户手机 App 保存）。

`otpauth` URI 格式：

```
otpauth://totp/{APP_NAME}:{userID}?secret={BASE32}&issuer={APP_NAME}&algorithm=SHA256&digits=6&period=30
```

### 1.3 校验与防重放

校验（verify）流程（`internal/domain/totp/service.go` 的 `Verify`）：

1. 从数据库取出该用户的加密密钥，经 KMS 解密还原为 Base32 明文密钥；
2. 计算当前时间步 `T`，构造重放键 `{userID}:{code}:{T}`；
3. 若该重放键已存在于 Redis → 判定为**重放攻击**，记审计 `VERIFY_REPLAY`，直接拒绝；
4. 否则调用 `VerifyTOTP`，在 `[-Window, +Window]` 范围逐个时间步比对（使用 `hmac.Equal` 常量时间比较）；
5. 校验通过 → 把重放键写入 Redis，TTL = `period × 3`（默认 90 秒），使同一码在其有效窗口内无法二次使用；
6. 无论成败都写审计日志（best-effort，审计失败不阻断认证）。

### 1.4 身份模型（重要）

- **用户身份由 HTTP 头 `X-User-ID` 决定**，不在路径或请求体里。密钥在数据库中以 `user_id` 唯一存储。
- **服务级鉴权**用 `Authorization: Bearer <MASTER_KEY>`：这是「业务后端 ↔ MFA 服务」之间的服务密钥，不是终端用户凭据。
- 手机 App 侧只保存密钥和一个展示标签（`issuer:accountname`），并不知道数据库中的绑定关系。

### 1.5 分层架构

```
cmd/server/main.go        — 进程生命周期、优雅关闭、zap 日志
  └─ internal/api         — chi 路由、中间件、HTTP 处理器（薄层，仅 JSON 进出）
       └─ internal/domain — 业务逻辑：totp.Service、backup.Service
            └─ internal/repository — 数据访问（接口隔离）
            └─ internal/crypto     — KMS（AES-256-GCM）+ TOTP HMAC 运算
```

组合根（依赖注入的唯一装配点）是 `internal/api/router.go` 的 `NewRouter`：它构造 pgx 连接池、Redis 客户端、KMS、三个仓储、TOTP 服务与处理器，然后挂载路由。追踪任何请求都从这里开始。

---

## 2. 部署方式

### 2.1 必需的环境变量

（对应 `internal/config/config.go`）

| 变量 | 是否必需 | 默认值 | 说明 |
|------|----------|--------|------|
| `MASTER_KEY` | **是** | — | **必须恰好 32 字节**。既作 AES-256 主密钥，又作 API Bearer Token。⚠️ 配置校验只检查 `>= 32`，但 `NewLocalKMS` 要求**恰好 32 字节**，因此 33+ 字符会「配置加载通过、构造路由时失败」。 |
| `DB_DSN` | **是** | — | Postgres DSN，缺失则进程 panic |
| `REDIS_ADDR` | 否 | `localhost:6379` | Redis 地址 |
| `REDIS_PASS` | 否 | 空 | Redis 密码 |
| `LISTEN_ADDR` | 否 | `:8080` | 监听地址 |
| `APP_NAME` | 否 | `MFA-Service` | otpauth URI 中的 issuer / 展示名 |
| `VAULT_ADDR` / `VAULT_TOKEN` | 否 | 空 | 预留给 Vault（当前 KMS 为本地实现） |

### 2.2 本地构建与运行

在 `mfa-service/` 目录下：

```bash
go build -o mfa-service ./cmd/server   # 构建
go test ./...                          # 全量测试
go vet ./...                           # 静态检查
gofmt -l .                             # 列出未格式化文件
```

> 首次构建会联网解析并下载模块。受限网络可设 `GOPROXY=https://goproxy.cn,direct`。

### 2.3 Docker Compose（推荐用于本地/一体化）

`deploy/docker/docker-compose.yml` 一键拉起 **服务 + Postgres 16 + Redis 7**，并通过 Postgres 的 `docker-entrypoint-initdb.d` 自动执行 `migrations/001_init.sql`：

```bash
cd deploy/docker && docker compose up
```

服务默认对外暴露 `8080`。compose 中的示例值（`MASTER_KEY: "00000000000000000000000000000000"`、`POSTGRES_PASSWORD: secret` 等）**仅供本地演示，生产必须替换**。

镜像构建（`deploy/docker/Dockerfile`）：多阶段构建 → 最终基于 `scratch`，仅拷贝静态二进制与 CA 证书，以 **非 root 用户 `USER 1000:1000`** 运行，`CGO_ENABLED=0` 静态链接。

### 2.4 Kubernetes（推荐用于生产）

`deploy/k8s/deployment.yaml`：

- **3 副本**，滚动更新（`maxUnavailable: 1, maxSurge: 1`）；
- 所有敏感配置从名为 `mfa-secrets` 的 Secret 注入（`db-dsn`、`redis-addr`、`redis-pass`、`master-key`）；
- 安全上下文：`runAsNonRoot`、`runAsUser: 1000`、`readOnlyRootFilesystem: true`、`allowPrivilegeEscalation: false`、`drop: ["ALL"]`；
- 存活/就绪探针分别打到 `/healthz` 与 `/readyz`；
- 资源：请求 100m CPU / 128Mi，上限 500m / 256Mi；
- 配套 `ClusterIP` Service（80 → 8080）与 `PodDisruptionBudget`（`minAvailable: 2`）。

创建 Secret 示例：

```bash
kubectl create secret generic mfa-secrets \
  --from-literal=db-dsn='postgres://user:pass@pg:5432/mfa?sslmode=require' \
  --from-literal=redis-addr='redis:6379' \
  --from-literal=redis-pass='***' \
  --from-literal=master-key='<32 字节主密钥>'
kubectl apply -f deploy/k8s/deployment.yaml
```

### 2.5 健康检查端点

| 端点 | 鉴权 | 含义 |
|------|------|------|
| `GET /healthz` | 无 | 存活：进程在跑即返回 200 |
| `GET /readyz` | 无 | 就绪：`db.Ping` 成功才返回 200，否则 503 |

---

## 3. 数据结构

### 3.1 Postgres 表结构

来源：`migrations/001_init.sql`（Docker Compose 自动应用）。

#### mfa_secrets — 每个用户一条 TOTP 密钥

```sql
CREATE TABLE mfa_secrets (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    VARCHAR(255) NOT NULL UNIQUE,   -- 与 X-User-ID 对应，唯一
    secret_enc TEXT NOT NULL,                  -- AES-256-GCM 密文（Base64）
    algorithm  VARCHAR(10) NOT NULL DEFAULT 'SHA256',
    digits     INT NOT NULL DEFAULT 6,
    period     INT NOT NULL DEFAULT 30,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ                      -- 非空表示已吊销（软删除）
);
CREATE INDEX idx_mfa_secrets_user_id ON mfa_secrets(user_id);
```

- **绑定** = `INSERT ... ON CONFLICT (user_id) DO UPDATE`（存在即覆盖，并把 `revoked_at` 复位为 NULL）；
- **取密钥**只取 `revoked_at IS NULL` 的行；
- **吊销** = `UPDATE ... SET revoked_at = NOW()`（软删除，不物理删行）。

#### backup_codes — 恢复码（bcrypt 哈希）

```sql
CREATE TABLE backup_codes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    VARCHAR(255) NOT NULL,
    code_hash  VARCHAR(255) NOT NULL,   -- bcrypt 哈希，绝不存明文
    used_at    TIMESTAMPTZ,             -- 非空表示已使用（一次性）
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_backup_codes_user_id ON backup_codes(user_id);
```

> 说明：恢复码逻辑（`internal/domain/backup/service.go`，10 个 bcrypt 哈希码）已实现，但**当前尚未接入 HTTP 路由**，无对外接口。

#### mfa_audit_log — 审计日志（按时间范围分区）

```sql
CREATE TABLE mfa_audit_log (
    id         BIGSERIAL,
    user_id    VARCHAR(255) NOT NULL,
    action     VARCHAR(50) NOT NULL,   -- ENROLL / VERIFY / VERIFY_REPLAY / REVOKE
    success    BOOLEAN NOT NULL,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
) PARTITION BY RANGE (created_at);
CREATE TABLE mfa_audit_log_default PARTITION OF mfa_audit_log DEFAULT;
CREATE INDEX idx_audit_user_id    ON mfa_audit_log(user_id);
CREATE INDEX idx_audit_created_at ON mfa_audit_log(created_at);
```

### 3.2 Redis 键结构

| 键 | 值 | TTL | 用途 |
|----|----|-----|------|
| `mfa:replay:{userID}:{code}:{T}` | `1` | `period × 3`（默认 90 秒） | 防重放：标记某用户某码在某时间步已被成功使用 |
| `ratelimit:mfa:{userID}` | 计数 | 5 分钟 | 限流：每用户 5 分钟内最多 10 次尝试 |

### 3.3 关键 Go 结构体 / 接口

- `crypto.TOTPConfig{ Period, Digits, Window }` — TOTP 参数
- `crypto.KMS` 接口：`Encrypt([]byte) (string, error)` / `Decrypt(string) ([]byte, error)`，唯一实现 `LocalKMS`
- `repository.SecretRepository` / `ReplayRepository` / `AuditRepository` — 数据访问接口（便于测试打桩）
- `repository.AuditEvent{ UserID, Action, Success, IPAddress, UserAgent }`
- `totp.EnrollResult{ Secret, OTPURI }` — 绑定返回

---

## 4. Secret 存储位置

密钥在系统各处的形态与位置：

| 位置 | 形态 | 说明 |
|------|------|------|
| **产生瞬间**（服务内存） | 20 字节随机熵 → Base32 明文 | 仅在 enroll/verify 处理期间短暂存在于内存，用完即弃 |
| **Postgres `mfa_secrets.secret_enc`** | **AES-256-GCM 密文**（Base64 编码） | 长期存储的唯一落库形态，**绝不明文落库** |
| **otpauth URI / 二维码** | Base32 明文密钥 | 绑定时一次性下发给用户手机 App；建议仅经 HTTPS 传输、展示后即废弃 |
| **用户手机认证 App** | Base32 明文密钥 | 保存在手机 App 的安全存储中，由 App 负责保护 |
| **`MASTER_KEY`（AES 主密钥）** | 32 字节，来自环境变量 | **不落库**。生产经 K8s Secret / Vault 注入；解密密文时用它 |

要点：

- **数据库里永远是密文**。攻击者仅拿到数据库无法直接得到 TOTP 密钥——还需要 `MASTER_KEY`。
- **`MASTER_KEY` 与密文分离存放**（环境变量 / K8s Secret vs. Postgres），构成两道分离的信任边界。
- **明文密钥只在两个时刻出现**：① 绑定时下发到用户手机的那一次；② 每次校验时在服务内存里解密的瞬间。二者都不持久化。

---

## 5. 安全性论证

### 5.1 密码学与密钥保护

- **静态加密**：TOTP 密钥以 **AES-256-GCM**（认证加密，抗篡改）存储；每次加密用 `crypto/rand` 生成独立随机 nonce（`gcm.NonceSize()`），nonce 前置拼接进密文（`internal/crypto/kms.go`）。
- **强熵**：密钥源自 20 字节 `crypto/rand`（160 位熵，远超 TOTP 建议下限）；恢复码源自 5 字节 `crypto/rand`。
- **主密钥分离**：`MASTER_KEY` 经环境变量/Secret 注入，与密文库物理分离。
- **常量时间比较**：动态码比对用 `hmac.Equal`，规避时序侧信道。

### 5.2 防重放

- 成功校验的 `{userID}:{code}:{T}` 写入 Redis，TTL = 3 个周期；同一码在其自然有效窗口内**无法二次使用**，重放尝试被识别并记 `VERIFY_REPLAY` 审计。

### 5.3 限流与暴力破解防护

- 每用户 **5 分钟内最多 10 次**尝试（`ratelimit:mfa:{userID}`），超限返回 `429 Too Many Requests` 并带 `Retry-After: 300`。
- 6 位码空间 10^6，配合窗口 `Window=1`（±1 步）每次约 3 个候选、90 秒有效窗口与上述限流，在线爆破在实际时间内不可行。

### 5.4 鉴权与访问控制

- 所有 `/v1/*` 接口需 `Authorization: Bearer <MASTER_KEY>`（`middleware.APIKeyAuth`），否则 401。
- `/healthz`、`/readyz` 在鉴权组之外，不泄露业务数据。
- 用户身份经 `X-User-ID` 隔离，密钥按 `user_id` 唯一存储、互不可见。

### 5.5 运行时与部署加固

- 容器最终基于 `scratch`，攻击面极小；**非 root（UID 1000）** 运行。
- K8s：`readOnlyRootFilesystem`、`allowPrivilegeEscalation: false`、`drop ALL capabilities`、`runAsNonRoot`。
- HTTP 服务器设 Read/Write/Idle 超时，`chi` 中间件含 `Recoverer`、`RealIP`、`RequestID`、30s `Timeout`，支持 SIGINT/SIGTERM **优雅关闭**（`cmd/server/main.go`）。

### 5.6 审计可追溯

- `ENROLL / VERIFY / VERIFY_REPLAY / REVOKE` 全量记录，含 `success`、`ip_address`、`user_agent`；日志表按时间分区，便于留存与查询。
- 审计写入为 **best-effort**：审计失败绝不阻断认证主流程（可用性优先）。

### 5.7 已知注意事项与建议

| 事项 | 现状 | 建议 |
|------|------|------|
| `MASTER_KEY` 一钥两用 | 同时作 AES 主密钥与 API Token | 生产建议拆分为两把独立密钥，降低泄露连带影响 |
| SHA256 兼容性 | 采用非默认 SHA256 | 需 App 支持 SHA256（见第 6 节），否则码不匹配 |
| 32 字节校验不一致 | 配置层 `>=32`、KMS 层 `==32` | 务必用**恰好 32 字节**主密钥，避免启动期才暴露的失败 |
| 恢复码未接线 | 逻辑已实现、无 HTTP 接口 | 上线自助找回前需先补路由与存储仓储实现 |
| 传输层 | 服务本身为 HTTP | **生产务必置于 TLS/HTTPS 网关之后**，防密钥与 Token 明文过网 |
| 配置示例值 | compose 用全 0 主密钥、弱口令 | 仅限本地；生产必须替换为强随机值 |

---

## 6. 可以使用的认证 App

本服务的 otpauth URI 显式声明 `algorithm=SHA256`。**务必选择支持 SHA256 的认证 App**：

### ✅ 推荐（支持 SHA256）

- **FreeOTP** / **FreeOTP+**（Red Hat，开源）
- **Authy**（Twilio）
- **Microsoft Authenticator**
- **1Password**（内置 TOTP）
- **较新版本的 Google Authenticator**（会读取 URI 中的 algorithm 参数）
- 大多数支持标准 otpauth 参数的密码管理器（Bitwarden 付费版、KeePassXC 等）

### ⚠️ 兼容性陷阱

**旧版 Google Authenticator 会忽略 `algorithm` 参数、固定按 SHA1 计算**，导致生成的 6 位码与服务端（SHA256）**始终不匹配**。若扫码后码总是校验失败，请优先怀疑 App 不支持 SHA256，换用上面推荐的 App 或升级到最新版。

### 手动录入（无法扫码时）

在 App 中选「手动输入/Enter key」，按 URI 参数填写：

- 密钥（Secret）：URI 中的 `secret=` 值（Base32）
- 类型：基于时间（Time-based / TOTP）
- 算法：**SHA256**
- 位数：6
- 周期：30 秒

---

## 7. 操作使用步骤

### 7.1 启动服务（本地一体化）

```bash
cd mfa-service/deploy/docker
docker compose up          # 起 服务 + Postgres + Redis，自动建表
# 健康检查
curl -s http://localhost:8080/healthz   # 200 = 存活
curl -s http://localhost:8080/readyz    # 200 = DB 就绪
```

> 以下示例用本地 compose 的主密钥 `00000000000000000000000000000000`（32 个 0）。生产请替换。

### 7.2 为用户绑定 MFA（enroll）

```bash
curl -s -X POST http://localhost:8080/v1/enroll \
  -H "Authorization: Bearer 00000000000000000000000000000000" \
  -H "X-User-ID: alice@example.com"
```

返回：

```json
{
  "secret": "BASE32SECRET...",
  "uri": "otpauth://totp/MyApp:alice@example.com?secret=...&issuer=MyApp&algorithm=SHA256&digits=6&period=30"
}
```

- 用返回的 `uri` **生成二维码**，让用户用支持 SHA256 的 App 扫码；
- 无法扫码时，让用户按 `secret` 手动录入（算法选 SHA256）；
- 若该用户已绑定，接口返回 **409 Conflict**（需先 `DELETE /v1/enroll` 吊销再重绑）。

生成二维码（示例，任选其一）：

```bash
# 命令行（qrencode）
qrencode -o alice.png "otpauth://totp/MyApp:alice@example.com?secret=...&issuer=MyApp&algorithm=SHA256&digits=6&period=30"
```

### 7.3 校验动态码（verify）

用户从 App 读取当前 6 位码后：

```bash
curl -s -X POST http://localhost:8080/v1/verify \
  -H "Authorization: Bearer 00000000000000000000000000000000" \
  -H "X-User-ID: alice@example.com" \
  -H "Content-Type: application/json" \
  -d '{"code":"123456"}'
```

- 成功：`200` + `{"valid": true}`
- 失败：`401` + `{"valid": false}`
- 格式错误（非 6 位）：`400`
- 同一码在 90 秒内二次提交：判为重放，`{"valid": false}`
- 5 分钟内超过 10 次尝试：`429`，响应头 `Retry-After: 300`

### 7.4 吊销绑定（revoke）

```bash
curl -s -X DELETE http://localhost:8080/v1/enroll \
  -H "Authorization: Bearer 00000000000000000000000000000000" \
  -H "X-User-ID: alice@example.com"
# 成功返回 204 No Content（软删除，置 revoked_at）
```

### 7.5 业务系统集成流程（参考 demo-business）

同仓库 `demo-business/` 提供了一个最小业务系统示例，展示标准接入姿势：

1. **注册**：业务系统自存「邮箱 + bcrypt 密码哈希 + 是否已绑定 MFA」；TOTP 密钥不落业务库。
2. **首次登录**：密码校验通过后，业务后端调 `POST /v1/enroll`（头带服务 Bearer Key + `X-User-ID:<邮箱>`），把返回 `uri` 渲染成二维码展示；用户扫码后输入首个 6 位码，业务后端调 `POST /v1/verify` 校验通过 → 标记该用户已绑定。
3. **后续登录**：邮箱 + 密码 + 6 位动态码（双因素），业务后端每次都调 `/v1/verify`。

集成要点：

- 用户身份始终由 `X-User-ID` 决定（demo 里用邮箱）；
- 服务级 `Bearer Key` = MFA 服务的 `MASTER_KEY`，仅在服务端之间传递，**绝不下发到浏览器**；
- 密钥永远不落业务系统，只在 MFA 服务内加密存储。

---

## 8. 附录：接口速查与故障排查

### 8.1 接口一览

| 方法 | 路径 | 鉴权 | 必需头 | 请求体 | 成功码 |
|------|------|------|--------|--------|--------|
| GET | `/healthz` | 无 | — | — | 200 |
| GET | `/readyz` | 无 | — | — | 200 |
| POST | `/v1/enroll` | Bearer | `X-User-ID` | — | 201 |
| DELETE | `/v1/enroll` | Bearer | `X-User-ID` | — | 204 |
| POST | `/v1/verify` | Bearer | `X-User-ID`, `Content-Type: application/json` | `{"code":"NNNNNN"}` | 200 |

所有 `/v1/*` 还受**每用户限流**（5 分钟 10 次）约束。

### 8.2 常见问题

| 现象 | 可能原因 | 处理 |
|------|----------|------|
| 码总是校验失败 | App 不支持 SHA256（如旧版 Google Authenticator 按 SHA1 算） | 换 FreeOTP/Authy/1Password 等，或升级 App |
| 偶发失败 | 手机与服务器时钟漂移超过 ±1 步 | 校准手机时间；必要时评估调大 `Window` |
| 启动即失败（构造路由报错） | `MASTER_KEY` 非 32 字节（33+ 也不行） | 用**恰好 32 字节**主密钥 |
| 进程 panic：required env var DB_DSN | 未设 `DB_DSN` | 提供 Postgres DSN |
| 401 unauthorized | Bearer Token 与 `MASTER_KEY` 不一致或缺失 | 核对 Authorization 头 |
| 409 conflict（enroll） | 用户已绑定 | 先 `DELETE /v1/enroll` 再重绑 |
| 429 too many attempts | 触发限流 | 等待 `Retry-After` 秒后重试 |
| `/readyz` 返回 503 | 数据库不可达 | 检查 Postgres 连接 / `DB_DSN` |

---

*本手册依据当前 `mfa-service/` 源码编写。若代码演进（尤其是 TOTP 参数、鉴权模型、恢复码接线），请同步更新本文档。*
