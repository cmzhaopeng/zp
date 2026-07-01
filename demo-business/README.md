# demo-business — 使用 MFA 服务的演示业务系统

一个最小可用的业务系统,演示如何把 TOTP 多因素认证(MFA)委托给本仓库的 `mfa-service`。
业务系统只保存 **邮箱 + bcrypt 密码哈希 + 是否已绑定 MFA**;TOTP 密钥完全由 `mfa-service` 持有,
业务系统通过 HTTP(服务级 Bearer Key + `X-User-ID`)调用它。

## 认证流程

1. **注册**:提供邮箱 + 静态密码。
2. **首次登录**:密码校验通过后,被强制跳到绑定页,扫描二维码(otpauth,SHA256),
   输入验证器 App 显示的首个 6 位动态码完成绑定。
3. **后续登录**:邮箱 + 密码 + 6 位动态码(双因素)。

页面路由:`/register` `/login` `/mfa/setup` `/mfa/challenge` `/dashboard` `/logout`。

## 运行

先确保 `mfa-service` 已在运行(默认 `http://localhost:8088`)。

```bash
go build -o demo-business .
./demo-business
# 浏览器打开 http://<本机IP>:9090/
```

## 配置(环境变量)

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `LISTEN_ADDR` | `:9090` | 监听地址 |
| `MFA_BASE_URL` | `http://localhost:8088` | mfa-service 地址 |
| `MFA_API_KEY` | `000…0`(32 个 0) | 调用 mfa-service 的服务级 Bearer Key(= mfa-service 的 `MASTER_KEY`) |
| `USERS_FILE` | `users.json` | 本地账号存储文件 |

> ⚠️ 生产环境请把 `MFA_API_KEY` 换成真实 32 字节密钥,并通过环境变量注入,不要写进代码或提交到 git。
> 验证器 App 必须支持 **SHA256**(FreeOTP / Authy / Microsoft Authenticator / 1Password)。

## 与 mfa-service 的对接点

- 绑定:`POST /v1/enroll`,头 `Authorization: Bearer <key>` + `X-User-ID: <邮箱>`,返回 `{secret, uri}`,用 `uri` 生成二维码。
- 校验:`POST /v1/verify`,同样的头,body `{"code":"123456"}`,HTTP 200 即通过。
- 用户身份始终由 `X-User-ID` 决定(这里用邮箱);密钥不落到业务系统。
