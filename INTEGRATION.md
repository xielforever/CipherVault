# Drift 接入指南

把 Drift 的 secret provider 从真实 HashiCorp Vault 切到 mini-vault。Drift 只需要
两件事:一个能探活的地址,一个能读 KV-v2 的 token。下面是端到端步骤。

```
Drift  --(DRIFT_VAULT_ADDR / DRIFT_VAULT_TOKEN)-->  mini-vault (本服务)
        GET /v1/sys/health          (周期探活)
        GET /v1/secret/data/<path>  (secret_ref 解析)
```

---

## 0. 启动 mini-vault

```bash
export MINI_VAULT_TOKENS="change-me-token"
export MINI_VAULT_SEED="seed.example.json"     # 已含 secret/data/drift/conn1 -> password
./mini-vault                                    # 监听 127.0.0.1:8200
```

token 用作 Drift 的 `X-Vault-Token`,生产请换成强随机值(可用 `openssl rand -hex 32`)。

## 1. 点 Drift 之前先自检(强烈建议)

跑 `scripts/verify.sh`,它会**重放 Drift 的真实调用**并断言响应形状:

```bash
VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=change-me-token bash scripts/verify.sh
```

期望输出(全部 `[PASS]`):

```
== mini-vault / Drift contract verification ==
  health  GET /v1/sys/health -> 200                         [PASS]
  health  initialized=true sealed=false                     [PASS]
  read    GET /v1/secret/data/drift/conn1 (good token) -> 200 [PASS]
  read    body has data.data.password (Drift's parse path)  [PASS]
  auth    read with wrong token -> 403                      [PASS]
  nf      read missing path -> 404                          [PASS]
  guard   invalid-char path -> 400                          [PASS]
== result: 7 passed, 0 failed ==
```

**只要这步全过,mini-vault 这侧就 100% 就绪。** 后续问题一定出在 Drift 配置或网络,
而非 mini-vault。

## 2. 放好 secret(给 Drift 读的那个密码)

seed 模式(见 `seed.example.json`)或运行时灌入。**路径必须是 KV-v2 的 data 路径**:

```bash
curl -s -X POST http://127.0.0.1:8200/v1/secret/data/drift/conn1 \
  -H "X-Vault-Token: change-me-token" -H "Content-Type: application/json" \
  -d '{"data":{"password":"真实的DB密码","username":"drift","host":"db.local","port":"5432"}}'
```

## 3. Drift 环境变量

```bash
export DRIFT_VAULT_ADDR=http://127.0.0.1:8200
export DRIFT_VAULT_TOKEN=change-me-token   # 必须等于上面的 MINI_VAULT_TOKENS 之一
```

(可参考 `.env.drift.example`。)

## 4. Drift 应用配置

```yaml
secret_providers: [vault]
allow_plaintext_connection_passwords: false
```

`allow_plaintext_connection_passwords: false` 正是强制密码必须走 `secret_ref` 解析、
不能硬编码进连接串 —— 这一项由 mini-vault 满足。

## 5. 连接密码改用 secret_ref

把连接的密码字段从明文值改成引用:

```
secret_ref: vault:secret/data/drift/conn1#password
```

格式:`vault:{path}#{field}`。`#password` 选中第 2 步写入的 `password` 字段。Drift
先取 `data.data.password`,拿不到再回退 `data.password`。

## 6. 验证(对接 Drift 后)

```bash
# (a) vault 依赖健康 -> status=UP(因为 /v1/sys/health 返回 200)
curl -s <drift>/api/v1/system/dependencies | jq

# (b) 两个 production blocker 消失
curl -s <drift>/api/v1/system/capabilities | jq '.production_blockers'
# 期望:L2_EXTERNAL_SECRET_PROVIDER_* 两条都没了
```

成功标志:用该连接能真正打开目标数据库(密码被正确解析)。

---

## 部署形态与网络

| 场景 | `DRIFT_VAULT_ADDR` | 备注 |
|---|---|---|
| Drift 与 mini-vault 同机 | `http://127.0.0.1:8200` | 默认,HTTP 可接受 |
| Drift 在 Docker,mini-vault 在宿主 | `http://host.docker.internal:8200` | mini-vault 需绑 `0.0.0.0` |
| 都在 docker-compose | `http://mini-vault:8200` | 同一 compose network,用 service 名 |
| 跨网络/公网 | `https://vault.internal:8200` | **必须** TLS + 网络层防护 |

跨网络用 TLS:见 `scripts/gen-tls.sh`(自签,dev/staging)或用内部 CA 签发真证书,
然后 `MINI_VAULT_TLS=true` 启动。

---

## 排错(checklist)

| 现象 | 原因 / 处理 |
|---|---|
| Drift 报密码读不到 / 连接打不开 | `secret_ref` 的 path 写成 `secret/drift/conn1`。必须是 `secret/data/drift/conn1`。 |
| mini-vault 返回 403 | `DRIFT_VAULT_TOKEN` 与 `MINI_VAULT_TOKENS` 不一致(注意空格/换行)。 |
| mini-vault 返回 404 | path 拼错,或 secret 没灌入。先跑 `scripts/verify.sh` 确认。 |
| Drift 依赖 vault = DOWN | 健康探活失败。确认 `DRIFT_VAULT_ADDR` 能从 **Drift 进程所在网络** 访问(容器里的 127.0.0.1 不是宿主机的!)。 |
| 自签证书 TLS 握手失败 | Drift 侧需信任该 CA,或 dev 下让 Drift 跳过校验。 |
| Drift 日志出现 `GET /v1/sys/internal/ui/mounts/...` 404 | Drift 在做挂载点发现(契约里 Drift 直接打 data 路径,通常不会)。若出现,需在 mini-vault 补一个 KV-v2 挂载描述端点 —— 反馈给我即可加。 |

> 提示:本仓库没有 Drift 源码,以上基于任务给的 API 契约。真机联调时建议抓一次包
> 对比 Drift 实际请求与 mini-vault 响应,字段名/形状对不上的地方可随时排查。
