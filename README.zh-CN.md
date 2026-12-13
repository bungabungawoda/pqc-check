# PQC Check

[English](README.md) | 简体中文

一个单 Cloudflare Worker 实现的 TLS 1.3 后量子密钥交换检查器。

它同时提供页面和 API，不需要 Pages、KV、D1、Durable Objects 或外部服务器。

线上演示：<https://pqc-check.youronlinetools.workers.dev>

## 页面

支持 English、简体中文、繁體中文。首次访问按浏览器语言自动选择，右上角的
“语言”选择器可以手动切换；选择保存在 `localStorage`，选“跟随系统”恢复自动。

## 能判断什么

对目标域名发起 TLS 1.3 握手，提供 `X25519MLKEM768`（0x11EC）和
`X25519`（0x001D）的 key share，读取 ServerHello 或 HRR 中服务器实际选择的 group。

| 探针 | supported_groups | key_share | 作用 |
|---|---|---|---|
| A | PQC, X25519, P-256 | PQC, X25519 | 现代浏览器式请求，谁赢？ |
| B | X25519, PQC, P-256 | X25519, PQC | 反转顺序，服务器是否跟随客户端？ |
| C | PQC | PQC | 服务器是否接受 PQC？ |
| D | PQC, X25519, P-256 | X25519 | PQC 排第一但不预发 share，服务器是否 HRR？ |
| E | X25519, PQC, P-256 | X25519 | PQC 排最后且不预发 share，服务器是否仍 HRR？ |

P-256 只出现在 `supported_groups` 里，不发送 key share。它让只支持 TLS 1.2
的站点正常返回 ServerHello，而不是直接发 `handshake_failure`；PQC 判定仍然
只看 PQC 与 X25519。A/B 都返回 TLS 1.2 时，结果为 `tls13_unsupported`。

D 与 E 测的是同一件事的两种客户端顺序：客户端只在 `supported_groups` 里声明
PQC，实际只发 X25519 share。D 把 PQC 排在前面，E 把 PQC 排在最后。只有 D/E
都返回 `hrr` 且选中 PQC，才能说明服务器是严格优先 PQC，而不是跟着客户端顺序走。

结果：

| verdict | 含义 |
|---|---|
| `pqc_preferred` | A/B 都选 PQC，服务器不依赖客户端顺序 |
| `pqc_order_dependent` | A 选 PQC，B 选 X25519 |
| `pqc_supported` | 看到了 PQC，但 A/B 不完整，顺序无法判定 |
| `pqc_supported_not_preferred` | C 选 PQC，但 A/B 没选 |
| `classical_only` | 只选经典 group |
| `tls13_unsupported` | 不支持 TLS 1.3 |
| `blocked` | 目标在 Cloudflare 网络内，Worker 无法探测 |
| `probe_failed` | 超时、连接被丢弃或握手失败 |

API 额外返回两个布尔字段：

| 字段 | 含义 |
|---|---|
| `strict_pqc_preference` | A/B 都选 PQC，服务器不依赖“先发哪个 share” |
| `hrr_prefers_pqc` | D/E 都通过 HRR 要求 PQC，即使 PQC 排在最后且没预发 share |

## 硬限制

Cloudflare Workers 的 `connect()` 禁止连接：

- Cloudflare IP 段
- `localhost`
- 私网 IP

所以 `cloudflare.com`、`example.com` 这类 Cloudflare 前置站点会返回
`blocked`。这是运行时安全限制，不是免费版配额，也不是“不支持 PQC”。

`wrangler dev` 由 Miniflare 在本地执行，不套用这条 IP 限制，DNS 也走本机；
本地看到的结果不能代表生产 Worker 的出口行为。

结果反映的是 CDN 边缘行为，不是源站。不同区域、不同时间可能不同。

## 部署

```bash
npm install
npm run typecheck
npm test
npx wrangler dev --remote
npx wrangler deploy
```

`wrangler dev` 可以在本地跑通 `cloudflare:sockets`，但出口是本机网络。
要验证 Cloudflare 真实出口，用 `wrangler dev --remote` 或直接部署 preview Worker。

部署后：

```bash
curl 'https://pqc-check.<your-subdomain>.workers.dev/api/check?host=www.python.org'
```

线上演示：<https://pqc-check.youronlinetools.workers.dev>

`workers.dev` 默认域名在中国大陆常被 TLS 重置；面向大陆用户时需要在
Cloudflare 上换成自定义域名。

## 固定公钥常量

`src/keys.ts` 里是三个固定公钥：ML-KEM encapsulation key（1184 B）、
X25519 public key（32 B）和 P-256 public key（65 B）。它们只用于构造 key share；
探测从不完成握手，也从不解封装，所以不需要私钥。

重新生成：

```bash
openssl genpkey -algorithm ML-KEM-768 -out /tmp/mlkem.pem
openssl pkey -in /tmp/mlkem.pem -pubout -outform DER \
  | tail -c 1184 | base64 | tr -d '\n'

openssl genpkey -algorithm X25519 -out /tmp/x25519.pem
openssl pkey -in /tmp/x25519.pem -pubout -outform DER \
  | tail -c 32 | base64 | tr -d '\n'

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/p256.pem
openssl pkey -in /tmp/p256.pem -pubout -outform DER \
  | tail -c 65 | base64 | tr -d '\n'
```

生成后可以删除私钥，只保留 base64 公钥。

## 运行时行为

- 只连接 443，只做 TLS 握手，不发 HTTP 请求。
- 不校验证书；探测的是 key exchange，不是证书签名算法。
- 结果用 Cache API 缓存：正常结果 1 小时，`probe_failed` 5 分钟。
- 限流是单 isolate 内存 Map，每 IP 20 次/分钟；这是尽力而为，不是全局精确限流。
- 每个请求并行发 5 个探针；D/E 不重试 HRR，避免额外占用连接。

## 验收目标

2026-12 实测；边缘行为可能变化。

| 目标 | 预期 |
|---|---|
| `www.python.org` | 可探测；A 选 PQC，B 选 X25519 |
| `www.microsoft.com` | 可探测；A 选 PQC，B 选 X25519 |
| `github.com` | 可探测；A/B 当前都选 X25519（仅经典） |
| `cloudflare.com` | `blocked`（Cloudflare 自身） |

## 目录

```text
src/index.ts        Worker 路由、缓存、限流、结果组装
src/probe.ts        connect() + 读写 TLS 记录
src/tls-wire.ts     ClientHello 构造、ServerHello/HRR 解析
src/classify.ts     探针结果 -> verdict
src/host.ts         域名规范化与基础校验
src/keys.ts         固定 ML-KEM / X25519 / P-256 公钥
public/             单页 UI
```

## License

MIT，见 [LICENSE](LICENSE)。
