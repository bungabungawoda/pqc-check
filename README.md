# PQC Check

[English](README.md) | [简体中文](README.zh-CN.md)

A TLS 1.3 post-quantum key exchange checker implemented as a single Cloudflare
Worker.

It serves both a web UI and an API. It does not need Pages, KV, D1, Durable
Objects, or an external server.

Live demo: <https://pqc-check.youronlinetools.workers.dev>

## Web UI

Supports English, Simplified Chinese, and Traditional Chinese. The first visit
follows the browser language. Use the language selector in the top-right to
override it. The choice is stored in `localStorage`; select "Auto (system)" to
follow the browser again.

## What it detects

The checker starts a TLS 1.3 handshake with the target and offers key shares for
`X25519MLKEM768` (0x11EC) and `X25519` (0x001D). It then reads the group
the server actually selects in its ServerHello or HelloRetryRequest (HRR).

| Probe | supported_groups | key_share | Purpose |
|---|---|---|---|
| A | PQC, X25519, P-256 | PQC, X25519 | Browser-like request: which group wins? |
| B | X25519, PQC, P-256 | X25519, PQC | Reverse order: does the server follow the client? |
| C | PQC | PQC | Does the server accept PQC? |
| D | PQC, X25519, P-256 | X25519 | PQC first but no PQC share: does the server use HRR? |
| E | X25519, PQC, P-256 | X25519 | PQC last and no PQC share: does the server still use HRR? |

P-256 only appears in `supported_groups`; no P-256 key share is sent. This lets
TLS 1.2-only servers return a normal ServerHello instead of
`handshake_failure`. PQC detection still looks only at PQC and X25519. If both A
and B negotiate TLS 1.2, the verdict is `tls13_unsupported`.

D and E test the same question with two client orderings. The client advertises
PQC in `supported_groups` but sends only an X25519 key share. D puts PQC first;
E puts PQC last. Only when both D and E return `hrr` with PQC selected can we say
the server strictly prefers PQC rather than following the client order.

Verdicts:

| verdict | Meaning |
|---|---|
| `pqc_preferred` | A and B both select PQC; the server does not depend on client order |
| `pqc_order_dependent` | A selects PQC, B selects X25519 |
| `pqc_supported` | PQC was observed, but A/B are incomplete and order is inconclusive |
| `pqc_supported_not_preferred` | C selects PQC, but A/B do not |
| `classical_only` | Only classical groups are selected |
| `tls13_unsupported` | TLS 1.3 is not supported |
| `blocked` | The target is inside Cloudflare and the Worker cannot probe it |
| `probe_failed` | Timeout, connection dropped, or handshake failed |

The API also returns two boolean fields:

| Field | Meaning |
|---|---|
| `strict_pqc_preference` | A and B both select PQC; the server does not depend on which share is sent first |
| `hrr_prefers_pqc` | D and E both use HRR to request PQC even when PQC is last and no PQC share was sent |

## Hard limits

Cloudflare Workers' `connect()` cannot connect to:

- Cloudflare IP ranges
- `localhost`
- Private network IPs

As a result, Cloudflare-fronted sites such as `cloudflare.com` and
`example.com` return `blocked`. This is a runtime safety restriction, not a free
plan quota and not evidence that the site lacks PQC support.

`wrangler dev` runs under Miniflare locally and does not apply this IP
restriction; DNS also uses the local resolver. Results from local dev do not
represent the production Worker's egress behavior.

Results reflect CDN edge behavior, not the origin server. They can vary by
region and over time.

## Deploy

```bash
npm install
npm run typecheck
npm test
npx wrangler dev --remote
npx wrangler deploy
```

`wrangler dev` can exercise `cloudflare:sockets` locally, but its egress is your
local network. To test the real Cloudflare egress, use `wrangler dev --remote`
or deploy a preview Worker.

After deployment:

```bash
curl 'https://pqc-check.<your-subdomain>.workers.dev/api/check?host=www.python.org'
```

Live demo: <https://pqc-check.youronlinetools.workers.dev>

The `workers.dev` default domain is often reset by TLS filtering in mainland
China. For users there, attach a custom domain in Cloudflare.

## Fixed public key constants

`src/keys.ts` contains three fixed public keys: an ML-KEM encapsulation key
(1184 B), an X25519 public key (32 B), and a P-256 public key (65 B). They are
used only to construct key shares. The probe never completes a handshake and
never decapsulates, so no private key is needed.

Regenerate them with:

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

After generating them, delete the private keys and keep only the base64 public
keys.

## Runtime behavior

- Connects only to port 443 and performs only a TLS handshake; no HTTP request is sent.
- Does not validate certificates. It probes key exchange, not certificate signature algorithms.
- Caches results with the Cache API: normal results for 1 hour, `probe_failed` for 5 minutes.
- Rate limiting is a per-isolate in-memory Map: 20 requests per minute per IP. It is best-effort, not globally exact.
- Runs five probes in parallel per request. D and E do not retry HRR, to avoid extra connections.

## Acceptance targets

Measured in 2026-12; edge behavior can change.

| Target | Expected |
|---|---|
| `www.python.org` | Probeable; A selects PQC, B selects X25519 |
| `www.microsoft.com` | Probeable; A selects PQC, B selects X25519 |
| `github.com` | Probeable; A/B currently select X25519 (classical only) |
| `cloudflare.com` | `blocked` (Cloudflare itself) |

## Layout

```text
src/index.ts        Worker routing, cache, rate limiting, response assembly
src/probe.ts        connect() and TLS record I/O
src/tls-wire.ts     ClientHello construction, ServerHello/HRR parsing
src/classify.ts     Probe outcomes -> verdict
src/host.ts         Hostname normalization and basic validation
src/keys.ts         Fixed ML-KEM / X25519 / P-256 public keys
public/             Single-page UI
```

## License

MIT. See [LICENSE](LICENSE).
