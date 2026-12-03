# pq-auth-gap

**How much of the web has switched to post-quantum encryption?**

Live page: <https://www.krisselberg.com/post-quantum>

A TLS handshake does two jobs. The key exchange keeps the session secret. The
certificate proves who the server is. On 3 December 2026, the day after eight
large technology companies signed a statement backing the NSA's post-quantum
advisory, I scanned 1,059 hosts to see how far each job has moved.

- **Key exchange is under way but not finished, even among the signers.** 8 of
  the 50 signatory hosts I tested picked a classical key exchange. 7 are
  Microsoft's, including `login.microsoftonline.com` and `github.com`; the
  eighth is Oracle's object storage. Across the 830 hosts that answered, 533
  (64.2%) can do a hybrid ML-KEM key exchange.
- **Certificates have not started and cannot start yet.** 0 of 830 hosts have
  a post-quantum certificate. That is expected: as far as I can tell no public
  certificate authority issues them. The scan confirms the zero, and will show
  when it changes. Meanwhile 821 of 830 hosts (98.9%) have a P-256 or RSA-2048
  key somewhere between the leaf certificate and the root.

![Scorecard: key exchange for the eight signatories, NSA and CISA](assets/signatories_scorecard.png)

## Why now

On 2 December 2026 the NSA published an advisory on moving to post-quantum
cryptography, with a joint statement from the NSA, CISA and the Office of the
National Cyber Director. Eight companies signed a statement in support:
Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle.

I link the documents and the reporting instead of summarizing them:

- NSA advisory (PDF): <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>.
  The server refused my automated download, so I have not quoted it here.
- [Breaking Defense, 2 Dec 2026](https://breakingdefense.com/2026/12/nsa-urges-immediate-shift-to-post-quantum-encryption-for-national-security-systems/)
- [SecurityWeek](https://www.securityweek.com/governments-tech-giants-urge-faster-transition-to-post-quantum-cryptography/)
- [Al Jazeera, 3 Dec 2026](https://www.aljazeera.com/economy/2026/12/3/tech-giants-urge-shift-to-post-quantum-encryption-after-us-govt-warning)

## Story A and Story B

**Story A is about secrecy.** Someone records your encrypted traffic today and
decrypts it years later, once they can break the key exchange. The fix is a
post-quantum key exchange, in practice the hybrid group `X25519MLKEM768`. This
is the half the industry has shipped.

**Story B is about identity.** Someone who can break RSA or elliptic-curve
signatures forges a certificate and impersonates a site, or a certificate
authority. The fix is post-quantum signatures on every certificate from the
leaf to the root. This is the half nobody has shipped on the public web.

The two stories have different clocks. Story A does damage backwards in time:
traffic recorded today is exposed later, so the fix had to come first, and it
did. Story B does damage only from the day the break exists. That is the usual
reason to do certificates second. But it also means there is no early warning
for Story B, and replacing certificates, intermediates and roots takes years.
If the break comes sooner than planned, the key exchange will be ready and the
certificates will not.

It is also not a switch a site owner can flip today. As far as I can tell no
public certificate authority issues ML-DSA certificates for the web yet, and
browsers plan a different design, Merkle Tree Certificates. See
[Chrome's roadmap](https://www.chromium.org/Home/chromium-security/post-quantum-auth-roadmap/)
and [Let's Encrypt's plan](https://letsencrypt.org/2026/06/03/pq-certs). The
zero in this scan measures the whole system, not a failing by any one company.

## Results, 3 December 2026

Percentages are shares of the hosts that answered on port 443.

| | Signatories | .gov | Tranco top 1,000 | All |
|---|---|---|---|---|
| Hosts scanned | 50 | 9 | 1,000 | 1,059 |
| Hosts that answered | 50 | 9 | 771 | 830 |
| Can do post-quantum key exchange | 43 (86.0%) | 9 (100.0%) | 481 (62.4%) | 533 (64.2%) |
| Pick it when the client lists classical first | 33 (66.0%) | 4 (44.4%) | 369 (47.9%) | 406 (48.9%) |
| Post-quantum certificate | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) |
| P-256 or RSA-2048 key on the certificate path | 50 (100.0%) | 9 (100.0%) | 762 (98.8%) | 821 (98.9%) |

Leaf certificate keys across all 830 hosts: RSA 2048 on 504, ECDSA P-256 on
304, RSA 4096 on 12, ECDSA P-384 on 7, RSA 3072 on 3.

![Tranco top 1,000 breakdown](assets/tranco_breakdown.png)

### The signatories

Six of the eight negotiate post-quantum key exchange on every host I tested.
Two do not.

| Company | Hosts tested | Post-quantum key exchange | Hosts without it |
|---|---|---|---|
| Amazon | 7 | 7 | |
| Anthropic | 5 | 5 | |
| Apple | 6 | 6 | |
| Cloudflare | 4 | 4 | |
| Google | 6 | 6 | |
| Microsoft | 10 | 3 | `login.microsoftonline.com`, `login.live.com`, `graph.microsoft.com`, `management.azure.com`, `outlook.office365.com`, `github.com`, `api.github.com` |
| OpenAI | 5 | 5 | |
| Oracle | 7 | 6 | `objectstorage.us-ashburn-1.oraclecloud.com` picks classical P-256 unless the client offers only hybrid groups |

- The five Microsoft sign-in, Graph, Azure management and Outlook hosts accept
  only the NIST curves (P-256, P-384, P-521). They drop the connection when a
  client offers only X25519 or only a hybrid group.
- `github.com` and `api.github.com` negotiate X25519 and refuse every hybrid
  group.
- Oracle object storage supports `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024` but not `X25519MLKEM768`, the group browsers send. A
  client that offers what Chrome offers gets classical P-256.

The host list is my choice of well-known marketing, sign-in, API, developer
and storage endpoints for each company. It is in
[`data/targets_fixed.csv`](data/targets_fixed.csv). It is a sample, not an
audit of everything these companies run.

## How I measured it

One Go program, [`cmd/pqscan`](cmd/pqscan/main.go), runs three probes against
each host. All three use the same IP address, so they talk to the same server.

**Probe A, post-quantum offered.** Go's `crypto/tls` offers the three hybrid
groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) together
with X25519, P-256, P-384 and P-521, and sends key shares for
`X25519MLKEM768` and X25519. I record the group the server picks
(`kex_pq_first`). If the server picks a classical group, I connect again
offering only the three hybrids. A host counts as able to do post-quantum key
exchange (`pq_kex_supported`) if either handshake ends on a hybrid group.

**Probe B, classical listed first.** Go has ignored the order of
`CurvePreferences` since 1.24, so this probe uses OpenSSL:

```bash
openssl s_client -connect $IP:443 -servername $HOST -tls1_3 -brief -groups X25519:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256
```

OpenSSL sends a key share only for the first group, X25519. A server that
still ends on a hybrid group (`server_prefers_pq`) has asked for a second
round trip to get it.

**Probe C, certificates.** From the Go handshake I read the key type and
signature algorithm of the leaf and the first intermediate, then build the
path to a trusted root and read the root too. `chain_has_p256` and
`chain_has_rsa2048` say whether either of those key sizes appears anywhere on
that path. Then I ask for a handshake that could only succeed with a
post-quantum certificate:

```bash
openssl s_client -connect $IP:443 -servername $HOST -tls1_3 -brief -sigalgs mldsa65:mldsa44:mldsa87
```

`pq_auth_ready` is true if that handshake succeeds, or if every certificate on
the path has a post-quantum key and signature.

### What the numbers do not show

- **One vantage point.** I scanned from one home internet connection. Large sites answer differently by region and by IP address, and I
  tested one address per host. Two runs from
  that connection differed by 0.2 percentage points on the Tranco
  key-exchange figure. A third run the same hour from a GitHub runner, with
  OpenSSL 3.5.10 instead of 4.1.1, gave 62.4%, 47.7%, 0.0% and 98.7% for the
  four Tranco figures, against 62.4%, 47.9%, 0.0% and 98.8% here.
- **Bare domains.** For Tranco I probe the listed domain and fall back to
  `www.` only if it does not answer. The two can differ: `amazon.com`
  negotiated X25519 while `www.amazon.com` negotiated `X25519MLKEM768`.
- **229 Tranco domains did not answer.** 186 have no address at the bare
  domain or `www.`; most are names used for infrastructure, such as
  `akamaiedge.net`. They are left out of the percentages.
- **"Picks it when classical is listed first" is not a vulnerability.**
  Browsers send a post-quantum key share, so a server that answers "No" here
  still gives browsers a post-quantum key exchange. The column shows how far a
  server will go for a client that did not ask.
- **Port 443 only.** Mail, SSH, VPNs and internal services are not covered.
- **P-256 and RSA-2048** are flagged because they are the smallest keys in
  common use, not because larger classical keys are safe from a quantum
  computer.

## Reproduce it

You need Go 1.26 or later and OpenSSL 3.5 or later on your `PATH`.

```bash
go version && openssl version
```

```bash
go run ./cmd/pqscan
```

That reads [`targets.csv`](targets.csv) and writes `web/latest.json` and
`data/scan_<today>.csv`. It takes about three minutes. Useful flags:
`-cohort signatory`, `-limit 50`, `-c 16`, `-pref-probe=false`,
`-openssl /path/to/openssl`.

If your OpenSSL is older than 3.5 the scanner says so, skips Probe B and the
ML-DSA handshake, and reports them as not measured. Docker gives you a new
enough one:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.26-alpine sh -c 'apk add --no-cache openssl && go run -buildvcs=false ./cmd/pqscan'
```

`targets.csv` pins Tranco list `94LZ2` (the ID is in
`data/tranco_list_id.txt`). To move to today's list:

```bash
scripts/update_targets.sh latest
```

To redraw the charts:

```bash
python3 -m venv .venv && .venv/bin/pip install matplotlib && .venv/bin/python scripts/charts.py
```

## The website

`web/` is a static page with no build step. It reads `web/latest.json`.

```bash
python3 -m http.server 8765 --directory web
```

The "Check a domain" box calls a small Go service, [`cmd/api`](cmd/api/main.go):

```bash
go run ./cmd/api
```

```bash
curl 'http://localhost:8080/api/check?host=example.com'
```

The service accepts only public DNS names, refuses anything that resolves to a
private or reserved address, connects only to port 443, allows 12 checks a
minute for each client address, and caches each answer for five minutes.

### Deploy

API on Fly.io (the `Dockerfile` and `fly.toml` are in the repo root):

```bash
fly launch --copy-config --name pq-auth-gap-api --region iad --now
```

Later deploys:

```bash
fly deploy
```

Put the API's address in `web/config.js`
(`window.PQ_API_BASE = "https://pq-auth-gap-api.fly.dev";`), then publish the
page on Cloudflare. [`wrangler.jsonc`](wrangler.jsonc) serves the `web`
directory as static files:

```bash
npx wrangler deploy
```

To have every daily scan redeploy the page, connect the GitHub repo to the
Worker in the Cloudflare dashboard (Settings, Builds): no build command,
deploy command `npx wrangler deploy`.

The page can also be hosted apart from this repository. Set
`window.PQ_DATA_URL` in `config.js` to the address of `latest.json`, and the
page loads its results from there. The copy at
<https://www.krisselberg.com/post-quantum> does this: it reads each day's
results from this repository on GitHub, so it stays current without a
redeploy.

## Daily scan

[`.github/workflows/daily-scan.yml`](.github/workflows/daily-scan.yml) runs
the scanner at 06:17 UTC each day and commits `web/latest.json` and a dated
CSV. It scans from a GitHub runner, so its numbers will differ a little from
the 3 December scan above, which is kept in
[`data/scan_2026-12-03.csv`](data/scan_2026-12-03.csv).

## Layout

```
cmd/pqscan/      the scanner
cmd/api/         the live-check service
internal/probe/  the three probes, shared by both
targets.csv      every host scanned (built by scripts/update_targets.sh)
data/            dated scan results, the fixed host list, the Tranco list ID
web/             the dashboard and latest.json
assets/          charts (drawn by scripts/charts.py)
```

## License

MIT. See [LICENSE](LICENSE).
