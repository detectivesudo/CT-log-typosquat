# ct-typosquat-monitor

[![tests](https://github.com/detectivesudo/CT-log-typosquat/actions/workflows/tests.yml/badge.svg)](https://github.com/detectivesudo/CT-log-typosquat/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

Watches Certificate Transparency (CT) logs for newly issued TLS certificates and flags domains that imitate brands you care about: homoglyphs and IDN/punycode tricks, TLD swaps, typo permutations, brand-plus-keyword combosquats, and brand names hidden in subdomains.

```text
[ 95] PayPal       homoglyph        xn--pypal-4ve[.]com                      IDN/punycode; skeleton 'paypal' == 'paypal'
[ 85] PayPal       subdomain_spoof  paypal[.]com[.]verify-account[.]xyz      'paypal.com' used as a subdomain [suspicious words: verify, account]
[ 80] Microsoft    typo             microsfot[.]com                          transposition
```

Pure Python 3, four dependencies, no API keys, passive only.

## Why it matters

Phishing kits need HTTPS to look legitimate, and every publicly trusted certificate must be logged to CT before browsers accept it. That makes CT logs one of the earliest public signals that someone is standing up `paypa1[.]com` or `login-microsoft[.]top`, often hours before the first phishing email goes out. Blue teams, brand-protection teams and threat-intel analysts use this signal to get lookalikes blocked or taken down before they're used.

## Quick start

Ubuntu / Kubuntu, bash:

```bash
sudo apt update && sudo apt install -y python3 python3-venv git
git clone https://github.com/detectivesudo/CT-log-typosquat.git && cd CT-log-typosquat
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp config.example.yaml config.yaml        # edit the watchlist
python -m ct_monitor check paypal.com.verify-account.example.com
python -m ct_monitor replay fixtures/sample_domains.txt
python -m ct_monitor run --max-certs 2000  # short live test; drop the flag to run forever
```

Windows 11, PowerShell:

```powershell
py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item config.example.yaml config.yaml
python -m ct_monitor replay fixtures\sample_domains.txt
```

Alerts go to stdout and `data/alerts.jsonl`.

## Demo

`demo/demo.sh` runs offline against the bundled fixture and RFC 2606 `example.*` names. Nothing is fetched, visited or resolved.

```bash
bash demo/demo.sh
```

A recorded run is in [`demo/sample-output.txt`](demo/sample-output.txt). Replaying `fixtures/sample_domains.txt` (22 names: 14 lookalikes, 8 legitimate or unrelated) gives 14 matches and no false positives:

```text
[ 95] PayPal       homoglyph        paypa1[.]com                             ASCII lookalike; skeleton 'paypal' == 'paypal'
[ 95] PayPal       homoglyph        xn--pypal-4ve[.]com                      IDN/punycode; skeleton 'paypal' == 'paypal'
[ 85] PayPal       tld_swap         paypal[.]co                              .co instead of .com
[ 80] PayPal       combosquat       paypal-login-secure[.]com                'paypal' inside registered domain [suspicious words: login, secure]
[ 85] PayPal       subdomain_spoof  paypal[.]com[.]verify-account[.]xyz      'paypal.com' used as a subdomain [suspicious words: verify, account]
[ 80] PayPal       typo             pyapal[.]com                             transposition
[ 80] PayPal       typo             paypall[.]com                            repetition
[ 95] Microsoft    homoglyph        rnicrosoft[.]com                         ASCII lookalike; skeleton 'microsoft' == 'microsoft'
[ 95] Microsoft    combosquat       micros0ft-support[.]net                  lookalike of 'microsoft' inside registered domain [suspicious words: support]
[ 80] Microsoft    combosquat       office365-signin[.]top                   'office365' inside registered domain [suspicious words: signin]
[ 80] Microsoft    typo             microsfot[.]com                          transposition
[ 80] Coinbase     combosquat       coinbase-wallet-recovery[.]com           'coinbase' inside registered domain [suspicious words: wallet, recovery]
[ 95] Coinbase     homoglyph        xn--coinbse-6fg[.]com                    IDN/punycode; skeleton 'coinbase' == 'coinbase'
[ 85] Coinbase     tld_swap         coinbase[.]app                           .app instead of .com
```

Each JSON line (`replay --json`, or `data/alerts.jsonl` in live mode) carries the raw `domain` for tooling plus `domain_defanged`, `domain_unicode`, `brand`, `technique`, `detail`, `score`, `reasons`, `issuer`, `cert_sha256`, `source` and `log_index`.

### Live run

A 10-minute live test on 24 Nov 2026 read 20,000 certificates (34,931 names) from Google's Argon 2027h1 log and raised 7 alerts with the example watchlist. Two followed the "Microsoft error / virus found" pattern typical of tech-support scams, using accented letters to dodge exact-match filters; one was 2-edit typo noise that `min_score: 70` drops. The flagged names aren't published here: they're unconfirmed, and a flag is a lead for an analyst, not a verdict.

## How it works

```text
CT source ──► names from SAN/CN ──► matcher ──► SQLite de-dup ──► stdout / JSONL / webhook
 (RFC 6962 log, crt.sh,             (score 0-100)  (one alert per
  or CertStream)                                    domain + brand)
```

### Sources (`source.type`)

| type | what it does | notes |
|---|---|---|
| `ctlog` (default) | Tails a CT log directly with the RFC 6962 API (`get-sth`, `get-entries`) and parses X.509 certs and precerts itself. | No third-party aggregator. Resumes from a cursor stored in SQLite. |
| `crtsh` | Polls crt.sh's JSON search for each keyword. | Sees every log, but crt.sh is a free community service: poll hourly or slower. The first poll records a baseline without alerting. |
| `certstream` | Reads a CertStream-compatible websocket. | Full-firehose coverage, ideally from a self-hosted `certstream-server-go`. Needs `requirements-certstream.txt`. |

### Detection techniques

| technique | example (defanged) | base score |
|---|---|---|
| `homoglyph` | `paypa1[.]com`, `rnicrosoft[.]com`, `xn--pypal-4ve[.]com` (Cyrillic а) | 95 |
| `tld_swap` | `paypal[.]co`, `coinbase[.]app` | 85 |
| `combosquat` (lookalike keyword) | `micros0ft-support[.]net` | 85 |
| `homoglyph` (IDN + 1 edit) | `xn--paypal-4nf[.]com` (`pa` + Cyrillic а + `ypal`) | 85 |
| `typo` (1 edit) | omission, repetition, transposition, keyboard slip, bitsquat, vowel swap, hyphenation | 80 |
| `subdomain_spoof` (full brand domain) | `paypal[.]com[.]verify-account[.]xyz` | 75 |
| `combosquat` (keyword) | `paypal-login-secure[.]com` | 70 |
| `typo` (2 edits, brand labels of 8+ chars) | `cionbsae[.]pro` | 65 |
| `subdomain_spoof` (keyword) | `paypal[.]secure-billing[.]info` | 60 |

- **Suspicious words** such as `login`, `verify`, `wallet` or `support` anywhere in the name add 10 points.
- **IDN typos** are caught too: a punycode label whose skeleton is one edit from the brand (an extra or swapped Unicode lookalike) scores as a homoglyph, not a weak combosquat.
- **Homoglyphs** are folded to an ASCII "skeleton" before comparing (Cyrillic, Greek and Latin lookalikes, `0/o`, `1/l`, `rn/m`, `vv/w`), in the spirit of Unicode TR39.
- **Registered domains** are split with the Public Suffix List (bundled `tldextract` snapshot, no network call), so `paypal[.]co[.]uk` is a TLD swap, not a subdomain.

### False-positive controls

A per-brand `allow` list of the brand's own domains, `trusted_issuers` to skip certs from the brand's own CA, global `ignore_patterns`, `min_score`, and minimum lengths so short keywords like `ups` don't match `groups`.

### Performance

The matcher scores about 25,000 names per second per core against the three-brand example watchlist (50,000 random names, Python 3.13). Brand skeletons are computed once, and edit distance is skipped when the lengths alone rule a match out. Cost grows roughly linearly with the number of brands.

## Configuration

Everything lives in `config.yaml`; `config.example.yaml` documents every option.

```yaml
watchlist:
  - name: PayPal
    domains: [paypal.com]                 # the brand's real registered domains
    keywords: [paypal]                    # extra strings to look for
    allow: [paypal.me, paypalobjects.com] # legit domains that would otherwise match
    trusted_issuers: []                   # e.g. [Microsoft Corporation] for brands with their own CA
matching:
  min_score: 60
source:
  type: ctlog
  ctlog:
    logs: [https://ct.googleapis.com/logs/us1/argon2027h1/]
alerts:
  jsonl: data/alerts.jsonl
  webhook:
    enabled: false
    url_env: CT_MONITOR_WEBHOOK_URL       # the URL itself is never in the config
```

CT logs are sharded by certificate *expiry* date (`argon2027h1` holds certs expiring in the first half of 2027). Most certs issued today land in next half-year's shard, so update `logs` about every six months from the log list Google publishes for Chrome.

| command | what it does |
|---|---|
| `ct-monitor run [--max-certs N]` | watch the configured source |
| `ct-monitor check DOMAIN...` | score domains from the command line |
| `ct-monitor replay FILE [--json]` | score a file of domains (one per line, or JSONL) |

Global flags: `-c/--config PATH` (default `config.yaml`), `-v/--verbose`, `--version`. `pip install .` also installs the `ct-monitor` entry point.

## Running on a VPS with systemd

```bash
# dedicated user with no shell and no home login
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ctmon

sudo git clone https://github.com/detectivesudo/CT-log-typosquat.git /opt/ct-typosquat-monitor
cd /opt/ct-typosquat-monitor
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt

sudo install -d -m 750 -o root -g ctmon /etc/ct-monitor
sudo install -m 640 -o root -g ctmon config.example.yaml /etc/ct-monitor/config.yaml
# in /etc/ct-monitor/config.yaml set:
#   store.path:   /var/lib/ct-monitor/ct_monitor.db
#   alerts.jsonl: /var/lib/ct-monitor/alerts.jsonl

# optional webhook: the URL lives only in a root-owned env file
echo 'CT_MONITOR_WEBHOOK_URL=https://discord.com/api/webhooks/<id>/<token>' | sudo tee /etc/ct-monitor/env >/dev/null
sudo chmod 640 /etc/ct-monitor/env && sudo chown root:ctmon /etc/ct-monitor/env

sudo cp deploy/ct-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ct-monitor
journalctl -u ct-monitor -f
```

The unit runs as `ctmon`, gets a private `/var/lib/ct-monitor` via `StateDirectory=`, and is sandboxed (`ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, `PrivateUsers`, a `@system-service` syscall filter, no capabilities, IPv4/IPv6 sockets only). `systemd-analyze security ct-monitor` rates it 1.1 out of 10 (lower is better).

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite covers matching and scoring (legit vs lookalike names, typo classification, thresholds, ignore rules), the SQLite de-dup and cursors, trusted-issuer suppression, crt.sh baselining, CertStream parsing, and RFC 6962 leaf parsing using throwaway self-signed certs built in the test. CI runs it on every push.

## Security notes

- **Least privilege.** Runs as a dedicated system user with no login shell; the systemd unit allows writes only to `/var/lib/ct-monitor` and drops all capabilities. It never needs root or inbound ports.
- **No secrets in the repo.** The webhook URL is read from the environment variable named in `alerts.webhook.url_env`, set via a root-owned `EnvironmentFile`. `config.yaml`, `.env`, databases and alert files are git-ignored. The webhook is off by default and must be `https://`.
- **Respectful rate limits.** One request at a time with a minimum gap (`http.min_request_interval`, default 1 s), exponential backoff with full jitter, `Retry-After` honoured on HTTP 429, and a descriptive `User-Agent`.
- **Untrusted input.** Certificate contents are attacker-controlled. The parser uses `cryptography`'s X.509 loader, skips malformed entries instead of crashing, and never executes, fetches or resolves anything from a cert. Domains are defanged in human-facing output and webhook messages so chat clients don't turn them into links.
- **Passive only.** The monitor reads public CT data. It doesn't visit, scan or resolve flagged domains; do follow-up (screenshots, WHOIS, takedown requests) deliberately and from an isolated environment.
- **CI** runs with a read-only `GITHUB_TOKEN` and doesn't persist checkout credentials.

## Limitations

- Tailing one log over HTTP at a polite rate samples the stream (about 30 certs per request). For complete coverage run several logs, or a self-hosted CertStream server with `source.type: certstream`.
- Google's logs publish a new tree head periodically, so new entries arrive in bursts.
- The confusables table is a hand-picked subset of TR39, so rarer scripts can slip through.
- 2-edit typo matching on long brand names is noisy; tune `min_score` per watchlist.
- A match is a lead, not proof of phishing. Plenty of flagged names are parked, defensive or unrelated.

## Roadmap

- [ ] Enrich alerts with DNS and WHOIS registration age
- [ ] Sandboxed landing-page screenshots for high scores
- [ ] Load the full Unicode TR39 confusables table
- [ ] Export to MISP / STIX and a SIEM-friendly syslog sink
- [ ] Watch several logs from the official log list automatically
- [ ] Dockerfile for one-command deploys

## Project layout

```text
ct_monitor/
  matcher.py     detection logic and scoring
  homoglyphs.py  confusable-character skeletons
  ctlog.py       RFC 6962 log tailer and leaf parser
  sources.py     crt.sh and CertStream sources
  store.py       SQLite de-dup and cursors
  alerts.py      stdout, JSONL and webhook sinks
  http.py        polite HTTP client (spacing, retries, backoff)
  config.py      YAML config loader and validation
  monitor.py     main loop
  cli.py         run / check / replay commands
tests/           pytest suite
deploy/          hardened systemd unit
fixtures/        sample domains for offline demos
demo/            demo script and recorded output
```

## License

[MIT](LICENSE) © 2026 detectivesudo
