<p align="center">
  <img src="assets/subdomainx-logo.png" alt="SUBDOMAINX logo" width="180">
</p>

<h1 align="center">SUBDOMAINX</h1>

<p align="center"><strong>Passive Subdomain Discovery &amp; Asset Intelligence Aggregator</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.1.2-22D3EE?style=for-the-badge&amp;logo=github" alt="Version 1.1.2">
  <img src="https://img.shields.io/badge/python-3.11%2B-34D399?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/license-MIT-8B5CF6?style=for-the-badge" alt="MIT License">
  <img src="https://img.shields.io/badge/passive-only-0EA5E9?style=for-the-badge" alt="Passive only">
  <img src="https://img.shields.io/badge/API%20keys-none-10B981?style=for-the-badge" alt="No API keys required">
</p>

<p align="center">
  ⭐ <a href="https://github.com/mrdineshpathro-dot/SUBDOMAINX">Star this project</a> ·
  🐛 <a href="https://github.com/mrdineshpathro-dot/SUBDOMAINX/issues">Report an issue</a> ·
  ☕ <a href="https://buymeacoffee.com/mrdineshpathro">Support the author</a>
</p>

**Connect & support:** [GitHub](https://github.com/mrdineshpathro) ·
[Instagram](https://www.instagram.com/mr_dineshpatro) ·
[Buy Me a Coffee](https://buymeacoffee.com/mrdineshpathro)

SUBDOMAINX discovers, normalizes, validates, correlates, enriches, scores and
exports subdomains using **only publicly accessible, unauthenticated passive
intelligence sources**. Built for authorized bug bounty reconnaissance,
defensive asset inventory, security assessments and OSINT research.

> 🛡️ **Passive by design.** No brute forcing, exploitation, credential attacks,
> CAPTCHA bypass or API keys.

| 🔑 API keys | 🔐 Authentication | 💾 Storage | 🌐 Network |
|---|---|---|---|
| Not required | Not required | Local SQLite | Read-only public sources |

---

## Feature highlights

| Feature | What you get |
|---|---|
| 🔭 **14 passive sources** | Certificate transparency, passive DNS, archives and URL observations with per-source health reporting. |
| 🧹 **Smart normalization** | Canonical hostnames from URLs, wildcards, ports, IDN, casing and duplicate separators. |
| 🌐 **DNS + HTTP intelligence** | A/AAAA/CNAME/MX/NS/TXT/CAA, DNSSEC, wildcard detection, HTTP metadata, TLS and ASN enrichment. |
| 🧠 **Explainable scoring** | Transparent 0–100 confidence scores with the exact evidence behind every result. |
| 🕰️ **History & change detection** | First/last seen, new and removed hosts, baseline comparison and watch mode. |
| 📊 **Beautiful reporting** | Terminal dashboards plus TXT, CSV, JSON and a standalone offline HTML report. |
| ⚡ **Flexible performance** | `fast`, `balanced` and `deep` profiles with concurrency, timeout, retry and rate-limit controls. |
| 🔒 **Privacy-first** | No accounts, no secrets, no external database and no response-body storage. |

---

## Table of contents

| | |
|---|---|
| [🚀 Quick start](#quick-start) | [📡 Passive sources](#passive-sources) |
| [🧠 What it does](#what-it-does) | [🎯 Confidence scoring](#confidence-scoring) |
| [⌨️ Command reference](#command-reference) | [📊 Output formats](#output-formats) |
| [🗄️ Local database & history](#local-database--history) | [🔁 Diff, baseline & watch mode](#diff-baseline-and-watch-mode) |
| [🖥️ Interactive mode](#interactive-mode) | [⚙️ Configuration](#configuration) |
| [⚡ Performance profiles](#performance-profiles) | [📁 Project layout](#project-layout) |
| [🎨 GitHub logo prompt](#github-logo-prompt) | [🧪 Running the tests](#running-the-tests) |
| [🛡️ Responsible use](#responsible-use--security-boundaries) | [🛠️ Troubleshooting](#troubleshooting) |
| [🗺️ Upgrade roadmap](#upgrade-roadmap) | [📦 Requirements](#requirements) |

---

## Quick start

### 🧰 Requirements

- Python **3.11+**
- Git
- Internet access for passive sources and optional enrichment

### 🐉 Kali Linux

Kali Linux protects its system Python, so use a virtual environment:

```bash
sudo apt update
sudo apt install python3 python3-venv git

git clone https://github.com/mrdineshpathro-dot/SUBDOMAINX.git
cd SUBDOMAINX
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python subdomainx.py example.com
```

### 📦 Standard installation

```bash
git clone https://github.com/mrdineshpathro-dot/SUBDOMAINX.git
cd SUBDOMAINX
python -m pip install -r requirements.txt

python subdomainx.py example.com
```

Optional: install the `subdomainx` command globally inside your environment:

```bash
pip install .
subdomainx example.com
```

### ▶️ First scans

```bash
# Deep passive run with DNS + HTTP + technology detection
python subdomainx.py example.com --sources all --resolve --probe --tech

# Authorized-research view + standalone HTML report
python subdomainx.py example.com --bugbounty --resolve --probe \
    --output report.html --format html

# Several targets from a file
python subdomainx.py --input domains.txt --resolve --probe
```

> 💡 Human-readable runs start with a branded banner containing clickable
> GitHub, Instagram and Buy Me a Coffee links. Use `--no-banner` to hide it.
> `--quiet` suppresses terminal output, and database commands using
> `--format json` remain machine-readable.

---

## What it does

```text
🛰️ Collection → 🧹 Normalization → ✅ Validation → 🧩 Deduplication
→ 🔗 Source correlation → 🌐 DNS/HTTP enrichment → 🧠 Technology detection
→ ☁️ Cloud/CDN classification → 🎯 Confidence scoring → 🕰️ History
→ 📊 Export & reporting
```

- **🔭 Collection** — 14 unauthenticated passive source adapters, executed
  concurrently with per-source rate limiting.
- **🧹 Normalization** — collapses URLs, ports, schemes, trailing dots, wildcard
  notation, uppercase, percent-encoding, duplicate separators and IDN into one
  canonical hostname. Rejects `javascript:`, `data:`, `file:`, `localhost`, IP
  literals and metadata addresses.
- **✅ Validation** — strict registrable-domain scope enforcement with correct
  handling of `co.uk`, `com.au`, `co.in`, `org.uk`, … (`example.com.evil.com`
  and `fooexample.com` are rejected).
- **🧩 Deduplication** — across case, trailing dot, scheme, port, wildcard
  notation and source duplication while preserving provenance.
- **🔗 Correlation** — every host knows which sources saw it, how often and when
  it was first and last observed.
- **🌐 DNS enrichment** — A, AAAA, CNAME, MX, NS, TXT, CAA, optional DNSSEC,
  internal-looking detection and reliable wildcard detection.
- **🌐 HTTP enrichment** — status, redirect chain, title, server, content type,
  size, timing and TLS certificate metadata.
- **🧠 Fingerprinting** — technology, CDN and cloud provider classification with
  explicit evidence and honest confidence levels.
- **🎯 Scoring** — an explainable 0–100 confidence score plus reconnaissance
  priority ordering.
- **🕰️ History** — first seen / last seen, current vs historical and change
  detection between runs.
- **📊 Reporting** — terminal dashboard, JSON, CSV, TXT and a standalone offline
  HTML report.

---

## Command reference

```text
subdomainx <domain> [options]
subdomainx <history|new|removed|sources|stats|targets|show> <domain> [--db FILE]
```

### 🎯 Targets

| Flag | Description |
|---|---|
| `domain` | Root domain, positional |
| `--input FILE` | File with one domain per line; `#` comments allowed |
| `--scope FILE` | Restrict results to listed patterns such as `*.example.com` |
| `--exclude FILE` | Drop hosts matching the listed patterns |

### 🔎 Discovery

| Flag | Description |
|---|---|
| `--sources all` / `--sources crtsh,urlscan` | Select sources |
| `--list-sources` | Show the source catalogue and exit |
| `--filter REGEX` | Keep only hosts matching the regex |
| `--exclude-regex REGEX` | Drop hosts matching the regex |
| `--history` | Include archive sources and mark historical hosts |

### 🌐 Enrichment

| Flag | Description |
|---|---|
| `--resolve` / `--no-resolve` | DNS enrichment on/off |
| `--probe` / `--no-probe` | HTTP probing on/off |
| `--tech` | Technology detection; implies HTTP probing |
| `--tls` | Capture TLS certificate metadata |
| `--asn` | Enrich resolved IPs with public ASN metadata |
| `--profile fast\|balanced\|deep` | Performance profile |

### ⚙️ Engine

| Flag | Description |
|---|---|
| `--threads N` | Global concurrency; default `10` |
| `--timeout N` | Per-request timeout in seconds; default `10` |
| `--retries N` | Retries per request; default `2` |
| `--rate-limit SECONDS` | Minimum interval between requests to one source |

### 💾 Cache & storage

| Flag | Description |
|---|---|
| `--cache` / `--no-cache` | Enable/disable the local response cache |
| `--cache-ttl SECONDS` | Cache TTL in seconds; default `86400` |
| `--clear-cache` | Delete cached responses and exit |
| `--db FILE` | SQLite path; default `subdomainx.db` |
| `--no-db` | Do not write to the database |

### 📤 Output

| Flag | Description |
|---|---|
| `--output FILE`, `-o` | Write the report to a file |
| `--format txt\|json\|csv\|html` | Report format |
| `--output-profile minimal\|standard\|detailed` | Terminal layout |
| `--bugbounty` | Authorized-research view |
| `--quiet`, `--verbose`, `--debug` | Verbosity |
| `--no-banner` | Hide the banner and profile links |
| `--no-color` | Disable colour |
| `--log-format json` | Structured JSON logging |
| `--log-file FILE` | Also write logs to a file |

### 🔁 Diff & monitoring

| Flag | Description |
|---|---|
| `--diff FILE` / `--baseline FILE` | Compare against a previous export |
| `--watch` | Rerun discovery periodically |
| `--interval SECONDS` | Watch interval; default `21600` |

### 🧰 Misc

| Flag | Description |
|---|---|
| `--interactive` | Menu-driven mode |
| `--import FILE` | Load a previous JSON export |
| `--config FILE` | Load `config.toml` |
| `--write-config FILE` | Write an example configuration and exit |
| `--version`, `--help` | Version / help |

---

## Passive sources

| Name | Type | Name | Type |
|---|---|---|---|
| `crtsh` | Certificate Transparency | `otx` | AlienVault OTX passive DNS |
| `certspotter` | CT issuance API | `threatminer` | OSINT passive DNS |
| `hackertarget` | Passive DNS | `threatcrowd` | OSINT, often offline |
| `rapiddns` | Passive DNS | `anubis` | Community dataset |
| `dnsdumpster` | Public DNS workflow | `subdomaincenter` | Public API |
| `bufferover` | Passive DNS | `urlscan` | URL observations |
| `wayback` | Internet Archive CDX | `commoncrawl` | Common Crawl index |

> ℹ️ `securitytrails` and `virustotal` are registered but **never executed**
> because they require an API key. The health dashboard shows them as
> `UNSUPPORTED`.

See [docs/sources.md](docs/sources.md) for endpoints and honest caveats.

### 📈 Source health dashboard

```text
SOURCE HEALTH
────────────────────────────────────────────────────────
SOURCE                STATUS         RESULTS  LATENCY  ERRORS
crtsh                 ONLINE              142     820ms       0
hackertarget          ONLINE               37     310ms       0
rapiddns              ONLINE               68    1240ms       0
urlscan               RATE LIMITED         42     980ms       1
commoncrawl           ONLINE               19    4100ms       0
virustotal            UNSUPPORTED           0       0ms       0
────────────────────────────────────────────────────────
```

Tracked per source: results, successes, errors, rate-limit events, parser
failures, last HTTP status, average response time and last successful query.

---

## Confidence scoring

| Band | Score |
|---|---|
| 🟢 **VERY HIGH** | 95–100 |
| 🟩 **HIGH** | 80–94 |
| 🟨 **MEDIUM** | 60–79 |
| 🟧 **LOW** | 30–59 |
| 🟥 **VERY LOW** | 0–29 |

**Positive evidence:** source diversity, certificate-transparency presence,
high-trust sources, resolving DNS, live HTTP, repeated historical sightings and
DNSSEC.

**Negative evidence:** wildcard DNS matches, an uncorroborated single source,
random-looking labels and historical-only evidence.

Every score includes the factors that produced it:

```text
+32 4 independent sources reported this host
+12 present in certificate transparency logs
+20 resolves to A/AAAA records
+12 HTTP 200
```

---

## Output formats

```bash
python subdomainx.py example.com --output hosts.txt   --format txt
python subdomainx.py example.com --output hosts.csv   --format csv
python subdomainx.py example.com --output report.json --format json
python subdomainx.py example.com --output report.html --format html
```

| Format | Best for |
|---|---|
| 📄 **TXT** | One host per line; `--output-profile detailed` adds score, label and category. |
| 📑 **CSV** | 24 columns including IP, CNAME, status, title, technology, CDN, cloud, category and first/last seen. |
| 🧾 **JSON** | Documented schema with `tool`, `version`, `target`, `scan`, `statistics`, `source_health`, `changes` and `hosts`; importable with `--import`. |
| 🌐 **HTML** | Self-contained offline report with embedded CSS/JS, overview cards, sortable/filterable table, source performance, interesting hosts, changes, asset intelligence and a correlation graph. |

---

## Local database & history

Everything is stored locally in `subdomainx.db` using SQLite—no server required.

```bash
python subdomainx.py history example.com   # first/last seen per host
python subdomainx.py new example.com       # hosts that appeared in the last run
python subdomainx.py removed example.com   # hosts missing from the last run
python subdomainx.py sources example.com   # per-source performance
python subdomainx.py stats example.com     # aggregate statistics
python subdomainx.py targets               # every known target
python subdomainx.py show example.com api.example.com
```

Add `--format json` to any database command for machine-readable output.

**Schema:** `targets`, `hosts`, `sources`, `observations`, `dns_records`,
`http_observations`, `tls_observations`, `technology`,
`historical_observations`, `scan_runs`, `run_hosts`, `source_runs`, `errors`.

---

## Diff, baseline and watch mode

### 📥 Compare against a baseline

```bash
python subdomainx.py example.com --diff previous.json
```

```text
NEW SUBDOMAINS
────────────────────────────────────────────────────────
admin-new.example.com
api-v3.example.com

REMOVED SUBDOMAINS
────────────────────────────────────────────────────────
old-api.example.com

UNCHANGED
────────────────────────────────────────────────────────
127 hosts
```

Changes are also detected **without** a baseline file: the previous run is read
from `subdomainx.db` and compared host by host—DNS answers, CNAME, HTTP status,
title, technology, sources and confidence.

### 👀 Watch mode

```bash
python subdomainx.py example.com --watch --interval 21600
```

```text
==================================================
SUBDOMAINX WATCH MODE
==================================================

Target: example.com
Interval: 21600 seconds

Previous: 184
Current: 187

NEW:
new-api.example.com
preview.example.com
```

---

## Interactive mode

```bash
python subdomainx.py --interactive
```

```text
SUBDOMAINX Interactive Mode

Target domain: example.com

  [1] Passive discovery
  [2] DNS enrichment
  [3] HTTP probing
  [4] Technology detection
  [5] Historical analysis
  [6] Export results
  [7] Exit
```

---

## Configuration

`config.toml` in the working directory is picked up automatically.
Use `--config` to select another file or `--write-config` to write an example.
Every value is optional.

```toml
[general]
threads = 10
timeout = 10
retries = 2
profile = "balanced"

[dns]
enabled = true

[http]
enabled = true
max_body_size = 1000000

[cache]
enabled = true
ttl = 86400

[sources]
crtsh = true
hackertarget = true
rapiddns = true
urlscan = true
commoncrawl = true
```

Priority: **defaults < config.toml < command line flags**.
No secrets are ever read or stored.

---

## Performance profiles

| Profile | Behaviour |
|---|---|
| ⚡ `fast` | Passive discovery only; no DNS, HTTP or wildcard detection. |
| 🎯 `balanced` | Passive + DNS + lightweight HTTP; default. |
| 🔬 `deep` | Passive + DNS + HTTP + TLS + technology + DNSSEC + historical analysis. |

---

## Project layout

```text
subdomainx.py              launcher (run from the project root)
pyproject.toml
requirements.txt

subdomainx/
├── cli.py                 CLI, database commands, interactive & watch mode
├── branding.py            project identity and public profile links
├── config.py              dataclass config + TOML loading + profiles
├── engine.py              pipeline orchestration
├── models.py              dataclasses (Host, ScanResult, SourceHealth, ...)
├── sources/               one module per passive source + registry/base (SDK)
├── discovery/             normalize, validate, dedupe, correlate, classify,
│                          score, diff
├── enrichment/            dns, http, tls, technology, cdn, cloud, asn
├── storage/               database, cache, migrations
├── reporting/             terminal, json, csv, html
└── utils/                 http, logging, helpers

tests/                     349+ unit tests, all network mocked
docs/                      architecture, sources, adding-source, logo prompt
assets/                    SUBDOMAINX logo
examples/                  domains.txt, config.example.toml
```

### 📚 Additional documentation

- [🏗️ Architecture](docs/architecture.md)
- [📡 Sources](docs/sources.md)
- [🧩 Adding a source](docs/adding-source.md)
- [🎨 Logo prompt](docs/logo-prompt.md)
- [🗺️ Upgrade roadmap](docs/roadmap.md)

---

## GitHub logo prompt

The repository logo lives at [`assets/subdomainx-logo.png`](assets/subdomainx-logo.png).
A ready-to-copy prompt for regenerating an original SUBDOMAINX logo or GitHub
avatar is available in [docs/logo-prompt.md](docs/logo-prompt.md).

The design uses a connected-node shield with a central **X**, a dark
cybersecurity palette and a mark that stays legible at 32×32 pixels.

---

## Running the tests

```bash
python -m pip install -r requirements.txt
python -m pytest
```

All tests are offline: HTTP is served by `FakeHTTPClient`, DNS by an in-memory
stub resolver and SQLite by temporary files. **No test requires internet access.**

---

## Responsible use & security boundaries

SUBDOMAINX is intended for authorized bug bounty reconnaissance, defensive
asset inventory, security assessments and OSINT research.

> ⚠️ Only run SUBDOMAINX against domains you own or are explicitly authorized
> to assess.

The project explicitly **does not** implement:

```text
subdomain brute forcing      credential attacks        password spraying
exploitation                 RCE                       SQL injection
XSS                          SSRF attacks              authentication bypass
CAPTCHA solving/bypass       WAF bypass                stealth scanning
evasion                      malware                   persistence
destructive actions
```

**Additional guarantees:**

- ✅ Only read-only, publicly accessible endpoints are queried.
- ✅ A fixed, honest `User-Agent` identifies the tool.
- ✅ Per-source rate limiting is applied as a courtesy to upstream providers.
- ✅ Only lightweight HTTP metadata is collected; response bodies are
  size-limited and kept in memory only.
- ✅ Cookie *names* may be recorded, never cookie values.
- ✅ “Interesting” hosts describe reconnaissance priority, **not vulnerabilities**.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| ❌ All sources report `FAILED` | No outbound internet access or a corporate proxy; check with `curl https://crt.sh`. |
| 🐌 A source reports `RATE LIMITED` | The provider throttled requests; wait or raise `--rate-limit`. |
| 🚫 `UNSUPPORTED` for a source | The source requires an API key, so SUBDOMAINX refuses to run it. |
| 🎯 Results look out of scope | Verify the registrable domain; use `--scope` to narrow results. |
| 🕰️ Everything is `HISTORICAL` | The host was only seen in archives; DNS/HTTP enrichment found nothing. |
| 🔒 Database locked | Another scan is running; use `--db` to point at a different file. |

Enable `--debug`, or use `--log-format json --log-file scan.log`, for detailed
diagnostics.

---

## Upgrade roadmap

The approved plan for future SUBDOMAINX releases is documented in
[`docs/roadmap.md`](docs/roadmap.md). It covers the path from `v1.2.0` reliability
and automation improvements to the `v2.0.0` team platform.

---

## Requirements

- Python **3.11+**
- `requests`, `dnspython`, `tldextract`, `beautifulsoup4`, `pydantic`, `rich`, `idna`

## License

MIT — see [LICENSE](LICENSE).

---

<p align="center"><strong>Built with 💙 by <a href="https://github.com/mrdineshpathro">@mrdineshpathro</a></strong></p>
