# SUBDOMAINX upgrade roadmap

This roadmap describes the planned evolution of SUBDOMAINX from a passive
reconnaissance CLI into a modular, automated asset-intelligence platform.

## North star

Make SUBDOMAINX more useful for authorized bug bounty reconnaissance,
defensive asset inventory, security assessments and OSINT research without
compromising its core principles:

- Passive-only reconnaissance
- No API keys required by default
- Explainable results
- Failure isolation
- Offline-first storage
- Responsible-use boundaries

## Release overview

| Version | Theme | Main upgrades |
|---|---|---|
| `v1.2.0` | Reliability & automation | Plugin SDK, faster pipeline, JSONL output, webhooks, source health trends, Docker |
| `v1.3.0` | Asset intelligence | Relationship graph, favicon/JARM fingerprints, scoring v2, passive pivoting |
| `v1.4.0` | Local platform | Web dashboard, REST API, scheduler, notifications, report themes |
| `v2.0.0` | Team platform | Multi-user workspaces, RBAC, PostgreSQL, distributed workers, plugin marketplace |

---

## v1.2.0 — Reliability & automation

### Plugin SDK for sources

Allow community sources without modifying the core package.

- Entry-point based source plugins
- `subdomainx plugin init <name>`
- Plugin validation command
- Versioned plugin API
- Automatic source capability discovery

```bash
subdomainx plugin init my_source
subdomainx plugin check my_source
subdomainx example.com --sources my_source
```

### Performance improvements

- Replace blocking stages with bounded async I/O where beneficial
- Token-bucket rate limiting per source and per domain
- Adaptive backoff for rate-limited sources
- Circuit breaker for repeatedly failing sources
- Scan checkpointing and resume support
- Incremental scans using cache and database history

Targets:

- 30–50% faster deep scans
- Lower memory usage
- No source can monopolize workers

### Automation features

- `--format jsonl` / `--format ndjson`
- Generic webhook notifications
- Discord, Slack and Telegram notifications
- Notify only on new, removed or high-priority hosts
- Scheduled scans via systemd, cron or a built-in scheduler

```bash
subdomainx example.com --watch --interval 3600 \
  --notify-on new,removed \
  --webhook https://example.com/hook
```

### Source reliability intelligence

Track source quality over time:

- Success rate
- Average useful results
- Duplicate contribution
- Rate-limit frequency
- Parser failure rate
- Historical uptime

Use these metrics to rank sources and improve confidence scoring.

### Distribution

- Official Docker image
- Docker Compose setup
- GitHub Action for scheduled scans
- `subdomainx doctor` diagnostic command
- Shell completion for Bash, Zsh and Fish

### Acceptance criteria

- 400+ tests passing
- Plugin SDK documented with an example plugin
- JSONL output validated
- Docker image runs successfully
- No regression in passive-only guarantees
- Benchmark report showing performance improvement

---

## v1.3.0 — Asset intelligence

### Asset relationship graph

Model relationships between:

```text
Domain → Subdomain → IP → ASN → CDN → Certificate → Source
```

Enable queries such as:

- Which hosts share a certificate?
- Which subdomains resolve to the same IP?
- Which assets use the same CDN or cloud provider?
- Which hosts appeared together historically?

### Richer enrichment

Add passive and lightweight metadata:

- Favicon hashing
- JARM TLS fingerprints
- HTTP security headers
- Redirect graphs
- CORS and cookie metadata
- Cloud storage and service indicators
- ASN/CIDR-based passive pivoting

### Scoring v2

Upgrade from a fixed score to a configurable scoring engine:

```toml
[scoring]
profile = "bugbounty"
source_diversity_weight = 32
http_live_weight = 12
historical_weight = 6
wildcard_penalty = -25
```

Include:

- Confidence decay over time
- Source trust scores
- Configurable weights
- Score explanation reports
- Priority bands per use case

### Passive pivoting

Discover related infrastructure through:

- Shared IP addresses
- Shared TLS certificates
- Reverse DNS
- ASN and netblock metadata
- Favicon fingerprints
- Analytics IDs and other public metadata

No active port scanning or brute forcing.

---

## v1.4.0 — Local platform

### Local web dashboard

A FastAPI + HTMX dashboard with:

- Target overview
- Searchable host table
- Source health charts
- Asset graph visualization
- Change timeline
- Scan history
- Export controls

### REST API

```text
POST /api/v1/scans
GET  /api/v1/targets
GET  /api/v1/targets/{id}/hosts
GET  /api/v1/scans/{id}
GET  /api/v1/changes
```

Add:

- OpenAPI documentation
- Python SDK
- API token authentication
- Rate limiting

### Notifications & scheduling

- Built-in scheduler
- Webhook rules
- Notification templates
- Quiet hours
- Duplicate suppression

### Reporting upgrades

- Markdown reports
- PDF reports
- Multiple HTML themes
- Executive summaries
- Custom report templates
- Report comparison view

---

## v2.0.0 — Team platform

- Multi-user workspaces
- Role-based access control
- Team targets and tags
- PostgreSQL support
- Distributed scan workers
- Central policy management
- Audit logs
- Plugin marketplace
- Cloud deployment templates
- Signed scan reports

---

## Security boundaries to preserve

Do **not** add:

- Subdomain brute forcing
- Credential attacks
- Exploitation modules
- CAPTCHA or WAF bypass
- Stealth scanning
- Unauthorized active port scanning

Every new feature should remain compatible with SUBDOMAINX's passive
reconnaissance identity.

---

## Recommended first milestone

Start with `v1.2.0` in this order:

1. Plugin SDK
2. JSONL output
3. Webhook notifications
4. Source reliability metrics
5. Docker image
6. Performance benchmark and optimization
7. Documentation and 400+ tests

This provides the biggest usability and community impact without changing the
tool's core security model.
