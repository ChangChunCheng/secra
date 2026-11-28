---
status: accepted
---

# Pluggable Zero-Key Collector Architecture

Covering US (NVD, CISA), EU (ENISA EUVD), Japan (JVN), Taiwan (TWCERT/CC), and major network security vendors (Cisco, Fortinet, F5) requires handling heterogeneous protocols—REST APIs, CSAF 2.0, JSON feeds, RDF, and RSS/HTML pages—without requiring paid credentials on first boot.

We decided on a **pluggable `Collector` interface** where every built-in source runs out of the box without paid API keys (using optional keys like `NVD_API_KEY` or Cisco openVuln OAuth credentials only to accelerate/enrich), plus generic **CSAF 2.0** and **RSS/Atom** collectors for config-driven vendor expansion. Sources lacking formal APIs (TWCERT/CC, Fortinet, F5) use rate-limited, fault-isolated RSS + lightweight HTML parsers whose failures are recorded per-source without affecting other collectors.

## Considered Options

- **Official JSON/CSAF APIs only (drop TWCERT/CC, Fortinet, or F5 where APIs are missing)**: rejected because regional Taiwan coverage and Cisco/Fortinet/F5 advisories are core user requirements.
- **Third-party commercial threat intel aggregator**: rejected because SECRA must be self-hosted and directly ingest primary authoritative feeds.

## Consequences

- Initial startup defaults to full CISA KEV import plus a 90-day backfill window for other feeds (configurable via env and CLI historical backfill) to prevent multi-hour cold starts.
- Each collector reports health, last cursor, record counts, and last error to the Admin dashboard so upstream HTML/feed changes surface immediately.
