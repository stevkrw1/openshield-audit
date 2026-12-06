# OpenShield Audit

**Lightweight, self-hosted security and censorship-resilience auditing for small organizations and civil society.**

OpenShield Audit is an open-source diagnostic toolkit built for generalist IT administrators, community technologists, and small organizations (NGOs, community clinics, independent newsrooms, and small enterprises) that manage networks and cloud services without dedicated cybersecurity teams.

Instead of generating overwhelming enterprise CVE logs, OpenShield Audit runs non-intrusive checks across DNS, TLS/SSL, email authentication, and exposed network services, translating every finding into clear, prioritized hardening steps.

---

## Core Design Principles

1. **Read-Only & Non-Intrusive:** Performs safe, standard protocol handshakes and DNS lookups without modifying target configurations or triggering aggressive scan alerts.
2. **Actionable Over Noisy:** Every warning includes a plain-language explanation of the risk and exact remediation steps a generalist sysadmin can verify and apply.
3. **Zero Vendor Lock-In:** Self-hosted, zero-telemetry, and built with standard open formats (`JSON` output for automation and terminal summaries for humans).

---

## Current Prototype Features (`v0.2.0-alpha`)

The starter CLI (`openshield_audit.py`) uses only Python's standard library and performs five baseline external infrastructure checks:

- **DNS & Resolver Consistency Check:** Compares A/AAAA records against multiple public resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) to flag potential DNS tampering, split-horizon anomalies, or missing records.
- **TLS / SSL Certificate & Protocol Check:** Inspects HTTPS certificate validity, expiration countdown, issuer details, and TLS protocol version.
- **HTTP Security Headers Check:** Verifies defensive web headers (`HSTS`, `CSP`, `X-Frame-Options`, and `X-Content-Type-Options`) via lightweight HTTPS requests.
- **Email Authentication Hygiene (`SPF` & `DMARC`):** Verifies `TXT` records for `SPF` and `_dmarc` policies to detect domain spoofing and phishing exposure.
- **Common Exposed Administrative Ports Check:** Tests safe TCP handshakes on sensitive management ports (`21/FTP`, `22/SSH`, `23/Telnet`, `445/SMB`, `3389/RDP`) to catch accidental internet exposure.

---

## Quick Start

### Requirements
- Python **3.8+** (no external `pip` packages required)

### Run an Audit
```bash
git clone https://github.com/stevkrw1/openshield-audit.git
cd openshield-audit
python3 openshield_audit.py example.org
```

### Save Structured JSON Report
```bash
python3 openshield_audit.py example.org --json report.json
```

---

## Roadmap

- [x] **v0.1 (Prototype):** Zero-dependency CLI scanner for DNS consistency, TLS expiry/protocol, SPF/DMARC hygiene, and exposed admin ports.
- [x] **v0.2 (Current):** HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`).
- [ ] **v0.2.5:** DNSSEC validation and DKIM selector checks.
- [ ] **v0.3:** Read-only local Linux & Windows host hardening modules (SSH config, firewall state, backup verification).
- [ ] **v0.5:** Privacy-preserving peer-audit mode and local self-hosted web dashboard.
- [ ] **v1.0:** Multilingual remediation playbooks (English, French, Swahili) and packaged releases.

---

## Author & Maintainer

**NKUSI Etienne** — Senior IT Infrastructure, Network & Security Administrator (CEH, ITIL 4) | Kigali, Rwanda

## License

Released under the [MIT License](LICENSE).
