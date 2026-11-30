# OpenShield Audit — System Architecture (v0.1 Draft)

## 1. Threat Model & Operational Constraints
Small public-interest organizations (clinics, local NGOs, independent newsrooms) typically operate with:
- 1–5 cloud or on-premise servers and shared SaaS email/web hosting.
- Zero dedicated cybersecurity engineers.
- High sensitivity to intrusive scans that might disrupt fragile production services.

## 2. Modular Pipeline
1. **External Hygiene Scanner (`CLI`):** Read-only DNS resolver comparison, TLS certificate/protocol inspection, SPF/DMARC verification, and edge port checks.
2. **Host Baseline Inspector (Planned `v0.3`):** Local read-only checks for Linux (`sshd_config`, `ufw`/`nftables`, unattended upgrades) and Windows Server (`Firewall`, `SMB`, `RDP` NLA).
3. **Plain-Language Remediation Engine:** Maps each failed rule ID to a human-readable explanation, risk rating, and copy-pasteable rollback-safe commands.
4. **Peer-Audit Sharing (Planned `v0.5`):** Encrypted export bundles allowing an organization's IT officer to share sanitized audit outputs with a trusted regional technologist without granting root/admin credentials.
