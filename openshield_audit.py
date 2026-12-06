#!/usr/bin/env python3
"""
OpenShield Audit (v0.2.0-alpha)
Lightweight, non-intrusive infrastructure security & DNS hygiene checker
for generalist system administrators and small organizations.

License: MIT
"""

import argparse
import datetime
import json
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List


ADMIN_PORTS = {
    21: ("FTP", "Unencrypted file transfer exposed; replace with SFTP/FTPS or restrict by firewall."),
    22: ("SSH", "Ensure key-based auth is enforced, root login is disabled, and access is IP-restricted."),
    23: ("Telnet", "Critical risk: unencrypted remote shell exposed. Disable Telnet immediately and use SSH."),
    445: ("SMB", "Critical risk: Windows file sharing exposed to the internet. Block port 445 at the edge firewall."),
    3389: ("RDP", "High risk: Remote Desktop exposed publicly. Place behind a VPN and enforce MFA."),
}

SECURITY_HEADERS = {
    "strict-transport-security": (
        "HSTS (Strict-Transport-Security)",
        "LOW",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to prevent HTTPS downgrade attacks.",
    ),
    "content-security-policy": (
        "CSP (Content-Security-Policy)",
        "LOW",
        "Define a Content-Security-Policy header to reduce cross-site scripting (XSS) and injection risks.",
    ),
    "x-frame-options": (
        "X-Frame-Options",
        "LOW",
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' to protect users against clickjacking.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options",
        "LOW",
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing vulnerabilities.",
    ),
}


def check_dns(domain: str) -> Dict[str, Any]:
    """Resolve A records locally and compare across public resolvers if nslookup exists."""
    result: Dict[str, Any] = {"status": "PASS", "ips": [], "findings": []}
    try:
        _, _, ips = socket.gethostbyname_ex(domain)
        result["ips"] = sorted(set(ips))
    except socket.gaierror as exc:
        result["status"] = "FAIL"
        result["findings"].append({
            "severity": "HIGH",
            "issue": f"Domain '{domain}' failed local DNS resolution ({exc}).",
            "remediation": "Verify authoritative NS records and ensure A/AAAA records are published properly."
        })
        return result

    resolvers = {"Cloudflare": "1.1.1.1", "Google": "8.8.8.8", "Quad9": "9.9.9.9"}
    resolver_ips: Dict[str, List[str]] = {}
    for name, server in resolvers.items():
        try:
            proc = subprocess.run(
                ["nslookup", domain, server],
                capture_output=True,
                text=True,
                timeout=4,
            )
            found = []
            in_answer = False
            for line in proc.stdout.splitlines():
                if line.startswith("Name:"):
                    in_answer = True
                elif in_answer and line.strip().startswith("Address:"):
                    addr = line.split(":", 1)[1].strip()
                    if addr != server:
                        found.append(addr)
            if found:
                resolver_ips[name] = sorted(set(found))
        except Exception:
            continue

    if resolver_ips:
        unique_sets = {tuple(v) for v in resolver_ips.values()}
        if len(unique_sets) > 1:
            result["status"] = "WARN"
            result["findings"].append({
                "severity": "MEDIUM",
                "issue": f"Inconsistent A records across public resolvers: {resolver_ips}",
                "remediation": "Check for CDN geo-routing vs. DNS tampering or stale secondary nameserver zones."
            })

    return result


def check_tls(domain: str, port: int = 443) -> Dict[str, Any]:
    """Inspect HTTPS certificate validity, days to expiry, and negotiated TLS version."""
    result: Dict[str, Any] = {"status": "PASS", "findings": []}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                result["tls_version"] = tls_version

                not_after_str = cert.get("notAfter")
                if not_after_str:
                    expires = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expires - datetime.datetime.utcnow()).days
                    result["days_until_expiry"] = days_left

                    if days_left < 0:
                        result["status"] = "FAIL"
                        result["findings"].append({
                            "severity": "HIGH",
                            "issue": f"TLS certificate expired {abs(days_left)} days ago.",
                            "remediation": "Renew the TLS certificate immediately (e.g., via Let's Encrypt certbot)."
                        })
                    elif days_left < 21:
                        result["status"] = "WARN"
                        result["findings"].append({
                            "severity": "MEDIUM",
                            "issue": f"TLS certificate expires in {days_left} days.",
                            "remediation": "Verify automated certificate renewal (cron/systemd timer) is functioning."
                        })

                if tls_version in ("TLSv1", "TLSv1.1"):
                    result["status"] = "FAIL"
                    result["findings"].append({
                        "severity": "HIGH",
                        "issue": f"Deprecated TLS protocol negotiated: {tls_version}.",
                        "remediation": "Disable TLS 1.0/1.1 on your web server or reverse proxy; enforce TLS 1.2+."
                    })
    except Exception as exc:
        result["status"] = "WARN"
        result["findings"].append({
            "severity": "MEDIUM",
            "issue": f"Could not complete HTTPS/TLS handshake on port {port}: {exc}",
            "remediation": "Ensure HTTPS is enabled and a valid CA-signed certificate is configured."
        })

    return result


def check_http_headers(domain: str) -> Dict[str, Any]:
    """Perform a lightweight HTTPS HEAD/GET request to inspect defensive HTTP response headers."""
    result: Dict[str, Any] = {"status": "PASS", "present_headers": [], "findings": []}
    url = f"https://{domain}"
    req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "OpenShield-Audit/0.2 (+https://github.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as err:
        headers_lower = {k.lower(): v for k, v in err.headers.items()}
    except Exception as exc:
        result["status"] = "WARN"
        result["findings"].append({
            "severity": "LOW",
            "issue": f"Unable to fetch HTTPS headers from {url} ({exc}).",
            "remediation": "Verify the web endpoint is reachable over HTTPS and responds to standard requests."
        })
        return result

    for header_key, (label, severity, advice) in SECURITY_HEADERS.items():
        if header_key in headers_lower:
            result["present_headers"].append(label)
        else:
            result["status"] = "WARN"
            result["findings"].append({
                "severity": severity,
                "issue": f"Missing recommended HTTP security header: {label}.",
                "remediation": advice,
            })

    return result


def check_email_auth(domain: str) -> Dict[str, Any]:
    """Check TXT records for SPF and DMARC using nslookup."""
    result: Dict[str, Any] = {"status": "PASS", "spf": False, "dmarc": False, "findings": []}

    def query_txt(target: str) -> str:
        try:
            proc = subprocess.run(
                ["nslookup", "-type=TXT", target],
                capture_output=True,
                text=True,
                timeout=4,
            )
            return proc.stdout
        except Exception:
            return ""

    root_txt = query_txt(domain)
    if "v=spf1" in root_txt.lower():
        result["spf"] = True
    else:
        result["status"] = "WARN"
        result["findings"].append({
            "severity": "MEDIUM",
            "issue": "No SPF (v=spf1) TXT record detected.",
            "remediation": "Publish an SPF TXT record listing authorized mail servers to reduce domain spoofing."
        })

    dmarc_txt = query_txt(f"_dmarc.{domain}")
    if "v=dmarc1" in dmarc_txt.lower():
        result["dmarc"] = True
    else:
        result["status"] = "WARN"
        result["findings"].append({
            "severity": "MEDIUM",
            "issue": "No DMARC (_dmarc) TXT record detected.",
            "remediation": "Add a _dmarc TXT record (starting with 'v=DMARC1; p=none; rua=mailto:...') to monitor spoofing."
        })

    return result


def check_admin_ports(domain: str) -> Dict[str, Any]:
    """Check whether sensitive administrative ports respond on the public IP."""
    result: Dict[str, Any] = {"status": "PASS", "open_admin_ports": [], "findings": []}
    for port, (service, advice) in ADMIN_PORTS.items():
        try:
            with socket.create_connection((domain, port), timeout=2):
                result["open_admin_ports"].append(port)
                severity = "HIGH" if port in (21, 23, 445, 3389) else "LOW"
                if severity == "HIGH":
                    result["status"] = "FAIL"
                elif result["status"] == "PASS":
                    result["status"] = "WARN"
                result["findings"].append({
Use code with caution.
"severity": severity,
"issue": f"Publicly reachable {service} port ({port}/tcp) detected.",
"remediation": advice
})
except Exception:
continue
return result
def run_audit(domain: str) -> Dict[str, Any]:
return {
"tool": "OpenShield Audit",
"version": "0.2.0-alpha",
"target": domain,
"timestamp_utc": datetime.datetime.utcnow().isoformat() + "Z",
"checks": {
"dns": check_dns(domain),
"tls": check_tls(domain),
"http_security_headers": check_http_headers(domain),
"email_authentication": check_email_auth(domain),
"exposed_admin_ports": check_admin_ports(domain),
},
}
def print_report(report: Dict[str, Any]) -> None:
print("=" * 68)
print(f"OpenShield Audit ({report['version']}) — Target: {report['target']}")
print(f"Timestamp (UTC): {report['timestamp_utc']}")
print("=" * 68)
total_findings = 0
for section, data in report["checks"].items():
print(f"\n[{data['status']}] {section.replace('_', ' ').title()}")
if not data["findings"]:
print("  No immediate issues detected.")
for item in data["findings"]:
total_findings += 1
print(f"  - ({item['severity']}) {item['issue']}")
print(f"    Fix: {item['remediation']}")
print("\n" + "=" * 68)
print(f"Audit complete. Total actionable findings: {total_findings}")
print("=" * 68)
def main() -> int:
parser = argparse.ArgumentParser(
description="OpenShield Audit — Non-intrusive security & DNS hygiene check."
)
parser.add_argument("domain", help="Target domain to audit (e.g., example.org)")
parser.add_argument("--json", dest="json_path", help="Optional path to save JSON output")
args = parser.parse_args()
domain = args.domain.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
report = run_audit(domain)
print_report(report)
if args.json_path:
with open(args.json_path, "w", encoding="utf-8") as fh:
json.dump(report, fh, indent=2)
print(f"JSON report saved to: {args.json_path}")
return 0
if name == "main":
sys.exit(main())
