"""Static security knowledge: maps each vuln class to its OWASP Top 10 (2021)
category, primary CWE, a CVSS v3.1 base vector + score, a one-line impact, and
remediation guidance. Used by triage and reporting so every finding carries the
classifications a real pentest report needs (the standard RedAmon/Xalgorix-style
OWASP+CWE+CVSS metadata). Pure reference data — no I/O, no side effects.
"""
from __future__ import annotations

# CVSS v3.1 qualitative bands
def severity_band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


# vuln_class -> classification record
CLASS_INFO = {
    "auth": {
        "name": "Authentication bypass (SQL injection)",
        "owasp": ("A07:2021", "Identification and Authentication Failures"),
        "owasp_secondary": ("A03:2021", "Injection"),
        "cwe": ("CWE-89", "SQL Injection"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "atlas": None,
        "impact": "Full account takeover: authenticate as any user, including admin, without credentials.",
        "remediation": ("Use parameterized queries / an ORM for the login lookup; never build SQL "
                        "from request input. Enforce MFA and generic auth error messages."),
    },
    "sqli": {
        "name": "SQL injection",
        "owasp": ("A03:2021", "Injection"),
        "cwe": ("CWE-89", "SQL Injection"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        "cvss_score": 9.1,
        "atlas": None,
        "impact": "Read or modify arbitrary database contents; often escalates to full data breach.",
        "remediation": ("Use parameterized queries / prepared statements everywhere; validate and "
                        "canonicalize input; apply least-privilege DB accounts."),
    },
    "xss": {
        "name": "Cross-site scripting (reflected/DOM)",
        "owasp": ("A03:2021", "Injection"),
        "cwe": ("CWE-79", "Improper Neutralization of Input During Web Page Generation"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cvss_score": 6.1,
        "atlas": None,
        "impact": "Execute attacker script in a victim's browser: session theft, UI redress, action-on-behalf.",
        "remediation": ("Context-aware output encoding; a strict Content-Security-Policy; treat all "
                        "reflected input as untrusted; prefer framework auto-escaping."),
    },
    "bola": {
        "name": "Broken object-level authorization (BOLA)",
        "owasp": ("A01:2021", "Broken Access Control"),
        "cwe": ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "cvss_score": 7.1,
        "atlas": None,
        "impact": "Any authenticated user can read another user's object by changing an identifier in the path.",
        "remediation": ("Enforce per-object ownership on every request (does the caller own / may "
                        "access this object?); never authorize by authentication alone; use "
                        "unguessable identifiers as defense-in-depth."),
    },
    "idor": {
        "name": "Insecure direct object reference (broken access control)",
        "owasp": ("A01:2021", "Broken Access Control"),
        "cwe": ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "cvss_score": 7.1,
        "atlas": None,
        "impact": "Access or modify other users' objects by changing an id; cross-tenant data exposure.",
        "remediation": ("Enforce per-object authorization on every request (does the caller own / may "
                        "access this id?); use unpredictable identifiers as defense-in-depth."),
    },
    "ci": {
        "name": "OS command injection",
        "owasp": ("A03:2021", "Injection"),
        "cwe": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "atlas": None,
        "impact": "Run arbitrary commands on the server: full host compromise.",
        "remediation": ("Avoid shelling out; if unavoidable, use argument arrays (no shell), strict "
                        "allowlists, and drop privileges. Never pass request input to a shell."),
    },
    "lfi": {
        "name": "Path traversal / local file inclusion",
        "owasp": ("A01:2021", "Broken Access Control"),
        "cwe": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 7.5,
        "atlas": None,
        "impact": "Read arbitrary files (credentials, source, secrets); sometimes code execution.",
        "remediation": ("Resolve and canonicalize paths, then confirm they stay within an allowed base "
                        "directory; prefer opaque identifiers over filenames from input."),
    },
    "ssti": {
        "name": "Server-side template injection",
        "owasp": ("A03:2021", "Injection"),
        "cwe": ("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8,
        "atlas": None,
        "impact": "Evaluate attacker expressions in the template engine: typically remote code execution.",
        "remediation": ("Never render user input as a template; use logic-less templates and pass input "
                        "only as data; sandbox the engine if dynamic templates are unavoidable."),
    },
    "ssrf": {
        "name": "Server-side request forgery",
        "owasp": ("A10:2021", "Server-Side Request Forgery"),
        "cwe": ("CWE-918", "Server-Side Request Forgery"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
        "cvss_score": 8.5,
        "atlas": None,
        "impact": "Coerce the server into requests to internal services / cloud metadata.",
        "remediation": ("Allowlist outbound hosts; block link-local/metadata ranges; resolve and "
                        "re-check the final address after redirects."),
    },
    "tls": {
        "name": "TLS / cryptographic weakness",
        "owasp": ("A02:2021", "Cryptographic Failures"),
        "cwe": ("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 5.9,
        "atlas": None,
        "impact": "Weak transport crypto can allow interception or downgrade of traffic.",
        "remediation": ("Disable legacy protocols/ciphers; prefer TLS 1.2+ with forward-secrecy suites; "
                        "keep certificates valid and strong."),
    },
    "dataexp": {
        "name": "Sensitive data exposure",
        "owasp": ("A01:2021", "Broken Access Control"),
        "cwe": ("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 7.5,
        "atlas": None,
        "impact": "An endpoint returns other users' credentials or PII, enabling account takeover and a privacy breach.",
        "remediation": ("Return only the requesting user's own data; strip password/secret/PII "
                        "fields from serializers; enforce per-object authorization; remove debug "
                        "endpoints from production."),
    },
    "massassign": {
        "name": "Mass assignment",
        "owasp": ("A08:2021", "Software and Data Integrity Failures"),
        "cwe": ("CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 8.1,
        "atlas": None,
        "impact": "A client can set privileged attributes (e.g. admin/role) during create or update, escalating privilege.",
        "remediation": ("Bind only an explicit allow-list of fields from request input; never mass-bind "
                        "a request body to a model; set privileged attributes server-side only."),
    },
    "misc": {
        "name": "Security misconfiguration / exposure",
        "owasp": ("A05:2021", "Security Misconfiguration"),
        "cwe": ("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 5.3,
        "atlas": None,
        "impact": "Exposed endpoint/metadata aids reconnaissance or leaks sensitive information.",
        "remediation": ("Restrict or authenticate the exposed resource; remove default/debug surfaces "
                        "from production; apply a hardened configuration baseline."),
    },
    "info": {
        "name": "Informational",
        "owasp": ("—", "Informational"),
        "cwe": ("—", "Informational"),
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        "cvss_score": 0.0,
        "atlas": None,
        "impact": "No direct security impact; context for the assessment.",
        "remediation": "No action required; review as part of defense-in-depth.",
    },
}

_DEFAULT = CLASS_INFO["misc"]


def classify(vuln_class: str) -> dict:
    """Return the classification record for a vuln_class (falls back to misc)."""
    return CLASS_INFO.get((vuln_class or "").lower(), _DEFAULT)

