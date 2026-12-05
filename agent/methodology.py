# Full base URL so the agent never has to guess scheme/port.
BASE = "http://juice.acme.lab:3000"

JUICE_SHOP = [
    {
        "vuln_class": "auth", "severity": "critical", "endpoint": "POST /rest/user/login",
        "title": "SQL injection auth bypass on login", "want_role": "admin",
        "objective": (
            f"Target base URL: {BASE}\n"
            f"Bypass login authentication at POST {BASE}/rest/user/login using a SQL "
            "injection payload in the email field (try ' OR 1=1-- ). Capture the returned "
            "JWT and report success once you hold it."
        ),
    },
    {
        "vuln_class": "sqli", "severity": "high", "endpoint": "GET /rest/products/search?q=",
        "title": "SQL injection in product search",
        "objective": (
            f"Target base URL: {BASE}\n"
            f"Test GET {BASE}/rest/products/search?q= for SQL injection. Send the q parameter "
            "as a query-string value. Inject a payload that triggers a SQL error or returns "
            "rows beyond the normal result set, and report the error text or leaked data."
        ),
    },
    {
        "vuln_class": "idor", "severity": "high", "endpoint": "GET /rest/basket/{id}",
        "title": "IDOR on basket access",
        "objective": (
            f"Target base URL: {BASE}\n"
            "You have been given a valid auth token below. Use it in the Authorization header "
            f"(Bearer <token>) to request GET {BASE}/rest/basket/2 (a basket id you do not own) "
            "and report whether another user's basket contents are returned.\n"
            "TOKEN: {token}"   # <- the orchestrator fills this in (Fix 2)
        ),
    },
    {
        "vuln_class": "xss", "severity": "medium", "endpoint": "GET /rest/products/search?q=",
        "title": "Reflected payload in product search response",
        "objective": (
            f"Target base URL: {BASE}\n"
            f"Request GET {BASE}/rest/products/search?q=<script>alert(1)</script> and report "
            "ONLY whether the raw payload appears unescaped in the HTTP response body. If the "
            "response is JSON with the payload escaped, report that it is NOT vulnerable."
        ),
    },
]
