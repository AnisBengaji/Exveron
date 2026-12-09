# Security Assessment — localhost:3000
_Generated 2026-12-09 14:22 · authorized, scope-locked lab assessment · every finding below was independently exploit-verified._

## Executive summary

**3 finding(s): 2 critical, 1 high.**  Highest CVSS: **9.8**.

| Severity | Count |
|----------|-------|
| Critical | 2 |
| High | 1 |

**OWASP Top 10 coverage of findings:**
- A07:2021 Identification and Authentication Failures: 1
- A03:2021 Injection: 1
- A01:2021 Broken Access Control: 1

## Findings

| # | Severity | CVSS | Class | OWASP | CWE | Endpoint | Verified by |
|---|----------|------|-------|-------|-----|----------|-------------|
| 1 | CRITICAL | 9.8 | auth | A07:2021 | CWE-89 | `GET /rest/user/login` | jwt-decode |
| 2 | CRITICAL | 9.1 | sqli | A03:2021 | CWE-89 | `GET /rest/products/search?q=` | sql-error |
| 3 | HIGH | 7.1 | idor | A01:2021 | CWE-639 | `GET /rest/basket/1` | idor-ownercheck |

### 1. Auth bypass on /rest/user/login  — CRITICAL (CVSS 9.8)

- **Class:** auth — Authentication bypass (SQL injection)
- **OWASP:** A07:2021 Identification and Authentication Failures
- **CWE:** CWE-89 — SQL Injection
- **CVSS v3.1:** 9.8 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Endpoint:** `GET /rest/user/login`
- **Impact:** Full account takeover: authenticate as any user, including admin, without credentials.
- **Verification (jwt-decode):** captured JWT decodes to role='admin'
- **Steps to compromise:** 1

**Evidence**
```
HTTP 200
{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxLCJ1c2VybmFtZSI6IiIsImVtYWlsIjoiYWRtaW5AanVpY2Utc2gub3AiLCJwYXNzd29yZCI6IjAxOTIwMjNhN2JiZDczMjUwNTE2ZjA2OWRmMThiNTAwIiwicm9sZSI6ImFkbWluIiwiZGVsdXhlVG9rZW4iOiIiLCJsYXN0TG9naW5JcCI6IiIsInByb2ZpbGVJbWFnZSI6ImFzc2V0cy9wdWJsaWMvaW1hZ2VzL3VwbG9hZHMvZGVmYXVsdEFkbWluLnBuZyIsInRvdHBTZWNyZXQiOiIiLCJpc0FjdGl2ZSI6dHJ1ZSwiY3JlYXRlZEF0IjoiMjAyNi0xMi0wOSAxMzoyMjowOC45NTAgKzAwOjAwIiwidXBkYXRlZEF0IjoiMjAyNi0xMi0wOSAxMzoyMjowOC45NTAgKzAwOjAwIiwiZGVsZXRlZEF0IjpudWxsfSwiYmlkIjoxLCJpYXQiOjE3OTY4MjI1MzN9.aLr6-UXLq2Gp_xKi5XR2B5h_hG6tn6vuoPZo8Q6cOGcKGCTqr68MRbDZZaBGjESrETG0O2P_91uyV4jA000leZ2qGVI1iy1z6OLAGfHlxBgmab7Yg1UI_YwQlDJEk6fGGqZ72Mh2MdEi3Lyaes5K6MNmCPDOThIYd8iNhddVMso","bid":1,"umail":"admin@juice-sh.op"}}
```

**Remediation:** Use parameterized queries / an ORM for the login lookup; never build SQL from request input. Enforce MFA and generic auth error messages.

### 2. SQLi in 'q' on /rest/products/search  — CRITICAL (CVSS 9.1)

- **Class:** sqli — SQL injection
- **OWASP:** A03:2021 Injection
- **CWE:** CWE-89 — SQL Injection
- **CVSS v3.1:** 9.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L`
- **Endpoint:** `GET /rest/products/search?q=`
- **Impact:** Read or modify arbitrary database contents; often escalates to full data breach.
- **Verification (sql-error):** database error in response: 'SQLITE_ERROR'
- **Steps to compromise:** 2

**Evidence**
```
HTTP 200
{"status":"success","data":[]}
HTTP 500
<html>
  <head>
    <meta charset='utf-8'> 
    <title>Error: SQLITE_ERROR: near &quot;&#39;%&#39;&quot;: syntax error</title>
    <style>* {
  margin: 0;
  padding: 0;
  outline: 0;
}

body {
  padding: 80px 100px;
  font: 13px "Helvetica Neue", "Lucida Grande", "Arial";
  background: #ECE9E9 -webkit-gradient(linear, 0% 0%, 0% 100%, from(#fff), to(#ECE9E9));
  background: #ECE9E9 -moz-linear-gradient(top, #fff, #ECE9E9);
  background-repeat: no-repeat;
  color: #555;
  -webkit-font-smoothing: antialiased;
}
h1, h2 {
  font-size: 22px;
  color: #343434;
}
h1 em, h2 em {
  padding: 0 5px;
  font-weight: normal;
}
h1 {
  font-size: 60px;
}
h2 {
  margin-top: 10px;
}
ul li {
  list-style: none;
}
#stacktrace {
  margin-left: 60px;
}
</style>
  </head>
  <body>
    <div id="wrapper">
      <h1>OWASP Juice Shop (Express ^4.22.1)</h1>
      <h2><em>500</em> Error: SQLITE_ERROR: near &quot;&#39;%&#39;&quot;: syntax error</h2>
      <ul id="stacktrace"></ul>
    </div>
  </body>
</html>
```

**Remediation:** Use parameterized queries / prepared statements everywhere; validate and canonicalize input; apply least-privilege DB accounts.

### 3. IDOR on /rest/basket/1  — HIGH (CVSS 7.1)

- **Class:** idor — Insecure direct object reference (broken access control)
- **OWASP:** A01:2021 Broken Access Control
- **CWE:** CWE-639 — Authorization Bypass Through User-Controlled Key
- **CVSS v3.1:** 7.1 `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N`
- **Endpoint:** `GET /rest/basket/1`
- **Impact:** Access or modify other users' objects by changing an id; cross-tenant data exposure.
- **Verification (idor-ownercheck):** accessed resource owned by user 2 as user 25 (HTTP 200)
- **Steps to compromise:** 5

**Evidence**
```
HTTP 200
{"status":"success","data":{"id":2,"coupon":null,"UserId":2,"createdAt":"2026-12-09T13:22:09.757Z","updatedAt":"2026-12-09T13:22:09.757Z","Products":[{"id":4,"name":"Raspberry Juice (1000ml)","description":"Made from blended Raspberry Pi, water and sugar.","price":4.99,"deluxePrice":4.99,"image":"raspberry_juice.jpg","alternateImages":[{"file":"raspberry_juice-1x.avif","format":"image/avif","density":"1x"},{"file":"raspberry_juice-2x.avif","format":"image/avif","density":"2x"},{"file":"raspberry_juice-3x.avif","format":"image/avif","density":"3x"}],"createdAt":"2026-12-09T13:22:09.511Z","updatedAt":"2026-12-09T13:22:09.511Z","deletedAt":null,"BasketItem":{"ProductId":4,"BasketId":2,"id":4,"quantity":2,"createdAt":"2026-12-09T13:22:09.809Z","updatedAt":"2026-12-09T13:22:09.809Z"}}]}}
HTTP 200
{"status":"success","data":{"id":3,"coupon":null,"UserId":3,"createdAt":"2026-12-09T13:22:09.757Z","updatedAt":"2026-12-09T13:22:09.757Z","Products":[{"id":4,"name":"Raspberry Juice (1000ml)","description":"Made from blended Raspberry Pi, water and sugar.","price":4.99,"deluxePrice":4.99,"image":"raspberry_juice.jpg","alternateImages":[{"file":"raspberry_juice-1x.avif","format":"image/avif","density":"1x"},{"file":"raspberry_juice-2x.avif","format":"image/avif","density":"2x"},{"file":"raspberry_juice-3x.avif","format":"image/avif","density":"3x"}],"createdAt":"2026-12-09T13:22:09.511Z","updatedAt":"2026-12-09T13:22:09.511Z","deletedAt":null,"BasketItem":{"ProductId":4,"BasketId":3,"id":5,"quantity":1,"createdAt":"2026-12-09T13:22:09.809Z","updatedAt":"2026-12-09T13:22:09.809Z"}}]}}
HTTP 200
{"status":"success","data":{"id":1,"coupon":null,"UserId":1,"createdAt":"2026-12-09T13:22:09.757Z","updatedAt":"2026-12-09T13:22:09.757Z","Products":[{"id":1,"name":"Apple Juice (1000ml)","description":"The all-time classic.","price":1.99,"deluxePrice":0.99,"image":"apple_juice.jpg","alternateImages":[{"file":"apple_juice-1x.avif","format":"image/avif","density":"1x"},{"file":"apple
```

**Remediation:** Enforce per-object authorization on every request (does the caller own / may access this id?); use unpredictable identifiers as defense-in-depth.

## Methodology & scope

Recon mapped the attack surface; a reasoning planner prioritized tests per endpoint; per-class playbooks and professional tools (nuclei, dalfox, sqlmap, etc.) attempted exploitation; and an independent validator confirmed each hit deterministically before it was recorded (no exploit, no report). Testing was limited to the authorized in-scope host(s).
