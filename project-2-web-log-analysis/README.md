# Project 2: Web Log Analysis, Recon Triage & SQLi Assessment

## 1. Incident Overview
This investigation analyzes a sanitized HTTP access log (`access.log`) to separate routine reconnaissance noise from high-severity exploitation attempts, using HTTP status codes and response sizes to estimate real impact.

- **Log Source:** `access.log` (Nginx/Apache-style HTTP access logs)
- **Tools Used:** Git Bash (`awk`, `sort`, `uniq`, `grep`)
- **Primary Attacker IP:** `203.0.113.77`
- **Targeted Endpoint:** `/search`
- **Observed Vectors:** Sensitive path scanning, SQL injection (`OR '1'='1`, `UNION SELECT`)

---

## 2. Investigation Methodology

### Step 1: Log Sanitization & Volume Triage (Top Requesting IPs)
```bash
awk '{print $1}' access.log | sort | uniq -c | sort -nr
```
**Finding:** `203.0.113.77` generated the highest request volume (7 requests after removing command-line artifacts such as `mkdir`, `cat`, and `EOF` from `access.log`), far above internal clients (`192.168.1.20`, `192.168.1.25`, `10.0.1.15` with 1 request each). Note: in-place `>` redirection on the same file truncates logs first, so small files were cleaned manually/verified with `cat access.log`, while large files can use a temporary file (`> access.clean.log && mv access.clean.log access.log`).

### Step 2: Signature Filtering (Recon & Injection)
```bash
grep -iE "/\.env|phpmyadmin|backup|UNION|OR%20'1'='1" access.log
```
**Finding:** Early requests probed `/phpmyadmin` (`404`), `/.env` (`403`), and `/backup.zip` (`404`), followed by two SQL injection payloads targeting `/search`.

### Step 3: Impact Triage (200 OK + Response Size)
```bash
grep -iE "UNION|OR%20'1'='1" access.log | awk '$9 == 200 {print $1, $4, $7, $9, $10}'
```
**Finding:** Both SQLi attempts returned HTTP `200` with elevated payload sizes (`8920` and `15400` bytes), signaling potential query execution or sensitive data exposure rather than harmless noise.

---

## 3. Attack Timeline

| Timestamp (24/Dec/2026) | Stage | Source IP | Target / Payload | Status / Bytes |
| :--- | :--- | :--- | :--- | :--- |
| `09:02:01` | Recon | `203.0.113.77` | `/admin` | `404` / `153` |
| `09:02:02` | Recon | `203.0.113.77` | `/phpmyadmin` | `404` / `153` |
| `09:02:03` | Recon | `203.0.113.77` | `/.env` | `403` / `190` |
| `09:02:04` | Recon | `203.0.113.77` | `/backup.zip` | `404` / `153` |
| `09:02:18` | Exploitation Attempt | `203.0.113.77` | `/search?q=1'%20OR%20'1'='1` | `200` / `8920` |
| `09:02:35` | Data Exfiltration Risk | `203.0.113.77` | `/search?q=UNION%20SELECT%20username,password%20FROM%20users` | `200` / `15400` |

---

## 4. Indicators of Compromise (IoCs)
- **IP Address:** `203.0.113.77`
- **Targeted Endpoint:** `/search`
- **Injection Payloads:** `1' OR '1'='1`, `UNION SELECT username,password FROM users`

---

## 5. Remediation & Recommendations
1. **Edge Containment:** Block `203.0.113.77` at the WAF/firewall and apply rate limiting on `/search`.
2. **Code Fix:** Replace string concatenation with parameterized queries / prepared statements.
3. **Exposure Audit:** Review database query logs, application errors, and reset credentials for affected accounts.
4. **Hardening:** Keep `.env` and backup archives outside the web root and disable directory listing.