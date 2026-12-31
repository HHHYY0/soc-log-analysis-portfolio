# Project 3: Cross-Source Log Correlation & Incident Timeline Reconstruction

## 1. Incident Overview
This investigation correlates web access logs (`web.log`) and authentication/SSH logs (`auth.log`) to reconstruct a unified attack timeline and separate confirmed cross-platform compromise from low-signal or inconclusive overlap.

- **Log Sources:** `web.log`, `auth.log`
- **Tools Used:** Git Bash (`awk`, `sort`, `comm`)
- **Intersecting IPs:** `203.0.113.77`, `198.51.100.22`
- **Primary Confirmed Attacker:** `203.0.113.77`
- **Secondary / Low-Confidence IP:** `198.51.100.22`

---

## 2. Correlation Methodology

### Step 1: Log Normalization & Unified Timeline
```bash
awk '{print $1, "WEB", $2, $3, $4, $5}' web.log > timeline.txt
awk '{print $1, "AUTH", $2, substr($0, index($0,$3))}' auth.log >> timeline.txt
sort timeline.txt
```
**Purpose:** Tag each entry with its source (`WEB` / `AUTH`) and sort chronologically by UTC timestamp so web activity and authentication events can be evaluated as one sequence.

### Step 2: Cross-Source IP Intersection
```bash
awk '{print $2}' web.log | sort -u > web_ips.txt
awk '{print $2}' auth.log | sort -u > auth_ips.txt
comm -12 web_ips.txt auth_ips.txt
```
**Finding:** Both `198.51.100.22` and `203.0.113.77` appear in both logs. Intersection alone is a triage filter, not proof of equal severity—behavior and outcome must still be reviewed.

---

## 3. Reconstructed Timeline

| Timestamp (UTC) | Source | IP | Event / Action | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-24T09:01:12Z` | `AUTH` | `198.51.100.22` | Failed password for invalid user `admin` (port `51204`) | Auth failure |
| `2026-12-24T09:02:03Z` | `WEB` | `203.0.113.77` | `GET /.env` | `403` |
| `2026-12-24T09:02:35Z` | `WEB` | `203.0.113.77` | `GET /search?q=UNION%20SELECT` | `200` |
| `2026-12-24T09:04:10Z` | `WEB` | `203.0.113.77` | `POST /login` (`user=deploy`) | `200` |
| `2026-12-24T09:04:55Z` | `AUTH` | `203.0.113.77` | Failed password for `deploy` (port `49811`) | Auth failure |
| `2026-12-24T09:05:01Z` | `WEB` | `198.51.100.22` | `GET /health` | `200` |
| `2026-12-24T09:05:18Z` | `AUTH` | `203.0.113.77` | Accepted publickey for `deploy` (port `49820`) | Auth success |
| `2026-12-24T09:05:40Z` | `AUTH` | `203.0.113.77` | `sudo: deploy : COMMAND=/bin/bash` | Privilege escalation |

---

## 4. Risk Differentiation

| IP Address | Risk Level | Observed Activity | Triage Rationale |
| :--- | :--- | :--- | :--- |
| `203.0.113.77` | **High (Confirmed Chain)** | Recon (`/.env` `403`) → SQLi (`UNION SELECT` `200`) → Web login (`200`) → SSH failure → Publickey login → `sudo /bin/bash` | Shows a coherent multi-stage intrusion culminating in shell access and privilege escalation. Requires immediate containment. |
| `198.51.100.22` | **Low / Needs Context** | 1 failed SSH attempt (`admin`) + 1 `GET /health` (`200`) | No successful login, no privilege escalation, and `/health` looks like benign probing or monitoring noise. Monitor and check broader baselines before blocking. |

---

## 5. Indicators of Compromise (IoCs)
- **Primary Malicious IP:** `203.0.113.77`
- **Compromised Account:** `deploy`
- **Web Artifacts:** `/.env`, `/search?q=UNION%20SELECT`, `/login`
- **Host / Post-Exploitation Artifact:** `sudo: deploy : COMMAND=/bin/bash`

---

## 6. Containment & Follow-Up
1. **Immediate Containment:** Block `203.0.113.77`, revoke/rotate `deploy` SSH keys and credentials, and isolate the affected host for forensics.
2. **Application & Auth Hardening:** Patch `/search` SQL injection, enforce MFA/allowlists on SSH and `sudo`, and audit recent command history.
3. **Secondary IP Verification:** Query longer-window logs and monitoring inventory to confirm whether `198.51.100.22` is a scanner or an authorized health/jump source.