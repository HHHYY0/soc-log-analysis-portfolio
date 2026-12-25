# Project 1: SSH Brute Force & Post-Exploitation Log Analysis

## 1. Incident Overview
This investigation analyzes a simulated Linux authentication log (`auth.log`) from server `web-prod-01` to detect unauthorized access attempts and post-exploitation behavior.

- **Log Source:** `auth.log` (Linux SSH & Sudo logs)
- **Tools Used:** Git Bash (`grep`)
- **Affected Host:** `web-prod-01`
- **Attacker IP:** `185.220.101.42`
- **Compromised Account:** `root`

---

## 2. Investigation Methodology

### Step 1: Identify Failed Login Attempts (Brute Force)
```bash
grep "Failed password" auth.log
```
**Finding:** IP `185.220.101.42` generated 8 failed SSH login attempts within 3 minutes (`08:15:22` – `08:18:13`), targeting usernames including `admin`, `root`, `test`, and `ubuntu`.

### Step 2: Identify Successful Logins & Malicious Commands
```bash
grep -E "Accepted|COMMAND" auth.log
```
**Finding:**
- Legitimate logins observed from internal IPs (`10.0.1.15` as `deploy`, `192.168.1.50` as `dev_alice`).
- Unauthorized `root` login succeeded from `185.220.101.42` at `08:18:16`.
- Immediately after login, the attacker used `sudo` to download a remote payload and make it executable.

---

## 3. Attack Timeline

| Timestamp (Dec 24) | Event | Source IP | Account | Details |
| :--- | :--- | :--- | :--- | :--- |
| `08:15:22` – `08:18:13` | Brute Force | `185.220.101.42` | `admin`, `root`, `test`, `ubuntu` | 8 failed SSH password attempts |
| `08:18:16` | Initial Access | `185.220.101.42` | `root` | Successful SSH password login |
| `08:18:45` | Execution / Download | `185.220.101.42` | `root` | Downloaded `[http://malicious-c2.example/payload.sh](http://malicious-c2.example/payload.sh)` to `/tmp/p.sh` via `wget` |
| `08:18:49` | Defense / Staging | `185.220.101.42` | `root` | Executed `chmod +x /tmp/p.sh` to grant execute permission |

---

## 4. Indicators of Compromise (IoCs)
- **IP Address:** `185.220.101.42`
- **Malicious URL:** `[http://malicious-c2.example/payload.sh](http://malicious-c2.example/payload.sh)`
- **Dropped File:** `/tmp/p.sh`

---

## 5. Remediation & Recommendations
1. **Block Attacker IP:** Immediately block `185.220.101.42` at the firewall / security group level.
2. **Contain & Clean Up:** Remove `/tmp/p.sh`, terminate suspicious sessions, and inspect cron jobs/processes for persistence.
3. **Reset Credentials:** Rotate the `root` password and audit other privileged accounts.
4. **Harden SSH:**
   - Disable direct `root` SSH login (`PermitRootLogin no`).
   - Enforce SSH key-based authentication and disable password login.
   - Deploy `fail2ban` to automatically ban IPs after repeated failed logins.