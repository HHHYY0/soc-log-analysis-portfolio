# Project 4: Windows Security Event Log Analysis

## 1. Overview
Triage of exported Windows security event logs (`windows_events.log`) to separate external failed logons from post-authentication encoded PowerShell execution.

- **Log Source:** `windows_events.log`
- **Tooling:** Git Bash (`grep`, `awk`, `sort`, `uniq`)
- **Primary Priority:** `10.0.0.8` / `svc_backup` (`4624` success followed by `4688` encoded `powershell.exe`)
- **Secondary Noise:** `198.51.100.40` (3 failed `4625` logons)

---

## 2. Commands & Findings

```bash
grep "EventID=4625" windows_events.log | awk '{print $4}' | sort | uniq -c | sort -nr
grep -E "EventID=(4624|4688)" windows_events.log
grep -iE "powershell|encodedcommand|-enc" windows_events.log
```

- **Failed logons (`4625`):** `SrcIP=198.51.100.40` appeared `3` times (`LogonType=3`, `administrator`).
- **Auth + process chain (`4624` / `4688`):** `svc_backup` (`10.0.0.8`) logged in successfully, then launched `powershell.exe` with `Cmd="powershell -enc SQBFAFgA"`; `admin_ops` ran a baseline `whoami`.
- **Encoded execution:** `-enc SQBFAFgA` decodes from Base64 to `IEX`, warranting higher urgency than the failed external attempts alone.

---

## 3. Triage & Next Steps
1. **Contain:** Isolate `10.0.0.8`, review `svc_backup` permissions/credentials, and inspect full PowerShell script block / module logs if enabled.
2. **Validate:** Confirm whether `198.51.100.40` is blocked at the perimeter and check `admin_ops` activity for context.
3. **Harden:** Restrict `LogonType=3` / service accounts where applicable and alert on encoded PowerShell execution.

### Detection Rule (Sigma)
Added `powershell_encoded_command.yml` to translate the CLI triage logic (`EventID=4688` + `-enc`) into a portable SIEM detection rule.