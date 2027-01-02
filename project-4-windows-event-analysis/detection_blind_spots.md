# Project 4: Attack vs. Detection Analysis & Blind Spots

## 1. Scenario Overview (MITRE ATT&CK Mapping)
This case simulates a classic intrusion sequence on a Windows host:
1. **Brute-force / Credential Access (`T1110`):** Repeated failed network logons (`EventID=4625`) from external IP `198.51.100.40` targeting `administrator`.
2. **Valid Account Logon (`T1078`):** A successful logon (`EventID=4624`) by service account `svc_backup` from internal IP `10.0.0.8`.
3. **Obfuscated Execution (`T1059.001`):** `svc_backup` spawned `powershell.exe -enc SQBFAFgA` (`EventID=4688`), which was flagged by both our **Sigma rule** (`powershell_encoded_command.yml`) and **Splunk SPL query**.

> **Key Triage Principle:** The `4625` brute-force events are high-volume noise. The real priority is correlating `4624` (access gained) with `4688` (suspicious execution).

---

## 2. Attack vs. Detection Trace

| Stage | Simulated Activity | Log Evidence | Detection Status |
| :--- | :--- | :--- | :--- |
| **Brute Force** | Repeated failed logons against `administrator` | `EventID=4625`, `SrcIP=198.51.100.40`, `LogonType=3` (3x) | Detected via Splunk aggregation (`stats count by SrcIP`) |
| **Normal Admin** | Legitimate `whoami` check | `EventID=4688`, `User=admin_ops`, `Process=cmd.exe` | Correctly excluded (no false positive on PowerShell rule) |
| **Suspicious Exec** | Encoded PowerShell run by `svc_backup` | `EventID=4688`, `Process=powershell.exe`, `Cmd="powershell -enc ..."` | **Caught** by Sigma rule & Splunk SPL |

---

## 3. Detection Blind Spots (Why This Rule Alone Can Be Bypassed)
A real-world attacker will not always leave a clean `-enc` string in `EventID=4688`. Here are the main blind spots in this detection:

1. **Flag Variation & Obfuscation**
   * Attackers can replace `-enc` with `-e`, `-en`, `-encodedcommand`, mixed case (`-EnC`), or insert caret/tick characters (`p^o^w^e^r^s^h^e^l^l`) so simple string matching misses it.
2. **Command-Line Logging Disabled**
   * Windows `EventID=4688` does **not** record the full command line by default unless *"Include command line in process creation events"* is explicitly enabled via GPO. Without it, `Cmd` is empty and the rule is blind.
3. **Fileless / In-Memory Execution & Script Block Bypass**
   * Attackers can run PowerShell without invoking `powershell.exe` (e.g., via unmanaged PowerShell / `System.Management.Automation.dll` inside another process), completely bypassing `EventID=4688` process-name checks.
4. **Legitimate Admin False Positives**
   * Backup, deployment, and monitoring tools frequently use Base64-encoded PowerShell legitimately (especially under service accounts like `svc_backup`). Matching `-enc` alone will cause alert fatigue without an allowlist or parent-process baseline.

---

## 4. Recommended Mitigations & Next-Step Tuning
* **Enable Deeper Visibility:** Turn on **PowerShell Script Block Logging (`EventID=4104`)** and **Module Logging (`EventID=4103`)**, plus **Sysmon (`EventID=1`)** to capture parent/child process trees and hashes.
* **Harden Detection Logic:** Normalize command-line text (lowercase, strip obfuscation) and match regex variants (`-(e|en|enc|enco|encodedcommand)\s+`) instead of a single literal `-enc`.
* **Add Context & Baselines:** Correlate with `ParentProcessName` (e.g., Office app or web server spawning PowerShell) and maintain a reviewed allowlist for known `svc_backup` scheduled tasks.
* **Account Hardening:** Restrict interactive/network logon permissions for service accounts and investigate why `svc_backup` executed PowerShell outside expected maintenance windows.