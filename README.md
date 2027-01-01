# SOC Log Analysis Portfolio

A hands-on cybersecurity portfolio documenting simulated Security Operations Center (SOC) investigations, log triage, timeline reconstruction, IoC extraction, and remediation recommendations.

## Projects

| # | Project | Focus Area | Tooling | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | [SSH Brute Force & Post-Exploitation Analysis](./project-1-ssh-analysis/README.md) | Linux `auth.log`, brute force, `sudo` payload staging | Git Bash (`grep`) | Completed |
| 2 | [Web Log Analysis & SQLi Assessment](./project-2-web-log-analysis/README.md) | HTTP `access.log`, recon triage, status/size impact analysis | Git Bash (`awk`, `sort`, `uniq`, `grep`) | Completed |
| 3 | [Cross-Source Log Correlation & Timeline Reconstruction](./project-3-cross-source-correlation/README.md) | Web + SSH log merging, IP intersection triage, risk differentiation | Git Bash (`awk`, `sort`, `comm`) | Completed |
| 4 | [Windows Security Event Log Analysis](./project-4-windows-event-analysis/README.md) | Failed logons (`4625`), auth/process chain (`4624`/`4688`), encoded PowerShell | Git Bash (`grep`, `awk`, `sort`, `uniq`) | Completed |
| 5 | [DNS Anomaly & Beaconing Analysis](./project-5-dns-anomaly-analysis/README.md) | DNS tunneling/C2 beaconing, `TXT` volume, `NXDOMAIN` triage | Git Bash (`awk`, `sort`, `uniq`, `grep`) | Completed |

## Core Skills Demonstrated
- Log filtering, aggregation, and artifact sanitization
- Cross-source correlation, attack timeline reconstruction, and impact triage
- Indicators of Compromise (IoCs) identification and false-positive/risk separation
- Containment, patching, and hardening guidance
- Git & GitHub documentation workflow

## Detection Engineering & Triage Highlights
- **From CLI Triage to Portable Rules:** Translated manual log-hunting queries (Project 4: Windows `EventID 4688` + `-enc`) into a standardized **Sigma rule** (`powershell_encoded_command.yml`) mapped to `MITRE ATT&CK T1059.001`.
- **Signal Over Noise:** Prioritized confirmed/high-risk behavior (e.g., `4624` login followed by encoded `4688` execution) over isolated failed attempts (`4625`).
- **False Positive Awareness:** Documented legitimate IT admin usage and single-indicator blind spots rather than treating every keyword match as a confirmed compromise.