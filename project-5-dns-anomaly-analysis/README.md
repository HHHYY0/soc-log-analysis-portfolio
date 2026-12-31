# Project 5: DNS Anomaly & Beaconing Analysis

## 1. Overview
Triage of DNS query logs (`dns.log`) to identify potential DNS tunneling/C2 beaconing and distinguish it from isolated failed lookups.

- **Log Source:** `dns.log`
- **Tooling:** Git Bash (`awk`, `sort`, `uniq`, `grep`)
- **Primary Priority:** `10.0.0.8` (4 total queries, 3 `TXT` queries with long random-looking subdomains under `evil-c2.example`)
- **Secondary Noise:** `10.0.0.15` (2 total queries, 1 `NXDOMAIN` for `nonexist-xyz-999.invalid`)

---

## 2. Commands & Findings

```bash
awk '{print $2}' dns.log | sort | uniq -c | sort -nr
awk '{print $4}' dns.log | sort | uniq -c | sort -nr
grep "NXDOMAIN" dns.log
```

- **Query volume by host:** `10.0.0.8` generated `4` queries; `10.0.0.15` generated `2`.
- **Record type breakdown:** `TXT` appeared `3` times and `A` appeared `3` times. Elevated `TXT` volume combined with high-entropy subdomains warrants tunneling/C2 review.
- **Failed resolution (`NXDOMAIN`):** `10.0.0.15` queried `nonexist-xyz-999.invalid` (`NXDOMAIN`), lower urgency on its own than the repeated `TXT` activity from `10.0.0.8`.

---

## 3. Triage & Next Steps
1. **Contain & Investigate:** Inspect `10.0.0.8` for active processes/malware (especially cross-referencing Project 4's `svc_backup` encoded PowerShell activity on the same host) and block `evil-c2.example`.
2. **Validate:** Check longer DNS baselines to see if `10.0.0.15`'s `NXDOMAIN` is a one-off typo/misconfiguration or part of DGA activity.
3. **Harden:** Alert on anomalous `TXT` query volume, long subdomain labels, and outbound DNS bypassing internal resolvers.