# Suspicious Log Analyzer - Project Blueprint

## 1. Goal
Analyze authentication and system logs (TXT/CSV), flag suspicious activity, explain it with
MITRE ATT&CK, and show it in a Streamlit app. A PowerShell collector gathers Windows logs.

Flow: Collector -> CSV -> Upload -> Parse/normalize -> Rules + ML -> Incidents -> UI

## 2. Collector (done)
Folder "Log Collector Agent". Double-click Run-Collector.bat (UAC prompt), output goes to
Downloads as logs_<PC>_<timestamp>.csv. Use only on systems you own or may audit.
Security IDs: 1102,4624,4625,4648,4672,4688,4698,4720,4726,4728,4732,4740. System ID: 7045.
Columns: timestamp, host, log_source, event_id, subject_user, target_user, member_sid,
source_ip, logon_type, status, sub_status, process_name, command_line, object_name, object_path
Observed on first run: 4625 absent, command_line empty (needs audit settings).
Noise: 4624 logon_type 5 and SYSTEM 4672 are normal in large volumes.

## 3. Input handling
- Only .txt and .csv. Try utf-8-sig, utf-16, latin-1.
- CSV: map column aliases (time/date -> timestamp, user/account -> target_user, ip/src_ip -> source_ip,
  message/msg -> raw_message). Unknown columns are joined into raw_message.
- TXT: one event per line. Parse Linux auth.log/syslog and Windows text; otherwise extract
  timestamp, IP, user by regex and keep the whole line as raw_message.
- Never crash. Empty, binary or unreadable file: show "Could not analyze this file",
  never "Healthy". Show how many lines were parsed and skipped.
- Missing timestamps are allowed: skip time-window logic for those rows and say so.

## 4. Detection
### 4.1 Rules (thresholds configurable)
| Condition | Attack name | MITRE | Severity |
|---|---|---|---|
| >=5 failed logins, same user/IP, 5 min | Brute Force: Password Guessing | T1110.001 | Medium |
| failures on >=5 users from one IP, 10 min | Password Spraying | T1110.003 | High |
| success after a brute force burst | Possible Account Compromise | T1078 | High |
| 4740 | Account Lockout | T1110 | Low |
| 1102 | Security Log Cleared | T1070.001 | High |
| 4720 | New Account Created | T1136.001 | Medium |
| 4728/4732 | Account Added to Group | T1098.007 | High for admin groups, else Low |
| 4726 | Account Deleted | T1531 | Low |
| 4698 | Scheduled Task Created | T1053.005 | Medium |
| 7045 | New Service Installed | T1543.003 | High if path in Temp/AppData, else Informational |
| powershell -enc / IEX download | Suspicious PowerShell | T1059.001 | High |
| mimikatz / lsass dump | Credential Dumping | T1003.001 | High |
| vssadmin delete shadows | Inhibit System Recovery | T1490 | High |
| logon_type 10 from public IP | Remote Desktop Logon | T1021.001 | Medium |
| SQLi / web exploit strings | Exploit Public-Facing Application | T1190 | Medium |
Verify technique IDs against attack.mitre.org before final submission.

### 4.2 ML
- Features per (user or IP, 5-minute window): event count, failed count, success count,
  unique users, unique IPs, off-hours flag, privilege events, new service/task count,
  rare process count, command length and entropy.
- Train Decision Tree and Random Forest (normal vs suspicious); compare precision, recall, F1,
  confusion matrix. Split by time window/session to avoid leakage.
- Isolation Forest, fitted on normal data only, for unfamiliar behaviour.
- Training data: labelled synthetic generator in the collector schema, plus converted public data
  (EVTX-ATTACK-SAMPLES, COMISET, LANL; Kaggle Risk-Based Authentication for login anomalies).
  Real exports from the user's PC for testing. State clearly in the report if metrics come
  from synthetic data.

### 4.3 Unknown activity
Anomalous but no rule match: title "Suspicious Activity (Unknown)",
MITRE field "Not found in MITRE ATT&CK framework", severity Medium, show the reasons
(which features were unusual). Do not claim guaranteed zero-day detection.

## 5. UI (Streamlit)
Dark version of the Microsoft Sentinel Incidents page.
- White areas -> black/near-black (#0B0B0F, panels #15151B, text #EDEDED).
- Sentinel blue icons/accents -> yellow-orange (#FFA828).
- Severity: High red #E5484D, Medium yellow #F5D90A, Low green #30A46C, Informational light blue #7CC8FF.
- NO severity color strip on incident rows.
- Navigation: exactly two pages, Dashboard and Log Analyzer. One shared file upload.

### Dashboard
Device health from the uploaded logs: Critical (any High), At Risk (any Medium/Low),
Healthy (none or Informational only), Unknown (could not analyze).
Charts (Plotly): incidents by severity, events by type, failed vs successful logins, timeline.
Short list of risks. Note: "Healthy" means nothing suspicious found in the supplied logs.

### Log Analyzer
- Top: Open, New, Active counts and "Open incidents by severity" bar.
- Search box and severity/status filters.
- List columns only: Status, Title, Timestamp, Attack Name.
- Click a row -> right panel: what happened, status (New/Active/Closed, editable), severity,
  time range, entities (user, IP, host, process), MITRE ID and tactic, detection source
  (rule / ML / anomaly), related raw events.
- Also an "All events" tab with full details for any single event.
Use st.dataframe(on_select="rerun", selection_mode="single-row") and session_state.

## 6. Structure
app.py, pages/ (dashboard.py, analyzer.py), core/ (parser.py, rules.py, features.py,
model.py, incidents.py), data/ (generator.py, samples/), models/, tests/,
.streamlit/config.toml, requirements.txt (streamlit, pandas, scikit-learn, plotly, joblib, pytest), README.md

## 7. Acceptance tests
1. Real collector CSV loads; service logons raise no incidents.
2. Sample brute force CSV gives T1110.001.
3. Linux auth.log TXT parses and detects failures.
4. Odd unmatched behaviour shows "Not found in MITRE ATT&CK framework".
5. Junk/empty file: friendly message, no crash, not "Healthy".

## 8. Privacy
Real logs contain usernames, emails and PC names. Do not commit them; mask before screenshots.
