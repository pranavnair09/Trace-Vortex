# TraceVortex

A suspicious log analyzer built with Streamlit. Upload Windows or Linux authentication/system logs, and TraceVortex flags suspicious activity, maps it to **MITRE ATT&CK** techniques, and shows everything as incidents in a dark, Microsoft Sentinel-style dashboard.

```
Collector -> CSV/TXT -> Upload -> Parse & normalize -> Rules + ML -> Incidents -> Dashboard
```

## Features

- **Log upload:** supports `.txt` and `.csv`. Handles multiple encodings (UTF-8, UTF-16, Latin-1) and maps common column names automatically.
- **Linux and Windows parsing:** `auth.log` / syslog style lines, Windows Security events, and Wazuh CSV exports.
- **Rule-based detection** with MITRE ATT&CK mapping, for example:
  - Brute force password guessing (T1110.001)
  - Password spraying (T1110.003)
  - Possible account compromise (T1078)
  - Account lockout, security log cleared, new account created, scheduled task created, new service installed
  - Suspicious PowerShell, credential dumping, shadow copy deletion, RDP logons
- **Machine learning:** a Random Forest classifier predicts the ATT&CK technique of an event, and an Isolation Forest flags unfamiliar behaviour that no rule matched. These show up as *Suspicious Activity (Unknown)*.
- **Dashboard:** device health (Critical / At Risk / Healthy / Unknown), incidents by severity, top event IDs, failed vs successful logins, activity timeline.
- **Log Analyzer page:** searchable and filterable incident list, status tracking (New / Active / Closed), incident details with entities and MITRE info, and an All Events tab.
- **Windows log collector:** a PowerShell script that exports relevant Security and System events to a CSV.

## Project structure

```
Trace-Vortex/
├── app.py                  # Streamlit app (Dashboard + Log Analyzer)
├── core.py                 # Parsing, detection rules, incident building
├── ml.py                   # Event-level technique classifier
├── ui.py                   # UI helpers
├── train.py                # Train and evaluate the models
├── requirements.txt
├── Run-App.bat             # One-click launcher for Windows
├── .streamlit/config.toml  # Dark theme
├── models/                 # Trained model + technique names
├── datasets/               # Training data and dataset notes
├── samples/                # Sample logs for testing
└── Log Collector Agent/    # PowerShell log collector
```

## Getting started

**Requirements:** Python 3.10+

```bash
git clone https://github.com/pranavnair09/Trace-Vortex.git
cd Trace-Vortex
pip install -r requirements.txt
streamlit run app.py
```

On Windows you can also just double-click `Run-App.bat`.

Then upload a file from `samples/` to try it out:

- `samples/attack_sample.csv`: a brute force attack (should give T1110.001)
- `samples/auth_sample.txt`: Linux SSH failed-password lines

## Collecting logs from a Windows PC

> Use this only on systems you own or have written permission to audit.

1. Go to the `Log Collector Agent` folder.
2. Double-click `Run-Collector.bat` and accept the admin (UAC) prompt.
3. A file named `logs_<PC>_<timestamp>.csv` is saved in your Downloads folder.
4. Upload that CSV in TraceVortex.

Or run it manually from an Administrator PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File ".\Log Collector Agent\Collect-Logs.ps1" -Days 7
```

Note: event 4625 (failed logon) and process command lines only appear if the matching Windows audit policies are enabled.

## Training the model

The repo ships with a trained model. To retrain on your own Wazuh CSV exports:

```bash
python train.py export1.csv export2.csv export3.csv
```

This runs a leave-one-file-out evaluation (Decision Tree vs Random Forest on events never seen in training), then saves the model to `models/`.

Average results from the included evaluation:

| Model | Precision | Recall | F1 | Technique accuracy |
|---|---|---|---|---|
| Decision Tree | 0.982 | 0.996 | 0.989 | 0.947 |
| Random Forest | 0.982 | 1.000 | 0.991 | 0.919 |

**Important:** the labels come from Wazuh rule tags, not manually verified ground truth, so these numbers show how well the model reproduces Wazuh's tagging, not real-world detection accuracy. See `datasets/DATASETS.md` for details.

## Limitations

- "Healthy" only means nothing suspicious was found **in the logs you supplied**.
- The anomaly detector flags unusual behaviour; it does not guarantee detection of zero-day attacks.
- Rule thresholds are simple and may need tuning for noisy environments.

## Privacy

Real logs contain usernames, emails, IPs and machine names. Do not commit real logs to a public repo, and mask them before sharing screenshots. Training data in this repo is masked, but check for leftover names before reusing it.

## Tech stack

Python, Streamlit, pandas, scikit-learn, Plotly, joblib, PowerShell

## Author

**Pranav**: M.Sc. Cybersecurity & Digital Forensics, Rashtriya Raksha University
GitHub: [@pranavnair09](https://github.com/pranavnair09)

## Disclaimer

For educational and authorized security testing only.
