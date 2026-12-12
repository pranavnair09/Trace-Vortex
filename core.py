import io, re, math, html, ipaddress
from collections import Counter
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from ml import load_model, event_text

COLS = ["timestamp", "host", "event_id", "subject_user", "target_user", "source_ip", "logon_type",
        "process_name", "command_line", "object_name", "object_path", "raw_message",
        "channel", "parent_image", "target", "mitre_id", "mitre_name", "mitre_tactic"]
ALIAS = {"time": "timestamp", "date": "timestamp", "datetime": "timestamp", "eventid": "event_id",
         "user": "target_user", "username": "target_user", "account": "target_user", "ip": "source_ip",
         "src_ip": "source_ip", "message": "raw_message", "msg": "raw_message", "computer": "host"}
FAIL = r"failed password|authentication fail|failed log[io]n|logon fail|login failed|invalid password"
OK = r"accepted (password|publickey)|successful log[io]n|login success"
ODD = r"-enc\b|encodedcommand|downloadstring|\biex\b|mimikatz|sekurlsa|delete shadows|union\s+select|\.\./\.\./|/etc/shadow|nc -e|/dev/tcp|malware|ransom|exploit|reverse shell|certutil.*urlcache"
TIME = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?|^[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d"

def _find(pattern, text):
    m = re.search(pattern, text, re.I)
    return (m.group(1) if m.groups() else m.group(0)) if m else ""

WAZUH = {"timestamp": "_source.@timestamp", "host": "_source.data.win.system.computer", "event_id": "_source.data.win.system.eventid",
         "channel": "_source.data.win.system.channel", "process_name": "_source.data.win.eventdata.image",
         "parent_image": "_source.data.win.eventdata.parentimage", "command_line": "_source.data.win.eventdata.commandline",
         "target_user": "_source.data.win.eventdata.targetusername", "source_ip": "_source.data.win.eventdata.ipaddress",
         "logon_type": "_source.data.win.eventdata.logontype", "object_path": "_source.data.win.eventdata.imagepath",
         "mitre_id": "_source.rule.mitre.id", "mitre_name": "_source.rule.mitre.technique", "mitre_tactic": "_source.rule.mitre.tactic"}
TARGETS = ["_source.data.win.eventdata." + c for c in ("targetfilename", "targetobject", "targetimage")]

def _wazuh(raw):
    raw = raw.apply(lambda c: c.str.strip())
    df = pd.DataFrame({k: raw.get(v, "") for k, v in WAZUH.items()}, index=raw.index)
    df["target"] = ""
    for c in TARGETS:
        if c in raw: df["target"] = df.target.where(df.target != "", raw[c])
    for c in ("mitre_id", "mitre_name", "mitre_tactic"):
        df[c] = df[c].str.extract(r'"([^"]+)"', expand=False).fillna("")
    return df

def _sysmon_xml(text):
    keys = {"SourceImage": "process_name", "Image": "process_name", "ParentImage": "parent_image", "CommandLine": "command_line",
            "TargetImage": "target", "TargetFilename": "target", "TargetObject": "target", "TargetUserName": "target_user",
            "User": "subject_user", "IpAddress": "source_ip", "SourceIp": "source_ip", "LogonType": "logon_type"}
    rows = []
    for e in re.findall(r"<Event\b.*?</Event>", text, re.S):
        row = {"event_id": _find(r"<EventID[^>]*>(\d+)<", e), "timestamp": _find(r"SystemTime=.([^'\"]+)", e),
               "host": _find(r"<Computer>([^<]*)<", e), "channel": _find(r"<Channel>([^<]*)<", e)}
        for k, v in re.findall(r"<Data Name=['\"](\w+)['\"]>([^<]*)</Data>", e):
            if k in keys: row[keys[k]] = html.unescape(v)
        rows.append(row)
    return pd.DataFrame(rows)

def load(name, data):
    """Return normalized events. Raises ValueError with a readable message."""
    if not data.strip():
        raise ValueError("The file is empty.")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", errors="replace")
    elif b"\x00" in data:
        raise ValueError("This looks like a binary file, not TXT or CSV.")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
    df = _sysmon_xml(text) if "<Event " in text else None
    if df is None and name.lower().endswith(".csv"):
        try:
            raw = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
            names = [ALIAS.get(c.strip().lower(), c.strip().lower()) for c in raw.columns]
            raw.columns = names
            raw = raw.loc[:, ~raw.columns.duplicated()]
            if "_source.data.win.system.eventid" in names:
                df = _wazuh(raw)
            if df is None and set(raw.columns) & set(COLS):
                extra = [c for c in raw.columns if c not in COLS + ["log_source", "member_sid", "status", "sub_status"]]
                if extra:
                    joined = raw[extra].agg(" ".join, axis=1)
                    raw["raw_message"] = (raw["raw_message"] + " " + joined) if "raw_message" in raw else joined
                df = raw
        except (pd.errors.ParserError, pd.errors.EmptyDataError):
            pass
    if df is None:
        rows = []
        for line in filter(str.strip, text.splitlines()):
            eid = _find(r"event[ _]?id\W+(\d{4})", line)
            if re.search(FAIL, line, re.I): eid = "4625"
            elif re.search(OK, line, re.I): eid = "4624"
            rows.append({"timestamp": _find(TIME, line), "event_id": eid, "raw_message": line,
                         "source_ip": _find(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line),
                         "target_user": _find(r"(?:for invalid user|for|user[=:]|account name:)\s+([\w.\-$@]+)", line)})
        df = pd.DataFrame(rows)
    df = df.reindex(columns=COLS).fillna("").astype(str)
    if df.empty:
        raise ValueError("No events found in this file.")
    ts = df.timestamp.str.replace(" @ ", " ", regex=False)  # Wazuh export format
    ts = ts.str.replace(r"^([A-Z][a-z]{2}\s+\d+ \d\d:)", rf"{pd.Timestamp.now().year} \1", regex=True)  # syslog has no year
    df["timestamp"] = pd.to_datetime(ts, errors="coerce", utc=True, format="mixed")
    df["event_id"] = pd.to_numeric(df.event_id, errors="coerce").fillna(0).astype(int)
    df["text"] = df.command_line + " " + df.raw_message + " " + df.object_path
    known = (df.event_id > 0) | df.timestamp.notna() | (df.source_ip != "") | df.text.str.contains(ODD, case=False)
    if not known.any():
        raise ValueError("The content could not be understood as log data.")
    return df.sort_values("timestamp").reset_index(drop=True)

def _incident(df, idx, title, attack, mitre, severity, why, source="Rule"):
    rows = df.loc[list(idx)]
    first = lambda c: next((v for v in rows[c] if v not in ("", "-")), "-")
    return {"status": "New", "title": title, "timestamp": rows.timestamp.min(), "attack": attack,
            "mitre": mitre, "severity": severity, "why": why, "source": source, "rows": list(idx),
            "user": first("target_user"), "ip": first("source_ip"), "host": first("host")}

def _burst(g, minutes, count, column=None):
    g = g.dropna(subset=["timestamp"])
    for t in g.timestamp:
        w = g[(g.timestamp >= t) & (g.timestamp <= t + pd.Timedelta(minutes=minutes))]
        if (w[column].nunique() if column else len(w)) >= count:
            return w
    return None

def rules(df):
    out = []
    failed = df[df.event_id == 4625]
    for (user, ip), g in failed.groupby(["target_user", "source_ip"]):
        w = _burst(g, 5, 5)
        if w is None: continue
        out.append(_incident(df, w.index, f"Repeated failed logins for {user or 'unknown user'}",
                   "Brute Force: Password Guessing", "T1110.001 (Credential Access)", "Medium",
                   f"{len(w)} failed logins within 5 minutes."))
        end = w.timestamp.max()
        ok = df[(df.event_id == 4624) & (df.target_user == user) & (df.timestamp >= end)
                & (df.timestamp <= end + pd.Timedelta(minutes=10))]
        if len(ok):
            out.append(_incident(df, ok.index, f"Login succeeded after failures for {user}", "Possible Account Compromise",
                       "T1078 Valid Accounts", "High", "A successful login followed a burst of failures."))
    for ip, g in failed[~failed.source_ip.isin(["", "-"])].groupby("source_ip"):
        w = _burst(g, 10, 5, "target_user")
        if w is not None:
            out.append(_incident(df, w.index, f"Many accounts targeted from {ip}", "Password Spraying",
                       "T1110.003 (Credential Access)", "High", "Failures on 5 or more accounts in 10 minutes."))
    simple = {1102: ("Security log was cleared", "Indicator Removal: Clear Logs", "T1070.001 (Defense Evasion)", "High"),
              4720: ("New user account created", "Account Creation", "T1136.001 (Persistence)", "Medium"),
              4726: ("User account deleted", "Account Access Removal", "T1531 (Impact)", "Low"),
              4740: ("Account locked out", "Account Lockout", "T1110 (Credential Access)", "Low"),
              4698: ("Scheduled task created", "Scheduled Task", "T1053.005 (Persistence)", "Medium"),
              4728: ("Member added to group", "Account Manipulation", "T1098.007 (Persistence)", "Low"),
              4732: ("Member added to group", "Account Manipulation", "T1098.007 (Persistence)", "Low"),
              7045: ("New service installed", "Windows Service", "T1543.003 (Persistence)", "Informational")}
    for i, r in df[df.event_id.isin(simple)].iterrows():
        title, attack, mitre, sev = simple[r.event_id]
        if r.event_id in (4728, 4732) and "admin" in r.target_user.lower(): sev = "High"
        if r.event_id == 7045 and re.search(r"\\temp\\|\\appdata\\", r.object_path, re.I): sev = "High"
        out.append(_incident(df, [i], title, attack, mitre, sev, f"Windows event {r.event_id} was recorded."))
    patterns = [(r"powershell.*(?:-enc\b|encodedcommand|downloadstring|\biex\b)", "Suspicious PowerShell", "T1059.001 (Execution)", "High"),
                (r"mimikatz|sekurlsa|comsvcs.*minidump|procdump.*lsass", "Credential Dumping", "T1003.001 (Credential Access)", "High"),
                (r"delete shadows", "Inhibit System Recovery", "T1490 (Impact)", "High"),
                (r"union\s+select|or\s+1=1|<script>", "Web Exploit Attempt", "T1190 (Initial Access)", "Medium")]
    for rx, attack, mitre, sev in patterns:
        hit = df[df.text.str.contains(rx, case=False)]
        if len(hit):
            out.append(_incident(df, hit.index, attack + " detected", attack, mitre, sev, f"{len(hit)} event(s) matched a known pattern."))
    for i, r in df[(df.event_id == 4624) & df.logon_type.isin(["10", "10.0"])].iterrows():
        try:
            if ipaddress.ip_address(r.source_ip).is_global:
                out.append(_incident(df, [i], f"Remote desktop logon from {r.source_ip}", "Remote Desktop Protocol",
                           "T1021.001 (Lateral Movement)", "Medium", "RDP logon from a public IP."))
        except ValueError:
            pass
    return out

def _entropy(s):
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values()) if s else 0.0

def _features(g):
    cmd = max(g.command_line, key=len, default="")
    return [int((g.event_id == 4625).sum()), g.target_user.nunique(), g.source_ip.nunique(), len(cmd),
            _entropy(cmd), int(g.text.str.contains(ODD, case=False).sum())]

def _train():
    """Synthetic baseline. Replace with labelled real data before reporting any metrics."""
    r = np.random.default_rng(42)
    def make(n):
        length = r.integers(0, 150, n)
        return np.column_stack([r.poisson(.3, n), r.integers(1, 4, n), r.integers(1, 3, n), length,
                                np.where(length > 0, r.uniform(2.5, 4.8, n), 0), np.zeros(n)])
    normal, bad = make(800), make(800)
    bad[:200, 0] = r.integers(5, 60, 200)
    bad[200:400, 1:3] = r.integers(6, 30, (200, 2))
    bad[400:600, 3] = r.integers(300, 3000, 200); bad[400:600, 4] = r.uniform(5, 6, 200)
    bad[600:, 5] = r.integers(1, 10, 200)
    rf = RandomForestClassifier(n_estimators=80, random_state=42).fit(np.vstack([normal, bad]), [0] * 800 + [1] * 800)
    return rf, IsolationForest(random_state=42, contamination=.01).fit(normal)

def model_hits(df, covered):
    """Classifier trained on Sysmon events, so it only scores the Sysmon channel."""
    part = df[df.channel.str.contains("Sysmon", case=False) & ~df.index.isin(covered)]
    if part.empty: return []
    bundle = load_model()
    probs = bundle["pipe"].predict_proba(event_text(part))
    labels = pd.Series(bundle["pipe"].classes_[probs.argmax(1)], index=part.index)
    labels = labels[(labels != "normal") & (probs.max(1) >= .7)]
    out = []
    for tid, g in labels.groupby(labels):
        name, tactic = bundle["names"].get(tid, (tid, ""))
        out.append(_incident(df, g.index, f"{name} activity", name, f"{tid} ({tactic})", "Medium",
                   f"{len(g)} event(s) resemble activity tagged {tid} in the training data. Review before confirming.", "ML model"))
    return out

def analyze(df):
    found = rules(df)
    found += model_hits(df, {i for x in found for i in x["rows"]})
    covered = {i for x in found for i in x["rows"]}
    rf, iso = _train()
    window = df.timestamp.dt.floor("5min").astype(str)
    entity = df.source_ip.where(~df.source_ip.isin(["", "-", "127.0.0.1"]), df.target_user)
    for _, g in df.groupby([window, entity]):
        if covered & set(g.index): continue
        f = _features(g)
        # Gate: a model alone is not enough, there must also be a concrete unusual signal
        reasons = [t for c, t in [(f[0] >= 3, "several failed logins"), (f[1] > 3, "many users"), (f[2] > 3, "many IPs"),
                                  (f[3] > 300, "very long command line"), (f[5] > 0, "suspicious keywords")] if c]
        if reasons and (rf.predict_proba([f])[0][1] > .7 or iso.predict([f])[0] == -1):
            found.append(_incident(df, g.index, "Suspicious Activity (Unknown)", "Unknown Activity",
                         "Not found in MITRE ATT&CK framework", "Medium", "Unusual: " + ", ".join(reasons) + ".", "ML / anomaly"))
    return sorted(found, key=lambda x: (x["timestamp"] is pd.NaT, str(x["timestamp"])), reverse=True)
