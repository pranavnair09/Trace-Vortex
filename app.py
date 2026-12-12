import pandas as pd
import plotly.express as px
import streamlit as st
from core import load, analyze
from ui import header

SEV = {"High": "#E5484D", "Medium": "#F5D90A", "Low": "#30A46C", "Informational": "#7CC8FF"}
ACCENT = "#FFA828"
st.set_page_config(page_title="TraceVortex", page_icon=":material/shield:", layout="wide")
st.markdown(f"<style>[data-testid='stMetricValue'],[data-testid='stIconMaterial']{{color:{ACCENT}}}</style>", unsafe_allow_html=True)

@st.cache_data(show_spinner="Analyzing logs")
def run(name, data):
    df = load(name, data)
    return df, analyze(df)

def chart(fig):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", height=320)
    st.plotly_chart(fig, use_container_width=True)

def when(t):
    return "No time" if pd.isna(t) else t.strftime("%d/%m/%y %H:%M:%S UTC")

def severity_bar(items):
    st.write("Open incidents by severity")
    counts = {s: sum(i["severity"] == s for i in items) for s in SEV}
    total = sum(counts.values()) or 1
    bar = "".join(f"<div style='width:{n / total * 100}%;background:{SEV[s]}'></div>" for s, n in counts.items())
    key = "".join(f"<span style='margin-right:24px'><b style='color:{SEV[s]}'>■</b> {s} ({n})</span>" for s, n in counts.items())
    st.markdown(f"<div style='display:flex;height:8px;gap:3px;background:#26262E'>{bar}</div><p>{key}</p>", unsafe_allow_html=True)

def dashboard():
    st.subheader("Dashboard")
    levels = {i["severity"] for i in incidents}
    if "High" in levels: st.error("Device health: Critical")
    elif levels & {"Medium", "Low"}: st.warning("Device health: At risk")
    else: st.success("Device health: Healthy. Nothing suspicious was found in the supplied logs.")
    a, b, c, d = st.columns(4)
    a.metric("Events", len(df)); b.metric("Incidents", len(incidents))
    c.metric("Failed logins", int((df.event_id == 4625).sum())); d.metric("Successful logins", int((df.event_id == 4624).sum()))
    severity_bar(incidents)
    left, right = st.columns(2)
    with left:
        top = df.event_id.astype(str).value_counts().head(10).reset_index()
        chart(px.bar(top, x="event_id", y="count", title="Top event IDs (0 = text line)", color_discrete_sequence=[ACCENT]))
    with right:
        logins = df[df.event_id.isin([4624, 4625])].event_id.map({4624: "Success", 4625: "Failed"}).value_counts().reset_index()
        if len(logins): chart(px.pie(logins, names="event_id", values="count", title="Logins", hole=.6,
                                     color="event_id", color_discrete_map={"Success": SEV["Low"], "Failed": SEV["High"]}))
    timed = df.dropna(subset=["timestamp"])
    if len(timed):
        line = timed.set_index("timestamp").resample("1h").size().reset_index(name="events")
        chart(px.area(line, x="timestamp", y="events", title="Activity over time", color_discrete_sequence=[ACCENT]))
    if incidents:
        st.subheader("Risks found")
        for i in [x for s in SEV for x in incidents if x["severity"] == s][:5]:
            st.write(f"**{i['severity']}**: {i['title']}")

def log_analyzer():
    st.subheader("Incidents")
    state = st.session_state.setdefault(file_key, {})
    for n, i in enumerate(incidents):
        i["id"], i["status"] = n, state.get(n, "New")
    opened = [i for i in incidents if i["status"] != "Closed"]
    a, b, c, d = st.columns([1, 1, 1, 4])
    a.metric("Open incidents", len(opened)); b.metric("New incidents", sum(i["status"] == "New" for i in opened))
    c.metric("Active incidents", sum(i["status"] == "Active" for i in opened))
    with d: severity_bar(opened)
    tab1, tab2 = st.tabs(["Incidents", "All events"])
    with tab1:
        x, y, z = st.columns([3, 2, 2])
        q = x.text_input("Search by title or attack name").lower()
        sev = y.multiselect("Severity", list(SEV), placeholder="All")
        status = z.multiselect("Status", ["New", "Active", "Closed"], default=["New", "Active"])
        shown = [i for i in incidents if q in (i["title"] + i["attack"]).lower()
                 and (not sev or i["severity"] in sev) and i["status"] in status]
        table, detail = st.columns([3, 2])
        if not shown:
            table.info("No incidents match. Check the filters or upload another log.")
            return
        picked_key = f"pick{file_key}"
        widths = [1, 4, 2.4, 2.6]
        pages = (len(shown) - 1) // 50 + 1
        number = table.number_input(f"Page (of {pages})", 1, pages) if pages > 1 else 1
        for col, name in zip(table.columns(widths), ["Status", "Title", "Timestamp", "Attack name"]):
            col.caption(name)
        with table.container(height=520):
            for i in shown[(number - 1) * 50:number * 50]:
                chosen = st.session_state.get(picked_key) == i["id"]
                with st.container(key=f"row{i['id']}"):
                    cells = [i["status"], i["title"], when(i["timestamp"]), i["attack"]]
                    for n, (col, text) in enumerate(zip(st.columns(widths, gap="xxsmall"), cells)):
                        col.button(text, key=f"c{file_key}{i['id']}-{n}", width="stretch",
                                   type="primary" if chosen else "tertiary",
                                   on_click=st.session_state.__setitem__, args=(picked_key, i["id"]))
        with detail.container(height=580, border=True):
            i = next((x for x in shown if x["id"] == st.session_state.get(picked_key)), None)
            if i is None:
                st.write("Click an incident to see what happened.")
            else:
                show_incident(i, state)
    with tab2:
        view = df.drop(columns="text")
        left, right = st.columns([3, 2])
        with left:
            cells = st.dataframe(view, hide_index=True, height=560, on_select="rerun", selection_mode="single-cell").selection.cells
        with right.container(height=560, border=True):
            if cells and cells[0][0] < len(view):
                st.json({k: str(v) for k, v in view.iloc[cells[0][0]].items() if str(v)})
            else:
                st.write("Click any event to see its details.")

def show_incident(i, state):
    st.subheader(i["title"])
    choices = ["New", "Active", "Closed"]
    new = st.selectbox("Status", choices, choices.index(i["status"]), key=f"s{file_key}{i['id']}")
    if new != i["status"]:
        state[i["id"]] = new
        st.rerun()
    st.markdown(f"Severity: <b style='color:{SEV[i['severity']]}'>{i['severity']}</b>", unsafe_allow_html=True)
    st.write("**What happened:** " + i["why"])
    ev = df.loc[i["rows"]]
    st.text(f"MITRE: {i['mitre']}\nDetected by: {i['source']}\nUser: {i['user']}\nIP: {i['ip']}\nHost: {i['host']}\n"
            f"First seen: {when(ev.timestamp.min())}\nLast seen: {when(ev.timestamp.max())}\nEvents: {len(ev)}")
    st.dataframe(ev.drop(columns="text"), hide_index=True)

page = st.navigation([st.Page(dashboard, title="Dashboard", icon=":material/dashboard:"),
                      st.Page(log_analyzer, title="Log Analyzer", icon=":material/search:")])
header()
up = st.sidebar.file_uploader("Upload a log file", type=["txt", "csv"])
if not up:
    st.info("Upload a TXT or CSV log from the sidebar to start.")
    st.stop()
try:
    df, incidents = run(up.name, up.getvalue())
except Exception as error:
    st.error(f"Could not analyze this file. {error}")
    st.stop()
file_key = f"{up.name}-{up.size}"
page.run()
