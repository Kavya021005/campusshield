"""
CampusShield - Cyber Threat Monitoring Dashboard for CHRIST University


app.py     -> page layout, sidebar filters, KPI cards, widgets
charts.py  -> all the Matplotlib charts
"""
from datetime import timedelta

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st

import charts

st.set_page_config(page_title="CampusShield", page_icon="🛡️", layout="wide")

SEVERITIES = ["Low", "Medium", "High", "Critical"]


# ------------------------------------------------------------ load data
@st.cache_data  # read the CSV only once, not on every click
def load_data():
    data = pd.read_csv("data/security_events.csv", parse_dates=["timestamp"])
    data["date"] = data["timestamp"].dt.date
    return data


df = load_data()


# ------------------------------------------------------------- sidebar
st.sidebar.header("Filters")

first_day, last_day = df["date"].min(), df["date"].max()
date_range = st.sidebar.date_input(
    "Date range", value=(last_day - timedelta(days=59), last_day),
    min_value=first_day, max_value=last_day)
if len(date_range) != 2:           # user has picked only the first date so far
    st.info("Pick both a start and an end date in the sidebar.")
    st.stop()
start, end = date_range

all_departments = sorted(df["department"].unique())
all_attacks = sorted(df["attack_type"].unique())
departments = st.sidebar.multiselect("Department", all_departments, default=all_departments)
attacks = st.sidebar.multiselect("Attack type", all_attacks, default=all_attacks)
low, high = st.sidebar.select_slider("Severity range", options=SEVERITIES, value=("Low", "Critical"))
threshold = st.sidebar.slider("Suspicious if failed logins >=", 3, 20, 8)


def apply_filters(data, from_day, to_day):
    """Keep only the rows that match every filter in the sidebar."""
    levels = SEVERITIES[SEVERITIES.index(low): SEVERITIES.index(high) + 1]
    keep = ((data["date"] >= from_day) & (data["date"] <= to_day)
            & data["department"].isin(departments)
            & data["attack_type"].isin(attacks)
            & data["severity"].isin(levels))
    return data[keep]


current = apply_filters(df, start, end)

# the period just before the selected one (same length) - used for the "change" arrows
length = (end - start).days + 1
previous = apply_filters(df, start - timedelta(days=length), start - timedelta(days=1))

if len(current) < 10:
    st.warning("Very few events match these filters. Widen the date range or filters.")
    st.stop()

# a login is "suspicious" if it has many failed logins or happens in the early morning (0-4 am)
current = current.assign(suspicious=(current["failed_logins"] >= threshold) | (current["login_hour"] < 5))

st.sidebar.divider()
st.sidebar.caption(f"Showing {len(current):,} of {len(df):,} events")


# --------------------------------------------------------------- helpers
def show(fig):
    """Draw a Matplotlib figure on the page, then free its memory."""
    if fig is None:
        st.info("Not enough data for this chart.")
        return
    st.pyplot(fig)
    plt.close(fig)


def change(now, before):
    """Percentage change as text, e.g. '+12.5%' (None if there is nothing to compare)."""
    return None if not before else f"{(now - before) / before * 100:+.1f}%"


def failed_rate(data):
    return data["failed_logins"].sum() / data["login_attempts"].sum() * 100


# --------------------------------------------------------------- header
st.title("🛡️ CampusShield")
st.caption("Real-time cyber threat monitoring for CHRIST University")

tab_overview, tab_patterns, tab_data = st.tabs(["Overview", "Patterns", "Data"])


# =========================================================== OVERVIEW TAB
with tab_overview:
    # ---- KPI cards (row of 4 columns)
    daily_total = current.groupby("date").size().tolist()
    daily_high = current[current["severity"].isin(["High", "Critical"])].groupby("date").size().tolist()
    by_day = current.groupby("date")[["failed_logins", "login_attempts"]].sum()
    daily_rate = (by_day["failed_logins"] / by_day["login_attempts"] * 100).tolist()
    daily_time = current.groupby("date")["resolution_minutes"].mean().fillna(0).tolist()

    total, prev_total = len(current), len(previous)
    n_high = int(current["severity"].isin(["High", "Critical"]).sum())
    prev_high = int(previous["severity"].isin(["High", "Critical"]).sum())
    rate = failed_rate(current)
    prev_rate = failed_rate(previous) if len(previous) else None
    avg_time = current["resolution_minutes"].mean()
    prev_time = previous["resolution_minutes"].mean() if len(previous) else None

    k1, k2, k3, k4 = st.columns(4)
    with k1, st.container(border=True):
        st.metric("Total alerts", f"{total:,}", change(total, prev_total), delta_color="inverse",
                  chart_data=daily_total, chart_type="area")
    with k2, st.container(border=True):
        st.metric("High / critical alerts", f"{n_high:,}", change(n_high, prev_high), delta_color="inverse",
                  chart_data=daily_high, chart_type="bar")
    with k3, st.container(border=True):
        st.metric("Failed login rate", f"{rate:.1f}%",
                  f"{rate - prev_rate:+.1f} pts" if prev_rate else None, delta_color="inverse",
                  chart_data=daily_rate, chart_type="line")
    with k4, st.container(border=True):
        st.metric("Avg time to resolve", f"{avg_time:.0f} min", change(avg_time, prev_time),
                  delta_color="inverse", chart_data=daily_time, chart_type="line")

    # ---- row 1: line chart (wide) + pie chart (narrow)
    left, right = st.columns([2, 1])
    with left, st.container(border=True):
        st.markdown("**Alerts over time**")
        st.caption("Line chart: the trend. The thick line smooths out day-to-day noise.")
        window = st.slider("Smoothing (days)", 1, 14, 7)
        show(charts.line_chart(current, window))
    with right, st.container(border=True):
        st.markdown("**Attack types**")
        st.caption("Pie chart: each attack's share of all alerts.")
        show(charts.pie_chart(current))

    # ---- row 2: bar chart + stacked area chart
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.markdown("**Alerts by group**")
        st.caption("Bar chart: compares totals. The tallest bar is red.")
        group_labels = {"Department": "department", "Attack type": "attack_type", "User type": "user_type"}
        choice = st.radio("Group by", list(group_labels), horizontal=True)
        show(charts.bar_chart(current, group_labels[choice]))
    with right, st.container(border=True):
        st.markdown("**Attack mix over time**")
        st.caption("Stacked area chart: how each attack type adds up to the total.")
        show(charts.area_chart(current))

    # ---- live feed (updates by itself every 5 seconds)
    with st.container(border=True):
        st.markdown("**🟢 Live alerts**")
        st.caption("A simulated stream: new alerts arrive every 5 seconds.")

        @st.fragment(run_every="5s")   # only this block refreshes, not the whole page
        def live_feed():
            if "live" not in st.session_state:
                st.session_state.live = []
            rng = np.random.default_rng()
            for _ in range(rng.integers(1, 4)):             # 1-3 new alerts each time
                failed = int(rng.poisson(2))
                if rng.random() < 0.1:
                    failed += int(rng.integers(8, 15))      # sometimes a burst of failed logins
                st.session_state.live.insert(0, {
                    "Time": pd.Timestamp.now().strftime("%H:%M:%S"),
                    "Department": rng.choice(all_departments),
                    "Attack": rng.choice(all_attacks),
                    "Severity": rng.choice(SEVERITIES, p=[.5, .3, .15, .05]),
                    "Failed logins": failed,
                    "Status": "Suspicious" if failed >= threshold else "Normal",
                })
            st.session_state.live = st.session_state.live[:50]
            feed = pd.DataFrame(st.session_state.live)
            c1, c2 = st.columns(2)
            c1.metric("Alerts received", len(feed))
            c2.metric("Suspicious", int((feed["Status"] == "Suspicious").sum()))
            st.dataframe(feed.head(6), hide_index=True, width="stretch")

        live_feed()


# =========================================================== PATTERNS TAB
with tab_patterns:
    # ---- row 1: stem chart + heatmap
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.markdown("**Alerts by hour of day**")
        st.caption("Stem chart: one stem per hour. The red dot is the busiest hour.")
        show(charts.stem_chart(current))
    with right, st.container(border=True):
        st.markdown("**When do attacks happen?**")
        st.caption("Heatmap: darker = more alerts. Rows are weekdays, columns are hours.")
        show(charts.heatmap_chart(current))

    # ---- row 2: histogram + violin chart
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.markdown("**How long incidents take to resolve**")
        st.caption("Histogram: how the values are spread out. Most incidents are fixed quickly.")
        bins = st.slider("Number of bins", 5, 60, 25)
        show(charts.histogram_chart(current, bins))
    with right, st.container(border=True):
        st.markdown("**Resolution time by severity**")
        st.caption("Violin chart: the shape of the data for each group. Wider = more incidents.")
        show(charts.violin_chart(current))

    # ---- row 3: scatter chart + 3D chart
    left, right = st.columns(2)
    with left, st.container(border=True):
        st.markdown("**Failed logins vs login attempts**")
        st.caption("Scatter chart: each dot is one alert. Dots high above the crowd are brute-force bursts.")
        show(charts.scatter_chart(current))
    with right, st.container(border=True):
        st.markdown("**3D view**")
        st.caption("3D chart: three variables at once. Use the sliders to rotate it.")
        kind = st.radio("Type", ["3D scatter", "3D bars"], horizontal=True)
        s1, s2 = st.columns(2)
        elev = s1.slider("Tilt", 0, 90, 28)
        azim = s2.slider("Rotation", 0, 360, 300)
        show(charts.chart_3d(current, kind, elev, azim))


# ============================================================== DATA TAB
with tab_data:
    st.subheader("Event log")
    c1, c2, c3 = st.columns([2, 1, 1])
    search = c1.text_input("Search by department, attack type or IP address")
    only_suspicious = c2.toggle("Suspicious events only")
    c3.metric("Suspicious events", f"{int(current['suspicious'].sum()):,}")

    table = current
    if search:
        text = table[["department", "attack_type", "source_ip"]].astype(str).agg(" ".join, axis=1)
        table = table[text.str.contains(search, case=False)]
    if only_suspicious:
        table = table[table["suspicious"]]

    st.dataframe(
        table[["timestamp", "department", "attack_type", "severity", "source_ip",
               "login_attempts", "failed_logins", "status", "suspicious"]],
        hide_index=True, width="stretch")
    st.download_button("Download this table (CSV)", table.to_csv(index=False).encode("utf-8"),
                       file_name="campusshield_events.csv", mime="text/csv")