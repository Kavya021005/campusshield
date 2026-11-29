# CampusShield

Real-time cyber threat monitoring dashboard for CHRIST University.
Python Programming (MCA411-2), Component 3, built with Streamlit and Matplotlib.

## What it shows
- **Overview:** 4 KPI cards (with change vs the previous period), line chart, pie chart, bar chart,
  stacked area chart and a live alerts feed
- **Patterns:** stem chart, heatmap, histogram, violin chart, scatter chart and a rotatable 3D chart
- **Data:** searchable event log, suspicious-events filter and CSV download
- **Sidebar filters:** date range, department, attack type, severity range and a suspicious-login threshold.
  Every chart and KPI updates when a filter changes.

## Charts used
| Chart | Syllabus (U4-T1) | What it answers |
|-------|------------------|-----------------|
| Line | yes | How do alerts change over time? |
| Pie | yes | Which attack types are most common? |
| Bar | yes | Which department / user group has the most alerts? |
| Stem | yes | Which hours of the day are busiest? |
| Histogram | yes | How are resolution times spread out? |
| Violin | yes | How does resolution time differ by severity? |
| Scatter | yes | Do many failed logins go with many attempts? |
| 3D scatter / 3D bars | yes | Three variables at once |
| Stacked area | extra | How does each attack type add up to the total? |
| Heatmap | extra | Which weekday and hour have the most attacks? |

## Streamlit features (U4-T2)
Markdown, title/caption, metric, dataframe, info/warning messages, sidebar, columns, tabs,
containers, input widgets (date_input, multiselect, select_slider, slider, radio, toggle, text_input),
download_button, caching (`st.cache_data`) and a self-refreshing fragment (`st.fragment`).

## Dataset
`data/security_events.csv` is synthetic, made with `data_gen.py` (real security logs are private).
Columns: timestamp, department, user_type, attack_type, severity, login_attempts, failed_logins,
source_ip, status, resolution_minutes, is_false_positive, login_hour.

## Run
```bash
pip install -r requirements.txt
python -m streamlit run app.py
```

## Files
```
app.py          page layout, sidebar filters, KPI cards, widgets
charts.py       all Matplotlib charts (one function per chart)
data/           security_events.csv
data_gen.py     creates the dataset
```

## Deployment
Deployed on Streamlit Community Cloud: <add your app link here>