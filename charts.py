"""

Every function takes the (already filtered) DataFrame and returns a Figure.
app.py decides WHERE each chart goes; this file decides HOW it is drawn.


"""
import matplotlib

matplotlib.use("Agg")  # draw to an image, no pop-up window (needed on a server)
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

INDIGO, CORAL, AMBER, TEAL, ORANGE, GREY = "#5b5bd6", "#e5484d", "#f5a524", "#12a594", "#f76808", "#b9bcc8"
ATTACK_COLORS = {"Phishing": INDIGO, "Brute force": CORAL, "Malware": AMBER, "Unauthorised access": TEAL}
SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]
SEVERITY_COLORS = {"Low": TEAL, "Medium": AMBER, "High": ORANGE, "Critical": CORAL}
WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def new_fig(width=6.5, height=3.6):
    """Create a clean figure: no top/right border and a light grid."""
    fig, ax = plt.subplots(figsize=(width, height))
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.25)
    return fig, ax


def daily_counts(df):
    """Number of alerts for every day (days with no alerts count as 0)."""
    counts = df.groupby(df["timestamp"].dt.date).size()
    counts.index = pd.to_datetime(counts.index)
    return counts.asfreq("D", fill_value=0)


# ------------------------------------------------------------- 1. LINE
def line_chart(df, window):
    daily = daily_counts(df)
    fig, ax = new_fig()
    ax.plot(daily.index, daily.values, color=GREY, linewidth=1, label="Daily alerts")
    ax.plot(daily.index, daily.rolling(window, min_periods=1).mean(), color=INDIGO,
            linewidth=2.5, label=f"{window}-day average")
    ax.set_xlabel("Date")
    ax.set_ylabel("Alerts")
    ax.legend(frameon=False)
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


# ------------------------------------------------------------- 2. PIE
def pie_chart(df):
    counts = df["attack_type"].value_counts()
    colors = [ATTACK_COLORS[name] for name in counts.index]
    fig, ax = plt.subplots(figsize=(4.5, 3.6))
    wedges, _, texts = ax.pie(counts.values, colors=colors, autopct="%1.0f%%", startangle=90,
                              pctdistance=0.75, wedgeprops=dict(width=0.5, edgecolor="white"))
    plt.setp(texts, color="white", fontweight="bold", fontsize=9)
    ax.legend(wedges, counts.index, loc="lower center", ncol=2, frameon=False, fontsize=8,
              bbox_to_anchor=(0.5, -0.12))
    fig.tight_layout()
    return fig


# ------------------------------------------------------------- 3. BAR
def bar_chart(df, column):
    counts = df[column].value_counts().head(8)
    colors = [CORAL if v == counts.max() else INDIGO for v in counts.values]
    fig, ax = new_fig()
    bars = ax.bar(counts.index.astype(str), counts.values, color=colors)
    ax.bar_label(bars, padding=3, fontsize=8)
    ax.set_ylabel("Alerts")
    plt.setp(ax.get_xticklabels(), rotation=20, ha="right")
    fig.tight_layout()
    return fig


# --------------------------------------------- 4. STACKED AREA (extra chart)
def area_chart(df):
    # rows = days, columns = attack types
    table = df.groupby([df["timestamp"].dt.date, "attack_type"]).size().unstack(fill_value=0)
    table.index = pd.to_datetime(table.index)
    table = table.asfreq("D", fill_value=0).rolling(7, min_periods=1).mean()
    fig, ax = new_fig()
    ax.stackplot(table.index, [table[c] for c in table.columns], labels=table.columns,
                 colors=[ATTACK_COLORS[c] for c in table.columns], alpha=0.9)
    ax.set_ylabel("Alerts per day (7-day average)")
    ax.set_ylim(0, table.sum(axis=1).max() * 1.4)  # leave empty space on top for the legend
    ax.legend(frameon=False, ncol=2, loc="upper left", fontsize=8)
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


# ------------------------------------------------------------- 5. STEM
def stem_chart(df):
    per_hour = df.groupby("login_hour").size().reindex(range(24), fill_value=0)
    fig, ax = new_fig()
    markerline, stemlines, baseline = ax.stem(per_hour.index, per_hour.values)
    plt.setp(stemlines, color=INDIGO, linewidth=1.5)
    plt.setp(markerline, color=INDIGO, markersize=6)
    plt.setp(baseline, color=GREY)
    peak = int(per_hour.idxmax())
    ax.plot(peak, per_hour[peak], "o", color=CORAL, markersize=10)  # highlight busiest hour
    ax.annotate(f"Peak {peak}:00", (peak, per_hour[peak]), textcoords="offset points",
                xytext=(8, 6), color=CORAL, fontweight="bold")
    ax.set_xticks(range(0, 24, 2))
    ax.set_xlabel("Hour of day")
    ax.set_ylabel("Alerts")
    fig.tight_layout()
    return fig


# ----------------------------------------------- 6. HEATMAP (extra chart)
def heatmap_chart(df):
    # rows = weekday (0-6), columns = hour (0-23)
    grid = (df.groupby([df["timestamp"].dt.dayofweek, "login_hour"]).size()
            .unstack(fill_value=0).reindex(index=range(7), columns=range(24), fill_value=0))
    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    image = ax.imshow(grid.values, cmap="YlOrRd", aspect="auto")
    ax.set_yticks(range(7))
    ax.set_yticklabels(WEEKDAYS)
    ax.set_xticks(range(0, 24, 2))
    ax.set_xlabel("Hour of day")
    fig.colorbar(image, ax=ax, label="Alerts")
    fig.tight_layout()
    return fig


# ------------------------------------------------------- 7. HISTOGRAM
def histogram_chart(df, bins):
    times = df["resolution_minutes"].dropna()  # only resolved incidents have a time
    fig, ax = new_fig()
    ax.hist(times, bins=bins, color=INDIGO, edgecolor="white")
    ax.axvline(times.mean(), color=CORAL, linestyle="--", linewidth=2, label=f"Mean {times.mean():.0f} min")
    ax.axvline(times.median(), color="#1c1f2a", linestyle=":", linewidth=2, label=f"Median {times.median():.0f} min")
    ax.set_xlabel("Minutes to resolve")
    ax.set_ylabel("Incidents")
    ax.legend(frameon=False)
    fig.tight_layout()
    return fig


# --------------------------------------------------------- 8. VIOLIN
def violin_chart(df):
    data, names = [], []
    for level in SEVERITY_ORDER:
        values = df.loc[df["severity"] == level, "resolution_minutes"].dropna()
        if len(values) >= 2:  # a violin needs at least 2 points
            data.append(values.values)
            names.append(level)
    if not data:
        return None
    fig, ax = new_fig()
    parts = ax.violinplot(data, showmedians=True, showextrema=False)
    for body, name in zip(parts["bodies"], names):
        body.set_facecolor(SEVERITY_COLORS[name])
        body.set_edgecolor("white")
        body.set_alpha(0.85)
    parts["cmedians"].set_color("#1c1f2a")
    ax.set_xticks(range(1, len(names) + 1))
    ax.set_xticklabels(names)
    ax.set_xlabel("Severity")
    ax.set_ylabel("Minutes to resolve")
    fig.tight_layout()
    return fig


# -------------------------------------------------------- 9. SCATTER
def scatter_chart(df):
    sample = df.sample(min(len(df), 1500), random_state=1)  # keep it fast
    rng = np.random.default_rng(1)
    fig, ax = new_fig()
    for level in SEVERITY_ORDER:
        part = sample[sample["severity"] == level]
        # small random shift ("jitter") so identical points do not hide each other
        ax.scatter(part["login_attempts"] + rng.normal(0, 0.15, len(part)),
                   part["failed_logins"] + rng.normal(0, 0.15, len(part)),
                   s=18, alpha=0.6, color=SEVERITY_COLORS[level], label=level, edgecolors="none")
    ax.set_xlabel("Login attempts")
    ax.set_ylabel("Failed logins")
    ax.legend(frameon=False, title="Severity", fontsize=8)
    ax.grid(alpha=0.25)
    fig.tight_layout()
    return fig


# ------------------------------------------------------------- 10. 3D
def chart_3d(df, kind, elev, azim):
    fig = plt.figure(figsize=(6.5, 4.4))
    ax = fig.add_subplot(projection="3d")
    if kind == "3D scatter":
        sample = df.sample(min(len(df), 800), random_state=1)
        for level in SEVERITY_ORDER:
            part = sample[sample["severity"] == level]
            ax.scatter(part["login_hour"], part["failed_logins"], part["login_attempts"],
                       s=12, color=SEVERITY_COLORS[level], label=level, alpha=0.8)
        ax.set_xlabel("Hour")
        ax.set_ylabel("Failed logins")
        ax.set_zlabel("Login attempts")
        ax.legend(frameon=False, fontsize=8, loc="upper right")
    else:  # "3D bars": attack type x severity
        table = (df.groupby(["attack_type", "severity"]).size().unstack(fill_value=0)
                 .reindex(columns=SEVERITY_ORDER, fill_value=0))
        xs, ys = np.meshgrid(range(len(table.index)), range(len(SEVERITY_ORDER)), indexing="ij")
        colors = [SEVERITY_COLORS[SEVERITY_ORDER[j]] for j in ys.ravel()]
        ax.bar3d(xs.ravel(), ys.ravel(), 0, 0.6, 0.6, table.values.ravel(), color=colors)
        ax.set_xticks(np.arange(len(table.index)) + 0.3)
        ax.set_xticklabels([name.split()[0] for name in table.index], fontsize=8)
        ax.set_yticks(np.arange(4) + 0.3)
        ax.set_yticklabels(SEVERITY_ORDER, fontsize=8)
        ax.set_zlabel("Alerts")
    ax.view_init(elev=elev, azim=azim)  # the sliders rotate the chart
    fig.tight_layout()
    return fig