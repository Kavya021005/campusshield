"""
data_gen.py - generates the synthetic datasets used by CampusShield.

Run once:  python data_gen.py
Creates:   data/security_events.csv   (security events, ~6000 rows)
           data/awareness_scores.csv  (phishing-awareness results per department)

The data is synthetic because real campus security logs are private.
A few realistic patterns are injected on purpose so the dashboard
(and the anomaly model) have something meaningful to find.
"""
import numpy as np
import pandas as pd

SEED = 42
N_EVENTS = 6000
START = pd.Timestamp("2026-08-01")
END = pd.Timestamp("2026-11-17")

DEPARTMENTS = ["MCA", "MBA", "BCA", "BBA", "Law", "Engineering", "Library", "Admin Office"]
ATTACK_TYPES = ["Phishing", "Brute force", "Malware", "Unauthorised access"]


def random_internal_ip(rng):
    return f"10.{rng.integers(0, 8)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"


def random_external_ip(rng):
    return f"{rng.integers(40, 220)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"


def generate_events(rng):
    n_days = (END - START).days
    # more events on weekdays
    day_offsets = rng.integers(0, n_days, N_EVENTS)
    # login hours: busy 9-18, quiet at night
    hour_probs = np.array([1, 1, 1, 1, 1, 2, 3, 5, 8, 10, 10, 9, 8, 9, 10, 10, 9, 7, 5, 4, 3, 2, 1, 1], dtype=float)
    hour_probs /= hour_probs.sum()
    hours = rng.choice(24, N_EVENTS, p=hour_probs)
    minutes = rng.integers(0, 60, N_EVENTS)
    seconds = rng.integers(0, 60, N_EVENTS)

    ts = (START + pd.to_timedelta(day_offsets, unit="D")
          + pd.to_timedelta(hours, unit="h")
          + pd.to_timedelta(minutes, unit="m")
          + pd.to_timedelta(seconds, unit="s"))

    df = pd.DataFrame({
        "timestamp": ts,
        "department": rng.choice(DEPARTMENTS, N_EVENTS, p=[.18, .14, .16, .12, .08, .14, .10, .08]),
        "user_type": rng.choice(["Student", "Faculty", "Staff"], N_EVENTS, p=[.75, .15, .10]),
        "attack_type": rng.choice(ATTACK_TYPES, N_EVENTS, p=[.40, .30, .15, .15]),
        "severity": rng.choice(["Low", "Medium", "High", "Critical"], N_EVENTS, p=[.50, .30, .15, .05]),
    })

    df["login_attempts"] = rng.integers(3, 15, N_EVENTS)
    df["failed_logins"] = np.minimum(rng.poisson(0.9, N_EVENTS), df["login_attempts"])
    df["source_ip"] = [random_internal_ip(rng) for _ in range(N_EVENTS)]

    # ---- injected pattern 1: phishing campaign (20 Aug, one week) ----
    mask = (df.timestamp >= "2026-08-20") & (df.timestamp < "2026-08-27")
    boost = df[mask].sample(frac=0.5, random_state=1).index
    df.loc[boost, "attack_type"] = "Phishing"

    # ---- injected pattern 2: exam-week login spike (12-18 Oct) ----
    mask = (df.timestamp >= "2026-10-12") & (df.timestamp < "2026-10-19")
    spike = df[mask].index
    df.loc[spike, "login_attempts"] += rng.integers(5, 12, len(spike))
    df.loc[spike, "failed_logins"] += rng.integers(1, 4, len(spike))

    # ---- injected pattern 3: brute-force bursts at night from a few attacker IPs ----
    attacker_ips = [random_external_ip(rng) for _ in range(5)]
    burst_rows = []
    for ip in attacker_ips:
        day = START + pd.Timedelta(days=int(rng.integers(5, n_days - 2)))
        for k in range(int(rng.integers(25, 45))):
            burst_rows.append({
                "timestamp": day + pd.Timedelta(hours=int(rng.integers(1, 4)),
                                                minutes=int(rng.integers(0, 60)),
                                                seconds=int(rng.integers(0, 60))),
                "department": rng.choice(DEPARTMENTS),
                "user_type": "Student",
                "attack_type": "Brute force",
                "severity": rng.choice(["High", "Critical"], p=[.6, .4]),
                "login_attempts": int(rng.integers(12, 30)),
                "failed_logins": int(rng.integers(10, 28)),
                "source_ip": ip,
            })
    df = pd.concat([df, pd.DataFrame(burst_rows)], ignore_index=True)

    # make failed_logins consistent
    df["failed_logins"] = np.minimum(df["failed_logins"], df["login_attempts"])

    # incident handling
    df["status"] = rng.choice(["Detected", "Triaged", "Investigating", "Resolved"], len(df), p=[.10, .15, .15, .60])
    df["is_false_positive"] = rng.random(len(df)) < 0.12
    sev_scale = df["severity"].map({"Low": 20, "Medium": 40, "High": 70, "Critical": 110})
    df["resolution_minutes"] = (rng.gamma(2.0, 1.0, len(df)) * sev_scale).round(1)
    df.loc[df.status != "Resolved", "resolution_minutes"] = np.nan

    df = df.sort_values("timestamp").reset_index(drop=True)
    df.insert(0, "event_id", range(1, len(df) + 1))
    df["login_hour"] = df["timestamp"].dt.hour
    return df


def generate_awareness(rng):
    rows = []
    for dept in DEPARTMENTS:
        tested = int(rng.integers(40, 120))
        rows.append({
            "department": dept,
            "users_tested": tested,
            "avg_quiz_score": round(float(rng.normal(68, 9)), 1),
            "phish_click_rate": round(float(rng.uniform(8, 32)), 1),
        })
    return pd.DataFrame(rows)


if __name__ == "__main__":
    rng = np.random.default_rng(SEED)
    events = generate_events(rng)
    events.to_csv("data/security_events.csv", index=False)
    generate_awareness(rng).to_csv("data/awareness_scores.csv", index=False)
    print(f"Saved {len(events)} events to data/security_events.csv")
    print("Saved data/awareness_scores.csv")
