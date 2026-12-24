"""
Extras used by live_bridge_v5.py:
  * explain(): which groups of features pushed the model towards "Attack"
  * Replay: feeds real KDDTest+ records to the same model (presentation mode,
    nothing is written to the detections database)
"""
import random
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
CATEGORICAL = ["protocol_type", "service", "flag"]

# (features that describe the same behaviour, sentence builder)
GROUPS = [
    (["count", "srv_count"],
     lambda r: f"Burst of connections: {int(r['count'])} to the same host within 2 seconds"),
    (["serror_rate", "srv_serror_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate"],
     lambda r: "Many connections were never completed (SYN errors: "
               f"{max(r['serror_rate'], r['dst_host_serror_rate']):.0%})"),
    (["rerror_rate", "srv_rerror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate"],
     lambda r: "Many connections were rejected "
               f"({max(r['rerror_rate'], r['dst_host_rerror_rate']):.0%})"),
    (["same_srv_rate", "diff_srv_rate", "dst_host_same_srv_rate", "dst_host_diff_srv_rate"],
     lambda r: f"Unusual mix of services (same-service share: {r['same_srv_rate']:.0%})"),
    (["dst_host_count", "dst_host_srv_count", "dst_host_same_src_port_rate",
      "dst_host_srv_diff_host_rate", "srv_diff_host_rate"],
     lambda r: "Unusual recent history of connections to this target"),
    (["flag"], lambda r: f"Abnormal connection state (flag {r['flag']})"),
    (["service", "protocol_type"],
     lambda r: f"Service / protocol often seen in attacks ({r['service']} over {r['protocol_type']})"),
    (["src_bytes", "dst_bytes"],
     lambda r: f"Unusual data volume (sent {int(r['src_bytes'])} B, received {int(r['dst_bytes'])} B)"),
    (["duration"], lambda r: f"Unusual connection duration ({r['duration']:.0f} s)"),
    (["logged_in", "num_failed_logins", "is_guest_login", "hot", "num_compromised", "root_shell"],
     lambda r: "Login / session behaviour looks suspicious"),
]

_cache = {}


def _load(name, columns):
    if name not in _cache:
        _cache[name] = pd.read_csv(HERE / name, header=None, names=columns + ["label", "difficulty"])
    return _cache[name]


def _typical_normal(columns):
    """Median (numbers) / most common value (text) of NORMAL training traffic."""
    if "typical" not in _cache:
        train = _load("KDDTrain+.txt", columns)
        normal = train[train["label"] == "normal"]
        _cache["typical"] = {c: (normal[c].mode()[0] if c in CATEGORICAL else normal[c].median())
                             for c in columns}
    return _cache["typical"]


def explain(model, record, columns, top=3):
    """Replace one group at a time with typical normal values and see how much
    the attack probability drops. Bigger drop = that group mattered more."""
    try:
        typical = _typical_normal(columns)
        variants = [dict(record)]
        for features, _ in GROUPS:
            variants.append({**record, **{f: typical[f] for f in features}})
        probs = model.predict_proba(pd.DataFrame(variants, columns=columns))[:, 1]
        drops = sorted(((probs[0] - p, i) for i, p in enumerate(probs[1:])), reverse=True)
        reasons = [{"text": GROUPS[i][1](record), "impact": round(float(d) * 100, 1)}
                   for d, i in drops[:top] if d >= 0.03]
        return reasons or [{"text": "No single factor stands out: the combination of features "
                                    "matches attack patterns", "impact": None}]
    except Exception as e:  # an explanation must never stop detection
        print(f"explain error: {e}", flush=True)
        return []


def replay(model, columns):
    """One random KDDTest+ record, classified by the loaded model."""
    test = _load("KDDTest+.txt", columns)
    row = test.iloc[random.randrange(len(test))]
    record = {c: row[c] for c in columns}
    frame = pd.DataFrame([record], columns=columns)
    pred = int(model.predict(frame)[0])
    confidence = float(model.predict_proba(frame)[0][pred]) * 100
    return {
        "verdict": "Attack" if pred else "Normal",
        "confidence": round(confidence, 1),
        "actual": str(row["label"]),
        "correct": bool(pred) == (row["label"] != "normal"),
        "protocol": str(row["protocol_type"]).upper(),
        "service": str(row["service"]),
        "flag": str(row["flag"]),
        "src_bytes": int(row["src_bytes"]),
        "dst_bytes": int(row["dst_bytes"]),
        "reasons": explain(model, record, columns) if pred else [],
    }
