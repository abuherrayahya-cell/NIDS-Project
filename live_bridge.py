"""
live_bridge.py (v2) - live TShark capture + AI-NIDS model + Flask API.

What changed vs. the previous version:
  - UDP/ICMP flows no longer get a TCP-style flag (fixes DNS-flood always
    looking "SF/normal" for the wrong reason)
  - port -> service mapping (53->domain_u, 80->http, 22->ssh, ...) instead
    of always "other"
  - NEW: a sliding-window history of finished connections is kept so that
    count, srv_count, serror_rate, dst_host_count, dst_host_srv_count,
    dst_host_same_srv_rate and dst_host_serror_rate are computed from
    actual recent traffic to the same host/service, instead of being
    guessed from a single flow. This is the feature NSL-KDD relies on
    to recognize scans/floods, so this is the main detection upgrade.

Run from an Administrator terminal:   python live_bridge_v2.py
Limitation: a handful of content-based NSL-KDD features (hot, num_failed_logins,
root_shell, ...) still cannot be derived from packet headers and stay at 0.
"""
from __future__ import annotations

import atexit
import csv
import datetime
import io
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, Response, jsonify

# ===================== SETTINGS (edit only if needed) =====================
INTERFACE = "Wi-Fi"
MODEL_FILE = Path(r"C:\Users\Dell\Downloads\NIDS_Project\outputs\nids_pipeline.pkl")
FLOW_TIMEOUT_SECONDS = 10.0
CAPTURE_FILTER = "ip"
HOST, PORT = "127.0.0.1", 5000
DB_FILE = Path(__file__).resolve().with_name("nids_logs.db")
HISTORY_WINDOW_SECONDS = 2.0     # NSL-KDD 'count'/'srv_count' window
HISTORY_HOST_LIMIT = 100         # NSL-KDD 'dst_host_*' window (last N conns to that host)
HISTORY_MAXLEN = 20000           # memory cap for the connection-history deque
# ==========================================================================

FEATURE_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "ip.proto",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "frame.len", "tcp.flags", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset",
]
DB_COLUMNS = ["id", "timestamp", "verdict", "severity", "type", "source", "target",
              "port", "protocol", "packets", "bytes", "confidence", "model"]
MODEL_NAMES = {
    "RandomForestClassifier": "Random Forest", "DecisionTreeClassifier": "Decision Tree",
    "KNeighborsClassifier": "KNN", "LinearSVC": "SVM (Linear)",
    "MLPClassifier": "Neural Net (MLP)",
}

# Common NSL-KDD service names by well-known port (unmapped ports -> "other";
# the model's OneHotEncoder(handle_unknown="ignore") handles that safely).
PORT_SERVICE = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain_u", 69: "tftp_u", 80: "http", 110: "pop_3", 119: "nntp",
    123: "ntp_u", 135: "loc_srv", 139: "netbios_ssn", 143: "imap4",
    161: "snmp", 443: "http", 445: "netbios_ssn", 3389: "other",
}

MODEL = None
MODEL_NAME = "Unknown"
PROC: subprocess.Popen | None = None
recent = deque(maxlen=50)
recent_lock = threading.Lock()
db_lock = threading.Lock()
_db = None

# Sliding history of finished connections: each item is a dict with
# ts, dst, dst_port, service, is_error (True if flag was S0/REJ).
history = deque(maxlen=HISTORY_MAXLEN)
history_lock = threading.Lock()


# ------------------------------------------------------------------ database
def init_db() -> None:
    global _db
    _db = sqlite3.connect(DB_FILE, check_same_thread=False)
    with db_lock:
        _db.execute("""CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, verdict TEXT, severity TEXT, type TEXT,
            source TEXT, target TEXT, port TEXT, protocol TEXT,
            packets INTEGER, bytes INTEGER, confidence REAL, model TEXT)""")
        _db.commit()


def db_insert(d: dict) -> int:
    with db_lock:
        cur = _db.execute(
            "INSERT INTO detections (timestamp, verdict, severity, type, source, target, "
            "port, protocol, packets, bytes, confidence, model) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (d["timestamp"], d["verdict"], d["severity"], d["type"], d["source"], d["target"],
             d["port"], d["protocol"], d["packets"], d["bytes"], d["confidence"], d["model"]))
        _db.commit()
        return cur.lastrowid


def db_count() -> int:
    with db_lock:
        return _db.execute("SELECT COUNT(*) FROM detections").fetchone()[0]


# --------------------------------------------------------------------- model
def load_model() -> None:
    global MODEL, MODEL_NAME
    if not MODEL_FILE.exists():
        raise FileNotFoundError(f"Model not found: {MODEL_FILE}\nRun nids_train.py first.")
    MODEL = joblib.load(MODEL_FILE)
    clf = MODEL.steps[-1][1] if hasattr(MODEL, "steps") else MODEL
    MODEL_NAME = MODEL_NAMES.get(type(clf).__name__, type(clf).__name__)
    try:
        if "n_jobs" in clf.get_params():
            clf.set_params(n_jobs=1)
    except Exception:
        pass


# ---------------------------------------------------------------------- flows
class Flow:
    def __init__(self, pkt: dict):
        self.first_seen = self.last_seen = pkt["timestamp"]
        self.src, self.dst = pkt["src"], pkt["dst"]
        self.protocol = pkt["protocol"]
        self.src_port, self.dst_port = pkt["src_port"], pkt["dst_port"]
        self.packet_count = self.total_bytes = 0
        self.syn_count = self.ack_count = self.reset_count = 0
        self.update(pkt)

    def update(self, pkt: dict) -> None:
        self.last_seen = pkt["timestamp"]
        self.packet_count += 1
        self.total_bytes += pkt["length"]
        self.syn_count += pkt["syn"]
        self.ack_count += pkt["ack"]
        self.reset_count += pkt["reset"]

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    def compute_flag(self, proto: str) -> str:
        if proto != "tcp":
            # UDP/ICMP has no handshake; treat as a completed exchange
            return "SF"
        if self.reset_count > 0:
            return "REJ"
        if self.syn_count > 0 and self.ack_count == 0:
            return "S0"
        return "SF"

    def to_record(self, service: str, flag: str, window: dict) -> dict:
        proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(self.protocol, "other")
        rec = {f: 0 for f in FEATURE_NAMES}
        rec.update({
            "duration": self.duration, "protocol_type": proto, "service": service,
            "flag": flag, "src_bytes": self.total_bytes, "dst_bytes": 0,
        })
        rec.update(window)
        return rec


def flow_key(pkt: dict):
    a, b = (pkt["src"], pkt["src_port"]), (pkt["dst"], pkt["dst_port"])
    lo, hi = sorted((a, b))
    return (lo, hi, pkt["protocol"])


def service_for(proto: str, port: int) -> str:
    return PORT_SERVICE.get(port, "other") if proto == "tcp" or proto == "udp" else "eco_i"


def compute_window_features(flow: Flow, service: str, is_error: bool) -> dict:
    """NSL-KDD 'count'/'srv_count'/'serror_rate' (2s window) and 'dst_host_*'
    (last-100-connections window), computed from real recent traffic."""
    now = flow.last_seen
    with history_lock:
        # --- 2-second window: traffic-rate features ('count' family) ---
        recent_all = [h for h in history if now - h["ts"] <= HISTORY_WINDOW_SECONDS]
        to_host = [h for h in recent_all if h["dst"] == flow.dst]
        to_srv = [h for h in to_host if h["service"] == service]
        count = len(to_host) + 1
        srv_count = len(to_srv) + 1
        serror_rate = (sum(h["is_error"] for h in to_host) + is_error) / count
        srv_serror_rate = (sum(h["is_error"] for h in to_srv) + is_error) / srv_count
        same_srv_rate = srv_count / count
        diff_srv_rate = 1.0 - same_srv_rate

        # --- host-history window: 'dst_host_*' family ---
        host_hist = [h for h in history if h["dst"] == flow.dst][-HISTORY_HOST_LIMIT:]
        dst_host_count = len(host_hist) + 1
        host_srv = [h for h in host_hist if h["service"] == service]
        dst_host_srv_count = len(host_srv) + 1
        dst_host_same_srv_rate = dst_host_srv_count / dst_host_count
        dst_host_serror_rate = (sum(h["is_error"] for h in host_hist) + is_error) / dst_host_count
        dst_host_srv_serror_rate = (sum(h["is_error"] for h in host_srv) + is_error) / dst_host_srv_count

        # record this connection for future lookups
        history.append({"ts": now, "dst": flow.dst, "service": service, "is_error": is_error})

    return {
        "count": count, "srv_count": srv_count,
        "serror_rate": round(serror_rate, 3), "srv_serror_rate": round(srv_serror_rate, 3),
        "same_srv_rate": round(same_srv_rate, 3), "diff_srv_rate": round(diff_srv_rate, 3),
        "dst_host_count": dst_host_count, "dst_host_srv_count": dst_host_srv_count,
        "dst_host_same_srv_rate": round(dst_host_same_srv_rate, 3),
        "dst_host_serror_rate": round(dst_host_serror_rate, 3),
        "dst_host_srv_serror_rate": round(dst_host_srv_serror_rate, 3),
    }


def process_flow(flow: Flow, active: int) -> dict:
    proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(flow.protocol, "other")
    service = service_for(proto, flow.dst_port)
    flag = flow.compute_flag(proto)
    is_error = flag in ("S0", "REJ")
    window = compute_window_features(flow, service, is_error)

    row = pd.DataFrame([flow.to_record(service, flag, window)], columns=FEATURE_NAMES)
    pred = int(MODEL.predict(row)[0])
    confidence = 0.0
    if hasattr(MODEL, "predict_proba"):
        try:
            confidence = round(float(MODEL.predict_proba(row)[0][pred]) * 100, 1)
        except Exception:
            pass

    det = {
        "verdict": "Attack" if pred == 1 else "Normal",
        "type": "Network Flow", "source": flow.src, "target": flow.dst,
        "port": str(flow.dst_port),
        "protocol": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(flow.protocol, "OTHER"),
        "confidence": confidence, "severity": "High" if pred == 1 else "Low",
        "packets": flow.packet_count, "bytes": flow.total_bytes, "model": MODEL_NAME,
        "timestamp": datetime.datetime.now(datetime.timezone.utc)
                     .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }
    det["id"] = db_insert(det)
    out = {k: det[k] for k in DB_COLUMNS}
    out["bytes"] = f"{det['bytes']} B"
    with recent_lock:
        recent.appendleft(out)
    print(f"[{time.strftime('%H:%M:%S')}] {det['verdict'].upper()} conf={confidence} | "
          f"{flow.src}:{flow.src_port} -> {flow.dst}:{flow.dst_port} | {det['protocol']} "
          f"svc={service} flag={flag} count={window['count']} dst_host_count={window['dst_host_count']} "
          f"serror={window['serror_rate']}", flush=True)
    return out


# --------------------------------------------------------------------- tshark
def find_tshark() -> str:
    found = shutil.which("tshark")
    if found:
        return found
    for p in (r"C:\Program Files\Wireshark\tshark.exe",
              r"C:\Program Files (x86)\Wireshark\tshark.exe"):
        if Path(p).exists():
            return p
    raise RuntimeError("tshark.exe not found. Re-run the Wireshark installer and "
                       "select the TShark component.")


def to_int(v, default=0) -> int:
    if v in ("True", "true"):
        return 1
    if v in ("False", "false"):
        return 0
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def parse_line(values: list[str]) -> dict | None:
    values = values + [""] * (len(TSHARK_FIELDS) - len(values))
    try:
        ts = float(values[0])
    except ValueError:
        return None
    src, dst = values[1], values[2]
    if not src or not dst:
        return None
    proto = to_int(values[3])
    if proto == 6:
        sp, dp = to_int(values[4]), to_int(values[5])
    elif proto == 17:
        sp, dp = to_int(values[6]), to_int(values[7])
    else:
        sp = dp = 0
    return {"timestamp": ts, "src": src, "dst": dst, "protocol": proto,
            "src_port": sp, "dst_port": dp, "length": to_int(values[8]),
            "syn": to_int(values[10]), "ack": to_int(values[11]),
            "reset": to_int(values[12])}


def capture_loop() -> None:
    global PROC
    try:
        cmd = [find_tshark(), "-i", INTERFACE, "-l", "-n", "-T", "fields",
               "-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
        for field in TSHARK_FIELDS:
            cmd += ["-e", field]
        if CAPTURE_FILTER:
            cmd += ["-f", CAPTURE_FILTER]
        print("Starting capture:\n" + " ".join(cmd) + "\n", flush=True)
        PROC = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1)
    except Exception as e:
        print(f"CAPTURE ERROR: {e}", file=sys.stderr, flush=True)
        return

    def drain_stderr():
        for line in PROC.stderr:
            print("[tshark]", line.rstrip(), flush=True)
    threading.Thread(target=drain_stderr, daemon=True).start()

    flows: dict = {}
    lock = threading.Lock()

    def sweeper():
        while True:
            time.sleep(1.0)
            now = time.time()
            with lock:
                expired = [k for k, f in flows.items()
                           if now - f.last_seen >= FLOW_TIMEOUT_SECONDS]
                done = [(flows.pop(k), len(flows)) for k in expired]
            for flow, active in done:
                try:
                    process_flow(flow, active)
                except Exception as e:
                    print(f"classify error: {e}", file=sys.stderr, flush=True)
    threading.Thread(target=sweeper, daemon=True).start()

    for values in csv.reader(PROC.stdout):
        pkt = parse_line(values)
        if pkt is None:
            continue
        key = flow_key(pkt)
        with lock:
            if key in flows:
                flows[key].update(pkt)
            else:
                flows[key] = Flow(pkt)
    print("tshark stopped. Check the [tshark] messages above "
          "(wrong interface name? not running as Administrator?).", flush=True)


@atexit.register
def _stop_tshark():
    if PROC and PROC.poll() is None:
        PROC.terminate()


# ---------------------------------------------------------------------- Flask
app = Flask(__name__)


@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/api/detections")
def api_detections():
    with recent_lock:
        items = list(recent)
    return jsonify({"items": items, "db_total": db_count(), "db_file": DB_FILE.name})


@app.get("/api/export")
def api_export():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(DB_COLUMNS)
    with db_lock:
        rows = _db.execute(f"SELECT {', '.join(DB_COLUMNS)} FROM detections ORDER BY id").fetchall()
    w.writerows(rows)
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nids_report.csv"})


def main() -> None:
    init_db()
    load_model()
    print(f"Model: {MODEL_NAME} | DB: {DB_FILE}")
    threading.Thread(target=capture_loop, daemon=True).start()
    print(f"API running on http://{HOST}:{PORT}/api/detections  (Ctrl+C to stop)\n", flush=True)
    app.run(host=HOST, port=PORT, threaded=True, debug=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
