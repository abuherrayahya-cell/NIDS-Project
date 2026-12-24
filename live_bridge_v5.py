"""
live_bridge.py (v5) - live TShark capture + AI-NIDS model + Flask API.

New in v5 (on top of v4's windowed-feature detection engine):
  - /api/history   : paginated, filterable full history from SQLite (for the
                     Hunt / Detections / Alerts pages), not just the last 50
  - /api/threats   : attacker IPs aggregated (count, last seen, avg confidence,
                     distinct targets) for the Threats page
  - /api/network   : protocol / verdict / top-port breakdown for the Network page
  - /api/sensor    : real engine status (interface, capture running/error,
                     uptime, model, DB size) for the Sensors page
  - capture_status dict is now tracked so the API can report truthfully
    whether tshark is actually running, instead of always claiming "LIVE"
  - email alert on every Attack verdict (see ALERT_EMAIL_* settings below),
    with a per-source-IP cooldown so a sustained scan/flood sends one email,
    not hundreds. Status (enabled/configured/last error) is honestly reported
    through /api/sensor for the Integrations page - same "no fake connected
    status" rule as the rest of this file.

Run from an Administrator terminal:   python live_bridge_v5.py
Limitation: a handful of content-based NSL-KDD features (hot, num_failed_logins,
root_shell, ...) still cannot be derived from packet headers and stay at 0.
"""
from __future__ import annotations

import atexit
import csv
import datetime
import io
import ipaddress
import secrets
import shutil
import smtplib
import sqlite3
import subprocess
import sys
import threading
import time
from collections import deque
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, Response, jsonify, request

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
ATTACK_CONFIDENCE_THRESHOLD = 78.0  # an "Attack" prediction below this confidence (%)
                                     # is downgraded to "Normal (low-confidence)" to cut
                                     # borderline false positives (see report: 51%-confidence
                                     # short HTTPS flow misclassified as Attack).
                                     # Raised from 65 -> 78: demands a much more confident
                                     # model vote before a flow is reported as an attack.
                                     # Trade-off: this also means a real attack whose
                                     # features happen to look only mildly abnormal to the
                                     # model will now be downgraded too, unless it also
                                     # shows a strong behavioral signal (below) - higher
                                     # precision (fewer false alarms) for somewhat lower
                                     # recall (a few more missed weak attacks).

# --- Secrets (real email address, App Password, dashboard login) -------
# These live in secrets_local.py, a file that is .gitignore'd and never
# committed - this is the only place in the project a real password ever
# sits, so "git add"ing this file (or anything else here) can never leak
# it to GitHub. First run: copy secrets_local.py.example to
# secrets_local.py and fill in your own values.
try:
    from secrets_local import (
        DASHBOARD_USERNAME, DASHBOARD_PASSWORD,
        ALERT_EMAIL_ENABLED, SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, ALERT_EMAIL_TO,
    )
except ImportError:
    print("secrets_local.py not found - copy secrets_local.py.example to "
          "secrets_local.py and fill in your own values. Using disabled "
          "placeholder defaults for now.", file=sys.stderr)
    DASHBOARD_USERNAME, DASHBOARD_PASSWORD = "admin", "change_me_now"
    ALERT_EMAIL_ENABLED = False
    SMTP_HOST, SMTP_PORT = "smtp.gmail.com", 587
    SMTP_USER = SMTP_PASSWORD = ALERT_EMAIL_TO = ""
ALERT_EMAIL_FROM = SMTP_USER
ALERT_COOLDOWN_SECONDS = 300  # max one email per source IP per this many seconds,
                               # so a sustained scan/flood sends one email, not hundreds

# --- Real firewall blocking (Actions page) ------------------------------
# Uses the built-in Windows Firewall via `netsh advfirewall` - no extra
# library needed, but this process itself must be run from an elevated
# ("Run as Administrator") terminal, or every block/unblock call fails with
# an access-denied error (reported honestly through /api/sensor and
# /api/blocklist rather than silently doing nothing). Windows-only: netsh
# does not exist on Linux/macOS, which is detected and reported too.
FIREWALL_RULE_PREFIX = "AI_NIDS_BLOCK_"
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
START_TIME = time.time()
# Honest, truthful engine status - the Sensors/Integrations pages read this
# directly instead of assuming the capture is always working.
capture_status = {"running": False, "error": None, "interface": INTERFACE, "restarts": 0}

# Sliding history of finished connections: each item is a dict with
# ts, dst, dst_port, service, is_error (True if flag was S0/REJ).
history = deque(maxlen=HISTORY_MAXLEN)
history_lock = threading.Lock()


# --------------------------------------------------------------- email alert
def _email_configured() -> bool:
    """True only once the placeholder values above have actually been
    replaced - so /api/sensor can honestly report 'enabled but not
    configured' instead of silently trying (and failing) to send."""
    placeholders = {"your_email@gmail.com", "your_16_char_app_password", ""}
    return (SMTP_HOST not in placeholders and SMTP_USER not in placeholders
            and SMTP_PASSWORD not in placeholders and ALERT_EMAIL_TO not in placeholders)


alert_status = {
    "enabled": ALERT_EMAIL_ENABLED,
    "configured": _email_configured(),
    "last_error": None,
    "last_sent_at": None,
}
alert_lock = threading.Lock()
last_alert_by_ip: dict[str, float] = {}


def send_attack_alert_email(det: dict) -> None:
    """Runs in its own thread (called from process_flow) so a slow or hung
    SMTP connection can never delay/block the live capture pipeline."""
    if not ALERT_EMAIL_ENABLED or not alert_status["configured"]:
        return
    now = time.time()
    with alert_lock:
        last = last_alert_by_ip.get(det["source"], 0)
        if now - last < ALERT_COOLDOWN_SECONDS:
            return
        last_alert_by_ip[det["source"]] = now
    try:
        msg = EmailMessage()
        msg["Subject"] = f"[AI NIDS] Attack detected from {det['source']}"
        msg["From"] = ALERT_EMAIL_FROM
        msg["To"] = ALERT_EMAIL_TO
        msg.set_content(
            "AI NIDS detected an Attack-verdict flow.\n\n"
            f"Source:        {det['source']}\n"
            f"Target:        {det['target']}:{det['port']} ({det['protocol']})\n"
            f"Confidence:    {det['confidence']}%\n"
            f"Model:         {det['model']}\n"
            f"Time (UTC):    {det['timestamp']}\n"
            f"Packets/Bytes: {det['packets']} / {det['bytes']} B\n\n"
            f"(No further email for this source IP for the next "
            f"{ALERT_COOLDOWN_SECONDS // 60} minute(s), even if it keeps attacking.)"
        )
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
        with alert_lock:
            alert_status["last_error"] = None
            alert_status["last_sent_at"] = (
                datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
    except Exception as e:
        with alert_lock:
            alert_status["last_error"] = str(e)
        print(f"[email-alert] failed to send: {e}", file=sys.stderr, flush=True)


# ----------------------------------------------------------------- firewall
# Manual, click-to-block action from the Actions page (not automatic on
# every Attack verdict - auto-blocking on a model's verdict risks locking
# out real traffic on a false positive, so a person decides).
FIREWALL_AVAILABLE = shutil.which("netsh") is not None
firewall_lock = threading.Lock()
blocked_ips: dict[str, dict] = {}  # ip -> {"blocked_at": iso str, "last_error": str | None}


def _validate_blockable_ip(ip: str) -> str | None:
    """Returns an error message if `ip` must not be blocked, else None."""
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return "Not a valid IP address."
    if obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified or obj.is_reserved:
        return "Refusing to block a private/local/reserved address - this could lock out your own network."
    return None


def _run_netsh(args: list) -> tuple:
    try:
        result = subprocess.run(["netsh", *args], capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            return False, (result.stderr or result.stdout or f"netsh exited with code {result.returncode}").strip()
        return True, ""
    except FileNotFoundError:
        return False, "netsh was not found - Windows Firewall blocking only works on Windows."
    except Exception as e:
        return False, str(e)


def block_ip(ip: str) -> tuple:
    err = _validate_blockable_ip(ip)
    if err:
        return False, err
    if not FIREWALL_AVAILABLE:
        return False, "netsh (Windows Firewall) is not available on this machine."
    rule = f"{FIREWALL_RULE_PREFIX}{ip}"
    ok_in, err_in = _run_netsh(["advfirewall", "firewall", "add", "rule",
                                 f"name={rule}_IN", "dir=in", "action=block", f"remoteip={ip}"])
    ok_out, err_out = _run_netsh(["advfirewall", "firewall", "add", "rule",
                                   f"name={rule}_OUT", "dir=out", "action=block", f"remoteip={ip}"])
    if ok_in or ok_out:
        with firewall_lock:
            blocked_ips[ip] = {
                "blocked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "last_error": None if (ok_in and ok_out) else (err_in or err_out),
            }
        return True, (err_in or err_out or "")
    return False, err_in or err_out or "Unknown netsh failure."


def unblock_ip(ip: str) -> tuple:
    rule = f"{FIREWALL_RULE_PREFIX}{ip}"
    ok_in, err_in = _run_netsh(["advfirewall", "firewall", "delete", "rule", f"name={rule}_IN"])
    ok_out, err_out = _run_netsh(["advfirewall", "firewall", "delete", "rule", f"name={rule}_OUT"])
    not_found = lambda err: "no rules match" in err.lower()
    in_clear = ok_in or not_found(err_in)
    out_clear = ok_out or not_found(err_out)
    if in_clear and out_clear:
        with firewall_lock:
            blocked_ips.pop(ip, None)
        return True, ""
    with firewall_lock:
        if ip in blocked_ips:
            blocked_ips[ip]["last_error"] = err_in or err_out
    return False, err_in or err_out or "Unknown netsh failure."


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
    has_proba = hasattr(MODEL, "predict_proba")
    if has_proba:
        try:
            confidence = round(float(MODEL.predict_proba(row)[0][pred]) * 100, 1)
        except Exception:
            has_proba = False

    # Borderline "Attack" calls are downgraded to Normal ONLY when the model
    # is also unsure AND there is no strong behavioral signal (high error rate
    # or high connection count to the same host). This stops a low-confidence
    # verdict on ordinary traffic (e.g. a short HTTPS flow at 51% confidence)
    # from being flagged, while still catching a scan/flood whose confidence
    # happens to be modest but whose serror_rate/count clearly looks abnormal.
    #
    # Tightened thresholds (0.5->0.75, 10->20): the old values were loose
    # enough that an ordinary bursty page load (several parallel connections
    # to the same host inside the 2s window) could hit count>=10 and get a
    # low-confidence verdict "rescued" back into Attack. The override is now
    # reserved for traffic whose error-rate or connection-rate is genuinely
    # extreme (a real scan/flood), so it stops accidentally overriding the
    # higher confidence bar above for ordinary traffic.
    #
    # Second bug fixed here: serror_rate is "errors seen to this host in the
    # window / count of connections to this host in the window". The FIRST
    # time this process sees a given host in a 2s window, count == 1 - so if
    # that one connection alone is S0/REJ (extremely common: a browser's
    # preconnect/prefetch guess that gets abandoned, a TLS handshake that
    # simply loses the race against the 10s flow timeout, ...), serror_rate
    # is mechanically 1/1 = 100%, every single time, regardless of anything
    # actually abnormal happening. That let a single harmless failed/aborted
    # connection to a brand-new site "prove" a 100% error rate and rescue a
    # 51%-confidence verdict into Attack - which is exactly the pattern seen
    # in the report (many different destination IPs, 1-30 packets, ~51-64%
    # confidence, all still showing Attack). A real scan/flood shows a high
    # error rate across SEVERAL connections, not a single unlucky one - so
    # the error-rate signal now only counts once there's enough traffic to
    # that host to mean something statistically.
    STRONG_SIGNAL_SERROR = 0.75
    STRONG_SIGNAL_MIN_SAMPLES = 5   # min connections to the same host before
                                    # serror_rate alone is trusted as a signal
    STRONG_SIGNAL_COUNT = 20
    has_strong_signal = (
        (window["count"] >= STRONG_SIGNAL_MIN_SAMPLES and window["serror_rate"] >= STRONG_SIGNAL_SERROR)
        or window["count"] >= STRONG_SIGNAL_COUNT
    )
    downgraded = False
    if pred == 1 and has_proba and confidence < ATTACK_CONFIDENCE_THRESHOLD and not has_strong_signal:
        pred = 0
        downgraded = True

    det = {
        "verdict": "Attack" if pred == 1 else "Normal",
        "type": "Network Flow (borderline, downgraded)" if downgraded else "Network Flow",
        "source": flow.src, "target": flow.dst,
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
    if det["verdict"] == "Attack":
        # Backgrounded: a slow/hung SMTP server must never delay the sweeper
        # thread that's classifying the *next* flow.
        threading.Thread(target=send_attack_alert_email, args=(det,), daemon=True).start()
    tag = " (downgraded, low-confidence)" if downgraded else ""
    print(f"[{time.strftime('%H:%M:%S')}] {det['verdict'].upper()}{tag} conf={confidence} | "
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
        # On Windows, tshark.exe is a console-subsystem program - launching it
        # from a parent with no console of its own (e.g. started via
        # pythonw.exe, as the Task Scheduler setup does) makes Windows pop up
        # a brand-new, empty console window for it. That stray window is easy
        # to accidentally click into or close - and closing it kills tshark
        # outright with no error text, which matches exactly what was showing
        # up as "tshark process exited unexpectedly" with nothing useful in
        # the log. CREATE_NO_WINDOW alone can still leave a window showing in
        # some Wireshark/Windows builds (tshark spawns dumpcap.exe internally
        # to do the actual capture, and that inner process can get its own
        # fresh console), so this also forces SW_HIDE via STARTUPINFO as a
        # second, more forceful way of saying "no visible window, ever" - the
        # combination is the standard fix for this exact class of issue.
        # Both are no-ops via getattr/the platform check on Linux/Mac, so this
        # stays harmless when developed/tested there.
        startupinfo = None
        if sys.platform == "win32":
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
        PROC = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                                startupinfo=startupinfo)
        capture_status["running"] = True
        capture_status["error"] = None
    except Exception as e:
        capture_status["running"] = False
        capture_status["error"] = str(e)
        print(f"CAPTURE ERROR: {e}", file=sys.stderr, flush=True)
        return

    def drain_stderr():
        for line in PROC.stderr:
            print("[tshark]", line.rstrip(), flush=True)
            # tshark's own fatal errors (bad interface, no permission, ...)
            # show up on stderr; surface the first one so /api/sensor is honest
            if capture_status["error"] is None and ("rror" in line or "denied" in line.lower()):
                capture_status["error"] = line.strip()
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
    capture_status["running"] = False
    if capture_status["error"] is None:
        capture_status["error"] = "tshark process exited unexpectedly"
    print("tshark stopped. Check the [tshark] messages above "
          "(wrong interface name? not running as Administrator?).", flush=True)


@atexit.register
def _stop_tshark():
    if PROC and PROC.poll() is None:
        PROC.terminate()


def capture_supervisor() -> None:
    """Keeps the capture alive on its own.

    tshark can exit on its own mid-run (a Wi-Fi adapter dropping out,
    power-management putting it to sleep, a driver/antivirus hiccup) with
    no useful error text - capture_loop() just sees its stdout pipe close.
    Before this, capture_status['running'] simply stayed False forever
    after that, and the only way back was a full manual Stop/Start of the
    whole engine. This instead calls capture_loop() again automatically
    after a short pause, so a one-off tshark crash heals itself.

    Backoff starts at 2s and doubles up to a 30s ceiling if it keeps
    crashing quickly (so a persistent failure - e.g. the interface really
    is gone - doesn't spin hot), but resets back to 2s once a run has
    stayed up for over a minute, so a single rare blip after hours of
    healthy capture is retried immediately rather than being punished by
    whatever backoff a much earlier failure left behind.
    """
    backoff = 2
    while True:
        started = time.time()
        capture_loop()
        ran_for = time.time() - started
        capture_status["restarts"] += 1
        if ran_for > 60:
            backoff = 2
        print(f"[capture] tshark stopped after {ran_for:.0f}s - "
              f"restarting in {backoff}s (restart #{capture_status['restarts']})...",
              flush=True)
        time.sleep(backoff)
        backoff = min(backoff * 2, 30)


# ---------------------------------------------------------------------- Flask
app = Flask(__name__)


@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ------------------------------------------------------------------- login
# Single fixed admin account (no user database) - a random bearer token is
# issued on successful login and held in memory only, so every token is
# invalidated whenever this process restarts (acceptable for a one-machine
# grad-project dashboard; just log in again).
valid_tokens: set[str] = set()
tokens_lock = threading.Lock()


def require_login(route):
    @wraps(route)
    def wrapped(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        with tokens_lock:
            ok = bool(token) and token in valid_tokens
        if not ok:
            return jsonify({"error": "unauthorized"}), 401
        return route(*args, **kwargs)
    return wrapped


@app.post("/api/login")
def api_login():
    body = request.get_json(silent=True) or {}
    if body.get("username") == DASHBOARD_USERNAME and body.get("password") == DASHBOARD_PASSWORD:
        token = secrets.token_hex(24)
        with tokens_lock:
            valid_tokens.add(token)
        return jsonify({"token": token})
    return jsonify({"error": "invalid username or password"}), 401


@app.post("/api/logout")
def api_logout():
    auth = request.headers.get("Authorization", "")
    token = auth[7:] if auth.startswith("Bearer ") else ""
    with tokens_lock:
        valid_tokens.discard(token)
    return jsonify({"ok": True})


@app.get("/api/detections")
@require_login
def api_detections():
    with recent_lock:
        items = list(recent)
    return jsonify({"items": items, "db_total": db_count(), "db_file": DB_FILE.name})


@app.get("/api/export")
@require_login
def api_export():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(DB_COLUMNS)
    with db_lock:
        rows = _db.execute(f"SELECT {', '.join(DB_COLUMNS)} FROM detections ORDER BY id").fetchall()
    w.writerows(rows)
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nids_report.csv"})


PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.", "0.")
PRIVATE_172 = tuple(f"172.{i}." for i in range(16, 32))


def is_private_ip(ip: str) -> bool:
    return ip.startswith(PRIVATE_PREFIXES) or ip.startswith(PRIVATE_172)


@app.get("/api/history")
@require_login
def api_history():
    """Full, filterable history from SQLite (not just the in-memory last 50).
    Query params: limit (<=2000, default 200), offset, verdict (Attack/Normal/All),
    q (substring match against source/target/protocol/port)."""
    try:
        limit = max(1, min(int(request.args.get("limit", 200)), 2000))
        offset = max(0, int(request.args.get("offset", 0)))
    except ValueError:
        limit, offset = 200, 0
    verdict = request.args.get("verdict", "All")
    q = request.args.get("q", "").strip()

    where, params = [], []
    if verdict in ("Attack", "Normal"):
        where.append("verdict = ?")
        params.append(verdict)
    if q:
        where.append("(source LIKE ? OR target LIKE ? OR protocol LIKE ? OR port LIKE ?)")
        params += [f"%{q}%"] * 4
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    with db_lock:
        total = _db.execute(f"SELECT COUNT(*) FROM detections {clause}", params).fetchone()[0]
        rows = _db.execute(
            f"SELECT {', '.join(DB_COLUMNS)} FROM detections {clause} "
            f"ORDER BY id DESC LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
    items = [dict(zip(DB_COLUMNS, r)) for r in rows]
    for item in items:
        item["bytes"] = f"{item['bytes']} B"
    return jsonify({"items": items, "total": total, "limit": limit, "offset": offset})


@app.get("/api/threats")
@require_login
def api_threats():
    """Attacker IPs aggregated from the real detection history (for the
    Threats page) - every number here is computed from stored rows, nothing
    simulated."""
    with db_lock:
        rows = _db.execute("""
            SELECT source,
                   COUNT(*) AS alerts,
                   MAX(timestamp) AS last_seen,
                   AVG(confidence) AS avg_confidence,
                   COUNT(DISTINCT target) AS distinct_targets,
                   COUNT(DISTINCT port) AS distinct_ports
            FROM detections
            WHERE verdict = 'Attack'
            GROUP BY source
            ORDER BY alerts DESC
            LIMIT 50
        """).fetchall()
    items = [{
        "source": r[0], "alerts": r[1], "last_seen": r[2],
        "avg_confidence": round(r[3] or 0, 1), "distinct_targets": r[4],
        "distinct_ports": r[5], "is_private": is_private_ip(r[0]),
    } for r in rows]
    return jsonify({"items": items})


@app.get("/api/network")
@require_login
def api_network():
    """Protocol / verdict / port breakdown for the Network page - straight
    aggregates over the stored detections, no placeholder numbers."""
    with db_lock:
        by_proto = _db.execute(
            "SELECT protocol, COUNT(*) FROM detections GROUP BY protocol").fetchall()
        by_verdict = _db.execute(
            "SELECT verdict, COUNT(*) FROM detections GROUP BY verdict").fetchall()
        top_ports = _db.execute(
            "SELECT port, protocol, COUNT(*) AS c FROM detections "
            "GROUP BY port, protocol ORDER BY c DESC LIMIT 10").fetchall()
        total_bytes = _db.execute("SELECT COALESCE(SUM(bytes), 0) FROM detections").fetchone()[0]
    return jsonify({
        "by_protocol": [{"protocol": p, "count": c} for p, c in by_proto],
        "by_verdict": [{"verdict": v, "count": c} for v, c in by_verdict],
        "top_ports": [{"port": p, "protocol": pr, "count": c} for p, pr, c in top_ports],
        "total_bytes": total_bytes,
    })


@app.get("/api/sensor")
@require_login
def api_sensor():
    """Real engine/system status for the Sensors and Integrations pages.
    Every field here reflects this process's actual state - nothing is
    hard-coded as 'connected' or 'operational'."""
    return jsonify({
        "interface": capture_status["interface"],
        "capture_running": capture_status["running"],
        "capture_error": capture_status["error"],
        "capture_restarts": capture_status["restarts"],
        "model_name": MODEL_NAME,
        "model_file": str(MODEL_FILE),
        "db_file": str(DB_FILE),
        "db_total": db_count(),
        "started_at": datetime.datetime.fromtimestamp(
            START_TIME, tz=datetime.timezone.utc).isoformat(timespec="seconds"),
        "uptime_seconds": round(time.time() - START_TIME),
        "host": HOST, "port": PORT,
        "attack_confidence_threshold": ATTACK_CONFIDENCE_THRESHOLD,
        "flow_timeout_seconds": FLOW_TIMEOUT_SECONDS,
        "email_alerts_enabled": alert_status["enabled"],
        "email_alerts_configured": alert_status["configured"],
        "email_alerts_last_error": alert_status["last_error"],
        "email_alerts_last_sent_at": alert_status["last_sent_at"],
        "email_alerts_cooldown_seconds": ALERT_COOLDOWN_SECONDS,
        "firewall_available": FIREWALL_AVAILABLE,
        "blocked_ip_count": len(blocked_ips),
    })


@app.get("/api/blocklist")
@require_login
def api_blocklist():
    with firewall_lock:
        items = [{"ip": ip, **info} for ip, info in blocked_ips.items()]
    return jsonify({"items": items, "firewall_available": FIREWALL_AVAILABLE})


@app.post("/api/block")
@require_login
def api_block():
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    if not ip:
        return jsonify({"error": "Missing 'ip'."}), 400
    ok, err = block_ip(ip)
    if not ok:
        return jsonify({"error": err}), 400
    return jsonify({"ok": True, "ip": ip, "warning": err or None})


@app.post("/api/unblock")
@require_login
def api_unblock():
    body = request.get_json(silent=True) or {}
    ip = str(body.get("ip", "")).strip()
    if not ip:
        return jsonify({"error": "Missing 'ip'."}), 400
    ok, err = unblock_ip(ip)
    if not ok:
        return jsonify({"error": err}), 400
    return jsonify({"ok": True, "ip": ip})


def main() -> None:
    init_db()
    load_model()
    print(f"Model: {MODEL_NAME} | DB: {DB_FILE}")
    threading.Thread(target=capture_supervisor, daemon=True).start()
    print(f"API running on http://{HOST}:{PORT}  "
          f"(detections, history, threats, network, sensor, export)  (Ctrl+C to stop)\n", flush=True)
    app.run(host=HOST, port=PORT, threaded=True, debug=False)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
