"""AI NIDS launcher — a tiny, always-on helper that lets the web dashboard
start/stop the real engine (live_bridge_v5.py) with a button, instead of
you opening a terminal/VS Code every time.

WHY THIS SEPARATE FILE EXISTS (read this once):
A page running in your browser cannot launch a program on your computer by
itself - that would be a huge security hole in every browser ever made. So
there has to be ONE small helper that is already running in the background
and is willing to start/stop the real engine on request. This file is that
helper. It does nothing else: no packet capture, no AI model, no Flask
dashboard API - just "is the engine running?" / "start it" / "stop it".

HOW TO USE IT
  1) One-time setup: make this run automatically every time Windows starts
     (see the "ONE-TIME WINDOWS SETUP" section at the bottom of this file -
     Task Scheduler, "Run with highest privileges", 2 minutes). After that
     you never touch VS Code/a terminal for this again.
  2) Open the dashboard (index.html) -> Sensors page -> "Start Engine"
     button. That button talks to this launcher, which then runs
     `python live_bridge_v5.py` for you and streams its log to
     nids_engine.log next to this file.

WHY THE ENGINE ITSELF STILL NEEDS ADMINISTRATOR RIGHTS
live_bridge_v5.py needs elevation for two things: TShark's raw packet
capture, and the Actions page's Windows Firewall blocking (netsh
advfirewall). A child process inherits its parent's privilege level, so
THIS LAUNCHER must itself be running elevated for the engine it starts to
also be elevated - that is exactly what "Run with highest privileges" in
the Task Scheduler setup below gives you, with no UAC popup at every boot.

SECURITY NOTE
This listens on 127.0.0.1 only (not 0.0.0.0), so it is not reachable from
your network or the internet - only from this same machine. It can only
start/stop the one fixed script next to it; it does not run arbitrary
commands sent from the browser.
"""

from __future__ import annotations

import datetime
import subprocess
import sys
import threading
from pathlib import Path

from flask import Flask, jsonify

# ===================== SETTINGS (edit only if needed) =====================
HOST, PORT = "127.0.0.1", 5057
ENGINE_SCRIPT = Path(__file__).resolve().parent / "live_bridge_v5.py"
LOG_FILE = Path(__file__).resolve().parent / "nids_engine.log"
# ============================================================================

app = Flask(__name__)

state_lock = threading.Lock()
engine_process: subprocess.Popen | None = None
last_start_error: str | None = None


@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _is_running_locked() -> bool:
    """Caller must already hold state_lock."""
    return engine_process is not None and engine_process.poll() is None


@app.get("/status")
def status():
    with state_lock:
        pid = engine_process.pid if _is_running_locked() else None
    return jsonify({
        "running": pid is not None,
        "pid": pid,
        "script_found": ENGINE_SCRIPT.exists(),
        "script_path": str(ENGINE_SCRIPT),
        "last_start_error": last_start_error,
    })


@app.post("/start")
def start():
    global engine_process, last_start_error
    with state_lock:
        if _is_running_locked():
            return jsonify({"ok": True, "already_running": True, "pid": engine_process.pid})
        if not ENGINE_SCRIPT.exists():
            last_start_error = f"{ENGINE_SCRIPT} was not found next to nids_launcher.py."
            return jsonify({"ok": False, "error": last_start_error}), 400
        try:
            log_fh = open(LOG_FILE, "a", encoding="utf-8")
            log_fh.write(f"\n--- engine started {datetime.datetime.now().isoformat(timespec='seconds')} ---\n")
            log_fh.flush()
            creationflags = 0
            if sys.platform == "win32":
                # Its own process group, so stopping it later (taskkill /T)
                # cleanly takes down TShark too, without closing this launcher.
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
            engine_process = subprocess.Popen(
                [sys.executable, str(ENGINE_SCRIPT)],
                cwd=str(ENGINE_SCRIPT.parent),
                stdout=log_fh, stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
            last_start_error = None
            return jsonify({"ok": True, "pid": engine_process.pid, "log_file": str(LOG_FILE)})
        except Exception as e:
            last_start_error = str(e)
            return jsonify({"ok": False, "error": last_start_error}), 500


@app.post("/stop")
def stop():
    global engine_process
    with state_lock:
        if not _is_running_locked():
            engine_process = None
            return jsonify({"ok": True, "already_stopped": True})
        pid = engine_process.pid
        try:
            if sys.platform == "win32":
                # Plain .terminate() would leave TShark (a child of the
                # engine) running and still capturing - /T kills the whole
                # process tree, /F forces it if it doesn't exit quickly.
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                                capture_output=True, text=True, timeout=10)
            else:
                engine_process.terminate()
                try:
                    engine_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    engine_process.kill()
            engine_process = None
            return jsonify({"ok": True})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    # Run via pythonw.exe (Task Scheduler) there is no console at all, so
    # without this, every print()/traceback below is silently discarded -
    # you'd see "LAUNCHER NOT REACHABLE" with zero clue why. Redirecting
    # stdout/stderr to a log file makes a failed start (e.g. the port
    # already in use, or a crash) diagnosable even when invisible.
    LAUNCHER_LOG_FILE = Path(__file__).resolve().parent / "nids_launcher.log"
    _log_fh = open(LAUNCHER_LOG_FILE, "a", encoding="utf-8")
    sys.stdout = _log_fh
    sys.stderr = _log_fh
    print(f"\n--- launcher started {datetime.datetime.now().isoformat(timespec='seconds')} ---", flush=True)
    print(f"AI NIDS launcher listening on http://{HOST}:{PORT}", flush=True)
    print(f"Will run: {sys.executable} {ENGINE_SCRIPT}", flush=True)
    print(f"Engine output will be logged to: {LOG_FILE}", flush=True)
    try:
        app.run(host=HOST, port=PORT, threaded=True, debug=False)
    except Exception as e:
        print(f"FATAL - launcher crashed: {e!r}", flush=True)
        raise


# ======================= ONE-TIME WINDOWS SETUP ============================
# Do this once so the launcher is always ready after every restart, with no
# UAC popup and without ever opening VS Code again:
#
#   1. Press Win, type "Task Scheduler", open it.
#   2. Click "Create Task..." (not "Create Basic Task").
#   3. General tab:
#        - Name: AI NIDS Launcher
#        - Check "Run with highest privileges"  <- this is what lets the
#          engine it starts use TShark + Windows Firewall blocking without
#          a permissions error.
#        - Configure for: your Windows version.
#   4. Triggers tab -> New... -> "At log on" -> OK.
#   5. Actions tab -> New...
#        - Action: Start a program
#        - Program/script:  pythonw
#          (pythonw.exe runs with no console window; find its exact path
#          with `where pythonw` in a terminal if "pythonw" alone doesn't
#          resolve, e.g. C:\Users\<you>\AppData\Local\Programs\Python\
#          Python3xx\pythonw.exe)
#        - Add arguments:   nids_launcher.py
#        - Start in:        the full folder path containing this file,
#          e.g. C:\Users\Dell\Downloads\NIDS-Project
#   6. OK, close Task Scheduler.
#   7. Test it now without rebooting: find "AI NIDS Launcher" in the Task
#      Scheduler Library list, right-click -> Run.
#
# From now on, after every Windows login this launcher is already running
# in the background, and the dashboard's "Start Engine" / "Stop Engine"
# buttons on the Sensors page just work.
# ============================================================================
