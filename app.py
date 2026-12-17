from flask import Flask, jsonify, request, render_template
import threading
import time

from baseline import BaselineScanner, load_baseline, reset_baseline
from detector import Monitor, load_alerts, clear_alerts

app = Flask(__name__)

STATE = {
    "scanner": None,
    "scan_thread": None,
    "monitor": None,
    "monitor_thread": None,
}


@app.route("/")
def index():
    return render_template("index.html")


# ---------- Scan (baseline building) ----------

@app.route("/api/scan/start", methods=["POST"])
def scan_start():
    if STATE["scan_thread"] and STATE["scan_thread"].is_alive():
        return jsonify({"error": "scan already running"}), 409

    body = request.get_json(silent=True) or {}
    iface = body.get("iface", "eth1")
    count = int(body.get("count", 200))

    scanner = BaselineScanner(iface=iface, count=count)
    STATE["scanner"] = scanner
    t = threading.Thread(target=scanner.run, daemon=True)
    STATE["scan_thread"] = t
    t.start()
    return jsonify({"status": "started", "iface": iface, "count": count})


@app.route("/api/scan/stop", methods=["POST"])
def scan_stop():
    if STATE["scanner"]:
        STATE["scanner"].stop()
    return jsonify({"status": "stopping"})


@app.route("/api/scan/status")
def scan_status():
    scanner = STATE["scanner"]
    running = bool(STATE["scan_thread"] and STATE["scan_thread"].is_alive())
    packets_seen = scanner.packets_seen if scanner else 0
    return jsonify({"running": running, "packets_seen": packets_seen})


@app.route("/api/baseline")
def api_baseline():
    return jsonify(load_baseline())


@app.route("/api/baseline/reset", methods=["POST"])
def api_baseline_reset():
    reset_baseline()
    return jsonify({"status": "reset"})


# ---------- Monitor (detection) ----------

@app.route("/api/monitor/start", methods=["POST"])
def monitor_start():
    if STATE["monitor_thread"] and STATE["monitor_thread"].is_alive():
        return jsonify({"error": "monitor already running"}), 409

    body = request.get_json(silent=True) or {}
    iface = body.get("iface", "eth1")

    monitor = Monitor(iface=iface)
    STATE["monitor"] = monitor
    t = threading.Thread(target=monitor.run, daemon=True)
    STATE["monitor_thread"] = t
    t.start()
    return jsonify({"status": "started", "iface": iface})


@app.route("/api/monitor/stop", methods=["POST"])
def monitor_stop():
    if STATE["monitor"]:
        STATE["monitor"].stop()
    return jsonify({"status": "stopping"})


@app.route("/api/monitor/status")
def monitor_status():
    monitor = STATE["monitor"]
    running = bool(STATE["monitor_thread"] and STATE["monitor_thread"].is_alive())
    return jsonify({
        "running": running,
        "packets_seen": monitor.packets_seen if monitor else 0,
        "alerts_raised": monitor.alerts_raised if monitor else 0,
    })


@app.route("/api/alerts")
def api_alerts():
    limit = int(request.args.get("limit", 200))
    return jsonify(load_alerts(limit=limit))


@app.route("/api/alerts/clear", methods=["POST"])
def api_alerts_clear():
    clear_alerts()
    return jsonify({"status": "cleared"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
