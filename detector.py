"""
detector.py — rule-based anomaly detection against the structured baseline.

Fixes vs the original monitore.py:
  - Syntax error: `str(packet[Ether].src not in map_set)` (boolean wrapped in str())
    -> now compares values correctly.
  - Flat unstructured set() of IP/MAC/port mixed together
    -> now checks against typed baseline fields (ips / macs / ports / modbus_writers).

Rules implemented:
  R1  New/unknown source or destination IP (not in baseline)
  R2  New/unknown source or destination MAC (not in baseline)
  R3  New/unknown destination port (service never seen before)
  R4  Modbus write function code (5,6,15,16,22,23) from an IP that has
      never issued a write in the baseline period -> flagged regardless,
      severity escalated if the writer itself is new
  R5  New IP-port "server" pairing not seen in baseline talkers table
"""
import json
import os
import time
import threading
from scapy.all import IP, TCP, Ether, sniff, Raw

from baseline import load_baseline, MODBUS_WRITE_FUNCTION_CODES, _extract_modbus_function_code

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
ALERTS_PATH = os.path.join(DATA_DIR, "alerts.jsonl")

_lock = threading.Lock()


def _append_alert(alert):
    os.makedirs(DATA_DIR, exist_ok=True)
    with _lock:
        with open(ALERTS_PATH, "a") as f:
            f.write(json.dumps(alert) + "\n")


def load_alerts(limit=200):
    if not os.path.exists(ALERTS_PATH):
        return []
    with open(ALERTS_PATH, "r") as f:
        lines = f.readlines()
    alerts = [json.loads(line) for line in lines[-limit:]]
    alerts.reverse()
    return alerts


def clear_alerts():
    os.makedirs(DATA_DIR, exist_ok=True)
    open(ALERTS_PATH, "w").close()


def evaluate_packet(packet, baseline):
    """Returns a list of (rule_id, severity, message) tuples for this packet."""
    findings = []

    known_ips = set(baseline.get("ips", {}).keys())
    known_macs = set(baseline.get("macs", []))
    known_ports = set(baseline.get("ports", []))
    known_writers = set(baseline.get("modbus_writers", []))
    known_talkers = set(baseline.get("talkers", {}).keys())

    src_ip = dst_ip = None
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        if src_ip not in known_ips:
            findings.append(("R1_NEW_IP", "high", f"Unknown source IP {src_ip}"))
        if dst_ip not in known_ips:
            findings.append(("R1_NEW_IP", "high", f"Unknown destination IP {dst_ip}"))

    if Ether in packet:
        src_mac = packet[Ether].src
        dst_mac = packet[Ether].dst
        if src_mac and src_mac not in known_macs:
            findings.append(("R2_NEW_MAC", "medium", f"Unknown source MAC {src_mac}"))
        if dst_mac and dst_mac not in known_macs:
            findings.append(("R2_NEW_MAC", "medium", f"Unknown destination MAC {dst_mac}"))

    if TCP in packet:
        dport = packet[TCP].dport
        if dport not in known_ports:
            findings.append(("R3_NEW_PORT", "medium", f"Unknown destination port {dport}"))

        if src_ip and dst_ip:
            server_key = f"{dst_ip}:{dport}"
            if server_key not in known_talkers:
                findings.append(("R5_NEW_TALKER", "low", f"New host:port pairing {server_key}"))

        fc = _extract_modbus_function_code(packet)
        if fc is not None and fc in MODBUS_WRITE_FUNCTION_CODES:
            if src_ip and src_ip not in known_writers:
                findings.append((
                    "R4_UNAUTHORIZED_WRITE",
                    "critical",
                    f"Modbus WRITE (function code {fc}) from {src_ip}, "
                    f"which has never issued a write in the baseline",
                ))
            else:
                findings.append((
                    "R4_MODBUS_WRITE",
                    "info",
                    f"Modbus WRITE (function code {fc}) from known writer {src_ip}",
                ))

    return findings


class Monitor:
    def __init__(self, iface="eth1", count=0, timeout=None):
        self.iface = iface
        self.count = count  # 0 = unlimited, rely on stop_flag
        self.timeout = timeout
        self.baseline = load_baseline()
        self.packets_seen = 0
        self.alerts_raised = 0
        self._stop_flag = threading.Event()

    def _handle_packet(self, packet):
        self.packets_seen += 1
        findings = evaluate_packet(packet, self.baseline)
        for rule_id, severity, message in findings:
            if severity == "info":
                continue
            alert = {
                "ts": time.time(),
                "rule": rule_id,
                "severity": severity,
                "message": message,
                "summary": packet.summary(),
            }
            _append_alert(alert)
            self.alerts_raised += 1

    def run(self):
        sniff(
            iface=self.iface,
            prn=self._handle_packet,
            count=self.count,
            timeout=self.timeout,
            stop_filter=lambda p: self._stop_flag.is_set(),
        )

    def stop(self):
        self._stop_flag.set()


def evaluate_offline_summary_line(line, baseline):
    """
    Fallback evaluator for pre-captured text summaries like packets_sus.txt
    (Ether / IP / TCP src:port > dst:port FLAGS), used when scapy live capture
    isn't available (e.g. no NIC access) but you still want to test rules
    against a fixture file.
    """
    import re
    m = re.search(r"TCP (\S+):(\S+) > (\S+):(\S+)", line)
    if not m:
        return []
    src_ip, sport, dst_ip, dport = m.groups()
    known_ips = set(baseline.get("ips", {}).keys())
    findings = []
    if src_ip not in known_ips:
        findings.append(("R1_NEW_IP", "high", f"Unknown source IP {src_ip}"))
    if dst_ip not in known_ips:
        findings.append(("R1_NEW_IP", "high", f"Unknown destination IP {dst_ip}"))
    return findings
