"""
baseline.py — builds a structured network baseline (asset inventory) from
live traffic, replacing the old flat-set net_map.py approach.

Structure stored in data/baseline.json:
{
  "ips": {ip: {"macs": [...], "first_seen": ts, "last_seen": ts}},
  "macs": [...],
  "ports": [...],
  "talkers": {"ip:port": {"as_server": bool, "as_client": bool}},
  "modbus_writers": [ip, ...]   # IPs that have issued Modbus write function codes
}
"""
import json
import os
import time
import threading
from scapy.all import IP, TCP, Ether, sniff, Raw

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
BASELINE_PATH = os.path.join(DATA_DIR, "baseline.json")

MODBUS_WRITE_FUNCTION_CODES = {5, 6, 15, 16, 22, 23}

_lock = threading.Lock()


def _empty_baseline():
    return {
        "ips": {},
        "macs": [],
        "ports": [],
        "talkers": {},
        "modbus_writers": [],
        "created": time.time(),
        "updated": time.time(),
    }


def load_baseline():
    if not os.path.exists(BASELINE_PATH):
        return _empty_baseline()
    with open(BASELINE_PATH, "r") as f:
        return json.load(f)


def save_baseline(baseline):
    os.makedirs(DATA_DIR, exist_ok=True)
    baseline["updated"] = time.time()
    with open(BASELINE_PATH, "w") as f:
        json.dump(baseline, f, indent=2)


def _extract_modbus_function_code(packet):
    """Best-effort parse of a Modbus/TCP PDU sitting in a Raw TCP payload.
    MBAP header is 7 bytes: transaction id(2) protocol id(2) length(2) unit id(1)
    followed by function code(1)."""
    if Raw not in packet:
        return None
    payload = bytes(packet[Raw].load)
    if len(payload) < 8:
        return None
    protocol_id = int.from_bytes(payload[2:4], "big")
    if protocol_id != 0:  # Modbus/TCP protocol id is always 0
        return None
    function_code = payload[7]
    return function_code


class BaselineScanner:
    """Runs a live scan and merges structured host/port/protocol info into baseline.json."""

    def __init__(self, iface="eth1", count=200, timeout=None):
        self.iface = iface
        self.count = count
        self.timeout = timeout
        self.baseline = load_baseline()
        self.packets_seen = 0
        self._stop_flag = threading.Event()

    def _handle_packet(self, packet):
        self.packets_seen += 1
        now = time.time()
        b = self.baseline

        src_ip = dst_ip = None
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            for ip in (src_ip, dst_ip):
                if ip not in b["ips"]:
                    b["ips"][ip] = {"macs": [], "first_seen": now, "last_seen": now}
                b["ips"][ip]["last_seen"] = now

        if Ether in packet:
            src_mac = packet[Ether].src
            dst_mac = packet[Ether].dst
            for mac in (src_mac, dst_mac):
                if mac and mac not in b["macs"]:
                    b["macs"].append(mac)
            if src_ip and src_mac not in b["ips"][src_ip]["macs"]:
                b["ips"][src_ip]["macs"].append(src_mac)
            if dst_ip and dst_mac not in b["ips"][dst_ip]["macs"]:
                b["ips"][dst_ip]["macs"].append(dst_mac)

        if TCP in packet:
            sport, dport = packet[TCP].sport, packet[TCP].dport
            for p in (sport, dport):
                if p not in b["ports"]:
                    b["ports"].append(p)
            # server = whichever side is on the "well known"/lower or repeatedly-dst port;
            # simplest heuristic: dst port is the service being talked to
            if src_ip and dst_ip:
                server_key = f"{dst_ip}:{dport}"
                if server_key not in b["talkers"]:
                    b["talkers"][server_key] = {"as_server": True, "as_client": False}
                else:
                    b["talkers"][server_key]["as_server"] = True

            fc = _extract_modbus_function_code(packet)
            if fc is not None and fc in MODBUS_WRITE_FUNCTION_CODES:
                if src_ip and src_ip not in b["modbus_writers"]:
                    b["modbus_writers"].append(src_ip)

        with _lock:
            save_baseline(b)

    def run(self):
        sniff(
            iface=self.iface,
            prn=self._handle_packet,
            count=self.count,
            timeout=self.timeout,
            stop_filter=lambda p: self._stop_flag.is_set(),
        )
        return self.baseline

    def stop(self):
        self._stop_flag.set()


def reset_baseline():
    b = _empty_baseline()
    save_baseline(b)
    return b
