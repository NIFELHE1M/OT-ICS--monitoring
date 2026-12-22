# OT Lab Monitor and Modbus/TCP IDS

A lightweight, web-based network monitoring and intrusion detection project developed during my internship at **OCP Group**. The project was designed and evaluated in an isolated operational technology (OT) lab. It learns a baseline of expected network activity, then monitors traffic and raises alerts when it sees changes such as unfamiliar hosts, services, or Modbus write activity.

The software formed one part of a larger lab setup: an HMI running Node-RED, a PLC and process simulator generating Modbus/TCP traffic, and a Kali Linux machine running this IDS and generating controlled test traffic.


## TL;DR

A baseline-driven IDS for Modbus/TCP networks. It learns which hosts, MAC addresses,
ports, services and Modbus writers are normal, then alerts on deviations through a
Flask dashboard. Evaluated in an isolated OT lab (Node-RED HMI, simulated PLC, Kali Linux).

**Tested and detected:** unauthorized Modbus write requests, unknown IP addresses, unknown TCP ports. (implemented, see [Test results](#test-results))


## Project goals

- Discover hosts, MAC addresses, TCP ports, and host/service pairings from observed traffic.
- Record which IP addresses issue Modbus write requests during the baseline period.
- Compare live traffic with the baseline and display rule-based alerts in a browser dashboard.
- Test detection behavior by generating controlled traffic from the Kali machine in the lab.

## Lab architecture

```mermaid
flowchart LR
    HMI[HMI machine<br/>Node-RED dashboard / control logic]
    PLC[PLC and process simulator<br/>Modbus/TCP endpoint]
    NET[OT lab network / virtual switch]
    IDS[Kali Linux machine<br/>Flask dashboard + Scapy IDS]
    TEST[Controlled test traffic<br/>from Kali]

    HMI <-->|Modbus/TCP polling and control| PLC
    HMI <-->|Observed OT traffic| NET
    PLC <-->|Observed Modbus/TCP traffic| NET
    NET -->|Visible traffic on capture interface| IDS
    TEST --> IDS
```

### Components and responsibilities

| Component | Role in the lab |
|---|---|
| **HMI machine** | Runs Node-RED and acts as the human-machine interface for interacting with and observing the simulated process. |
| **PLC / process simulator** | Provides the simulated industrial endpoint and Modbus/TCP communication used by the HMI and test environment. |
| **Kali Linux machine** | Hosts this project, captures traffic visible to its selected network interface, serves the web dashboard, and generates controlled test traffic to evaluate detections. |
| **OT lab network** | Connects the lab machines. The IDS observes the relevant traffic using promiscuous mode, which lets the capture interface receive packets that are visible on the network segment but not addressed to it. |

The diagram describes the lab arrangement at a functional level. The software does not configure Node-RED, the PLC, the simulator, or network mirroring; those are provided by the lab environment. Configure the capture interface (the UI defaults to `eth1`) to match the interface that can see the traffic under study. Promiscuous mode only exposes traffic that the switch or virtual switch delivers to the capture interface. On a switched network this requires port mirroring (SPAN) or a virtual switch configured to allow promiscuous mode.

## How the project works

### 1. Baseline scan

Use the **Scan** tab to capture a bounded number of packets from the selected interface. The scanner builds a structured inventory and saves it to `data/baseline.json`. It records:

- Source and destination IP addresses, with first-seen and last-seen timestamps.
- MAC addresses associated with observed hosts.
- TCP source and destination ports.
- Observed destination IP and port pairings (the service/talker inventory).
- Source IP addresses observed sending Modbus write function codes.

Run the scan while the HMI and PLC/simulator are producing representative normal traffic. The baseline is the reference used by the monitor, so its usefulness depends on capturing normal operation and keeping it up to date.

### 2. Live monitoring

Use the **Monitor** tab to capture packets continuously on the selected interface. The monitor loads the current baseline when it starts, evaluates each packet against the rules below, and writes non-informational findings to `data/alerts.jsonl`. The dashboard shows capture status, packet and alert counts, and a recent alert feed.

### 3. Controlled security testing

From Kali, I generate authorized test traffic in the isolated lab while monitoring is active. For example, traffic from an unfamiliar source can exercise the new-IP rule, and a Modbus write from an IP not recorded as a baseline writer can exercise the unauthorized-write rule. I confirm that the dashboard reports the expected alert and review the stored alert record.

## Test results

All tests were run from the Kali machine inside the isolated lab, with monitoring active
and a baseline already collected.

| Test | Traffic generated | Expected rule | Severity | Result |
|---|---|---|---|---|
| Unauthorized Modbus write | Modbus write request from an IP not in the baseline writers | `R4_UNAUTHORIZED_WRITE` | Critical | Detected |
| Unknown host | Traffic from an IP absent from the baseline | `R1_NEW_IP` | High | Detected |
| Unknown service port | Connection to a TCP port absent from the baseline | `R3_NEW_PORT` | Medium | Detected |
| Unknown MAC address | n/a | `R2_NEW_MAC` | Medium | Detected |
| New destination/port pairing | n/a | `R5_NEW_TALKER` | Low | Detected |

Each detected alert was checked in the dashboard feed and in `data/alerts.jsonl`.

## Detection rules

| Rule | Detection condition | Severity |
|---|---|---|
| `R1_NEW_IP` | A source or destination IP address is absent from the baseline. | High |
| `R2_NEW_MAC` | A source or destination MAC address is absent from the baseline. | Medium |
| `R3_NEW_PORT` | A TCP destination port is absent from the baseline. | Medium |
| `R4_UNAUTHORIZED_WRITE` | A Modbus write request is sent by an IP not listed among baseline Modbus writers. | Critical |
| `R5_NEW_TALKER` | A destination IP and TCP port pairing is absent from the baseline. | Low |

The Modbus write function codes checked by the parser are **5, 6, 15, 16, 22, and 23**. A write from a known baseline writer is treated as informational and is not added to the alert feed. These are baseline-based rules, not a full protocol-aware or behavior-learning IDS; unexpected but legitimate changes can therefore generate alerts, and traffic the capture interface cannot see cannot be evaluated.

## Dashboard and API

The Flask application serves the dashboard at `/` and provides JSON endpoints for starting, stopping, and checking scans and monitoring; viewing or resetting the baseline; and viewing or clearing alerts. The browser UI has two workflow tabs:

- **Scan** — start/stop baseline collection, inspect discovered hosts and ports, review Modbus writers, or reset the baseline.
- **Monitor** — start/stop detection, view packet and alert counts, and inspect or clear recent alerts.

## Limitations and future work

**Limitations**
- Detection is baseline-based: a legitimate change in the network raises alerts until the baseline is rebuilt.
- The sensor sees only the traffic visible on its capture interface. Traffic it cannot see cannot be evaluated.
- Detection works on addresses, ports and Modbus function codes. It does not analyze register values or process behavior.
- The Flask server runs in debug mode and binds to `0.0.0.0`. It is intended for the isolated lab only.

**Future work**
- Measure detection rate and false positives over longer runs.
- Add a baseline update workflow with human approval.
- Forward alerts to a SIEM or a webhook, and add automated response (for example blocking a source) with human approval.
- Add Modbus value-level checks (for example, writes outside expected register ranges).

## Scope and responsible use

This project was built and tested only in an isolated lab. All test traffic was generated
against lab machines I was authorized to use. Do not run attack traffic against networks
you do not own or have explicit permission to test.

## Requirements

- Python 3.9 or newer (the project uses standard Python modules plus Flask and Scapy).
- Flask 3.0 or newer and Scapy 2.5 or newer, listed in `requirements.txt`.
- A Linux environment and permission to capture packets on the selected network interface. Packet capture commonly requires root or the appropriate `CAP_NET_RAW` capability.
- Network visibility of the traffic between the HMI and PLC/simulator.

## Setup and run

```bash
git clone https://github.com/NIFELHE1M/OT-ICS--monitoring.git
cd OT-ICS--monitoring
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
sudo .venv/bin/python app.py
```

Open `http://<kali-machine-ip>:5000` from a browser that can reach the Kali machine. The scan and monitor forms default to interface `eth1`; change this to the interface connected to or observing the OT lab network.

> The development server binds to `0.0.0.0` and runs with Flask debug mode enabled. Use it only in the controlled lab environment; do not expose this development configuration to an untrusted network.

## Suggested lab workflow

1. Start the PLC/process simulator and the Node-RED HMI, then allow normal Modbus/TCP polling and process traffic to run.
2. Open the dashboard and select the Kali interface that can observe that traffic.
3. Start a baseline scan (the default capture count is 200 packets) and check that expected hosts and services appear.
4. Start monitoring after the baseline is ready.
5. Generate controlled test traffic from Kali and review the resulting dashboard alerts.
6. If the normal lab topology or services change, reset and rebuild the baseline from representative normal traffic.

## Project files

| Path | Description |
|---|---|
| `app.py` | Flask web application, dashboard routes, and scan/monitor control APIs. |
| `baseline.py` | Scapy packet capture and structured baseline collection; Modbus/TCP function-code extraction. |
| `detector.py` | Live packet evaluation, detection rules, and JSON Lines alert storage. |
| `templates/index.html` | Browser dashboard for scanning, monitoring, and reviewing alerts. |
| `requirements.txt` | Python dependencies. |
| `data/baseline.json` | Persisted observed network baseline. |
| `data/alerts.jsonl` | Append-only alert log, created as alerts are recorded. |
