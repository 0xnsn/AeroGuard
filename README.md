# AeroGuard

[![ci](https://github.com/0xnsn/AeroGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/0xnsn/AeroGuard/actions/workflows/tests.yml)
[![python](https://img.shields.io/badge/python-3.12-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![release](https://img.shields.io/github/v/release/0xnsn/AeroGuard)](https://github.com/0xnsn/AeroGuard/releases)

A passive, rule- and ML-based intrusion detection system (IDS) for UAV MAVLink
telemetry, built and evaluated against a PX4 software-in-the-loop (SITL)
simulation. It runs offline, analysing captured traffic after the fact rather
than inline in real time.

See [`examples/sample_report.txt`](examples/sample_report.txt) for a real
analyst report produced from the evaluation.

AeroGuard listens to the MAVLink traffic between a ground control station
(QGroundControl) and a PX4 flight stack and raises alerts when it sees
unauthorized, spoofed, or out-of-role commands — without ever interfering
with the flight. It is a *detection* layer, not a prevention layer; the
cryptographic prevention counterpart is MAVLink 2 message signing, which
AeroGuard complements.

## Threat model

AeroGuard is designed to detect, from the MAVLink traffic alone:

- an **external attacker** injecting commands (arm, mode change, RTL, fake mission);
- a **spoofed ground station** reusing the real GCS identity from a different network endpoint;
- a **compromised but legitimate node** (an insider, e.g. a companion computer) sending commands outside its role.

It deliberately cannot see attacks that never touch MAVLink, or sensor
spoofing that does not show up in telemetry. Being passive, it observes and
alerts; it does not block.

## Architecture

```mermaid
flowchart LR
    traffic["Live MAVLink traffic"] -->|"tcpdump + BPF"| pcap[".pcap (raw evidence)"]
    pcap -->|"decoder: scapy + pymavlink"| jsonl[".jsonl (decoded)"]
    jsonl --> rules["Rule engine"]
    jsonl --> ml["ML layer"]
    rules --> alerts["Security + operational alerts"]
    ml --> eval["Offline ML evaluation"]
```

- **Capture** (`tcpdump -i any`, BPF filter, privileges dropped with `-Z`):
  fast, in-kernel, and designed to minimise capture loss; the raw `.pcap` is kept as forensic evidence.
- **Decode** (`src/preprocessing/decoder.py`, scapy + pymavlink with a
  PX4-generated dialect): structured JSONL, per-source parsing, direction
  resolved from source IP and port.
- **Detect**: an authoritative rule engine plus a secondary ML layer.

Separating capture from analysis keeps the slow Python analysis off the
capture path, so decoding does not itself cause dropped packets, and decoded
data can be regenerated from the `.pcap` without re-flying.

## Detection rules (`src/detection/rules.py`)

A small, explainable rule engine over an editable, role-aware allowlist
(`config/allowlist.yaml`):

| Rule | Severity | Meaning |
|------|----------|---------|
| R0 capture gap | warning | the sensor itself saw no traffic (its own blind spot) |
| R1 unknown source | high | an identity not on the allowlist |
| R2 identity spoof | critical | a known identity arriving from an endpoint it does not own |
| R3 sequence anomaly | medium/low | a duplicated or jumped sequence number on one stream |
| R4 critical / role / in-flight | critical/high/info | a critical command from an untrusted source, a role violation, or a critical command while armed |
| R5 GCS heartbeat gap | medium | the ground station went silent while the sensor was watching |
| R6 unexplained external arm | critical | the vehicle armed on an external command with no matching approved arm |

The allowlist distinguishes **unknown identity** (R1) from **known identity,
wrong endpoint** (R2) — the signature of spoofing — and encodes per-role
permissions (a GCS may command; a companion may only send setpoints), which
catches the insider case (R4 role violation).

## Attack lab (`attack/attacker.py`)

Five crafted attacks, run only against our own SITL on localhost:

| Attack | Fires |
|--------|-------|
| A1 foreign identity arms the vehicle | R1 + R4 + R6 |
| A2 spoofed GCS forces return-to-launch | R2 + R4 |
| A3 spoofed set-mode (AUTO/RTL) in flight | R2 + R4 |
| A4 spoofed mission upload (MISSION_COUNT) | R2 + R4 |
| A5 companion role violation (insider arms) | R4 role violation |

A pure **replay** (R3) is verified through a controlled unit test
(`tests/test_rules.py`) rather than a live capture: on a single host a
replayed packet necessarily arrives from a different endpoint, so R2 catches
it, and the pure same-endpoint replay signal cannot be produced live on one
machine. Live replay evaluation is outside the current experimental scope.

**Result (`src/detection/score.py`).** In this PX4 SITL evaluation a security
alert was raised in all five attack-labelled flights and in none of the seven
normal flights. This measures flight-level security-alert *presence*, not
per-event classification accuracy. Normal flights still raise *operational*
events (R0 capture gap, R5 reconnect, in-flight command audit) — real events,
not attacks — reported separately from security alerts. The analyst report
(`examples/sample_report.txt`) lists only flights that raised at least one
event; the full per-flight scoreboard for all twelve flights is in
[`examples/sample_scoreboard.txt`](examples/sample_scoreboard.txt).

## Machine-learning layer (`src/ml/`)

Secondary to the rules, and reported honestly given the small dataset.

**Anomaly baseline (`detect.py`, IsolationForest).** Catches every attack but
false-alarms on unusually busy *legitimate* traffic (a GCS reconnect
parameter flood), and cannot flag a value just outside the range it saw in
training — which is exactly what the clean "new endpoint" signal is. Lesson:
that structural signal belongs in a rule, not a generic anomaly detector.

**Supervised behavioural model (`classify.py`, RandomForest).** Trained to
detect attacks from behaviour alone (message mix, command and parameter
volume, direction), evaluated with leave-one-flight-out cross-validation so
it is always tested on a flight it never trained on:

| Features | Precision | Recall | ROC-AUC |
|----------|-----------|--------|---------|
| behaviour only (no endpoint/identity) | 0.82 | 0.90 | 0.999 |
| behaviour + structure | 1.00 | 1.00 | 1.000 |

**On the labels and thresholds.** The per-window `malicious` labels are
derived from the rule engine's own allowlist decisions, so these numbers
measure how separable attack behaviour is on this dataset, not validation
against independent ground truth. The behaviour-only row (no endpoint or
identity features) is the meaningful result: attacks are separable from
behaviour alone. The behaviour+structure row reuses the very signals the
rules already key on, so its perfect scores are expected, not independent
confirmation. The behaviour-only precision/recall also use a tuned decision
threshold, so all figures here are exploratory on a small simulated set.

The behavioural model shows promising results without explicit endpoint or
identity features; its ability to generalize to independently labelled insider
scenarios remains to be validated. The three layers together — rules (clean, explainable
signal), supervised behaviour model (insider / subtle), anomaly baseline
(unknown) — form a small defence-in-depth stack.

## Configuration

Approved identities and per-role permissions live in
`config/allowlist.yaml`. The committed file uses the endpoints from our own
test setup; `config/allowlist.example.yaml` is a documented template. Copy it
and set the IPs and ports to match your PX4 host and ground station:

    cp config/allowlist.example.yaml config/allowlist.yaml

Each source is pinned to an IP (the signature of a spoofed GCS is a known
identity arriving from the wrong endpoint). On WSL2 the PX4 host IP can
change after a restart, so update it when it does.

## Running it

Prerequisites: a PX4 SITL build and QGroundControl, plus the Python deps.
Telemetry and generated outputs are not committed; you capture your own.

    python -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

    # 1. capture traffic while flying in SITL
    mkdir -p data/raw data/processed data/alerts
    sudo tcpdump -i any -n 'udp port 18570' -w data/raw/flight.pcap -Z "$USER"

    # 2. decode to JSONL (set <WSL_IP> to your PX4 host address)
    python -m src.preprocessing.decoder data/raw/flight.pcap --px4-ip <WSL_IP> \
        --out data/processed/flight.jsonl --flight-id flight --scenario normal

    # 3. rules -> alarm feed -> analyst report -> scoreboard
    python -m src.detection.rules data/processed/*.jsonl --out data/alerts/alarms.jsonl
    python -m src.detection.report data/alerts/alarms.jsonl
    python -m src.detection.score

    # rule unit tests (no capture or PX4 needed)
    python -m unittest tests.test_rules -v

Alarm feeds are written under `data/alerts/`, kept separate from the decoded
telemetry in `data/processed/` so they are never re-parsed as flights.

### Full ML evaluation

The supervised model uses leave-one-flight-out cross-validation, so it needs
several recorded flights (normal and attack) in `data/processed/`, not a
single capture:

    mkdir -p data/ml
    python -m src.preprocessing.converter data/processed/*.jsonl --out data/processed/messages.csv
    python -m src.ml.features
    python -m src.ml.classify      # supervised behavioural model
    python -m src.ml.detect        # anomaly baseline

`detect.py` takes an optional `--holdout <flight_id ...>` to choose which
normal flights are held out for evaluation; the default reproduces the
original experiment.

## Honest notes & limitations

- **Small dataset**: 7 normal + 5 attack flights, SITL only; metrics are on
  small counts and the high ML ROC-AUC reflects a clean simulated footprint.
  Real-world traffic is noisier.
- One normal capture (`mission_rtl`) included a host pause (sleep / battery);
  the R0 capture-gap rule correctly separated it from a genuine GCS link loss.
- Passive IDS: detects, does not block; blind to non-MAVLink attacks and to
  sensor spoofing that does not reach telemetry.
- `src/mavlink_gen/px4_dialect.py` is generated from PX4's MAVLink message
  definitions with `mavgen` and committed so the project runs without cloning PX4.

## Related work

AeroGuard borrows the **signature + anomaly** split from classic network IDS
(Snort, Suricata, Zeek) and applies it to MAVLink. Its structural checks
complement **MAVLink 2 message signing**, the cryptographic layer that
actually prevents spoofing; AeroGuard assumes signing may be absent (as in
default PX4 SITL) and detects the resulting abuse.

## Future work

Planned for a later version, and deliberately not claimed yet:

- independently annotated ground-truth labels, separate from the rule engine;
- a larger, noisier dataset beyond SITL;
- independent validation of the tuned ML threshold;
- additional capture environments;
- a small committed sample dataset for a fully offline demo.

## References

- PX4 Autopilot — https://docs.px4.io/
- MAVLink — https://mavlink.io/
- scikit-learn — https://scikit-learn.org/stable/

## License

MIT — see [LICENSE](LICENSE). Built with PX4, Gazebo, QGroundControl,
pymavlink, scapy and tcpdump, each under its own license.
