#!/usr/bin/env python3
import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path


NSTAT_KEYS = (
    "TcpOutSegs",
    "TcpRetransSegs",
    "TcpInSegs",
    "TcpInErrs",
    "IpOutRequests",
    "IpOutDiscards",
    "IpOutNoRoutes",
)

TRACE_RE = re.compile(r"\[TRACE_LOG\]\s+(\d+)\s+(-?\d+)\s+(-?\d+)")
TCPDUMP_RE = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?)\s+"
    r"(?:(?P<iface>\S+)\s+(?P<cooked_dir>In|Out)\s+)?"
    r"IP6?\s+"
    r"(?P<src>.+)\.(?P<src_port>\d+)\s+>\s+"
    r"(?P<dst>.+)\.(?P<dst_port>\d+):\s+Flags\s+"
    r"\[(?P<flags>[^\]]*)\](?P<rest>.*)$"
)
SEQ_RANGE_RE = re.compile(r"\bseq\s+(\d+):(\d+)")
SEQ_SINGLE_RE = re.compile(r"\bseq\s+(\d+)(?:,|\s)")
ACK_RE = re.compile(r"\back\s+(\d+)")
LENGTH_RE = re.compile(r"\blength\s+(\d+)")


def parse_key_value_file(path):
    values = {}
    if not path.exists():
        return values
    for line in path.read_text(errors="replace").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def parse_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def ns_to_epoch_s(value):
    parsed = parse_int(value)
    return parsed / 1_000_000_000 if parsed is not None else None


def parse_epoch_s(value):
    parsed = parse_float(value)
    return parsed


def mean(values):
    return sum(values) / len(values) if values else None


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def parse_nstat(path):
    stats = {}
    if not path.exists():
        return stats
    for line in path.read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            stats[parts[0]] = int(float(parts[1]))
        except ValueError:
            continue
    return stats


def nstat_delta(before, after):
    out = {}
    for key in NSTAT_KEYS:
        if key in before and key in after:
            out[key] = after[key] - before[key]
    out_segs = out.get("TcpOutSegs")
    retrans = out.get("TcpRetransSegs")
    if out_segs and retrans is not None:
        out["tcp_retrans_per_outseg"] = retrans / out_segs
    else:
        out["tcp_retrans_per_outseg"] = None
    return out


def find_trace_log(base):
    candidates = [
        base / "pt_state" / "obfs4proxy.log",
        base / "client" / "pt_state" / "obfs4proxy.log",
        base / "client" / "obfs4proxy.log",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    matches = sorted(base.glob("**/obfs4proxy.log"))
    return matches[0] if matches else None


def empty_trace(path=None):
    return {
        "trace_log": str(path) if path else None,
        "event_count": 0,
        "duration_ms": None,
        "out_events": 0,
        "in_events": 0,
        "out_real_bytes": 0,
        "in_real_bytes": 0,
        "out_dummy_bytes": 0,
        "in_dummy_bytes": 0,
        "dummy_abs_bytes": 0,
        "real_abs_bytes": 0,
        "dummy_to_real_ratio": None,
    }


def summarize_trace_events(events, path=None):
    if not events:
        return empty_trace(path)
    first_ts = events[0][0]
    last_ts = events[-1][0]
    out_events = sum(1 for _, real, dummy in events if real > 0 or dummy > 0)
    in_events = sum(1 for _, real, dummy in events if real < 0 or dummy < 0)
    out_real = sum(real for _, real, _ in events if real > 0)
    in_real = sum(-real for _, real, _ in events if real < 0)
    out_dummy = sum(dummy for _, _, dummy in events if dummy > 0)
    in_dummy = sum(-dummy for _, _, dummy in events if dummy < 0)
    real_abs = out_real + in_real
    dummy_abs = out_dummy + in_dummy
    return {
        "trace_log": str(path) if path else None,
        "event_count": len(events),
        "duration_ms": (last_ts - first_ts) / 1_000_000,
        "out_events": out_events,
        "in_events": in_events,
        "out_real_bytes": out_real,
        "in_real_bytes": in_real,
        "out_dummy_bytes": out_dummy,
        "in_dummy_bytes": in_dummy,
        "dummy_abs_bytes": dummy_abs,
        "real_abs_bytes": real_abs,
        "dummy_to_real_ratio": (dummy_abs / real_abs) if real_abs else None,
        "first_event_ns": first_ts,
        "last_event_ns": last_ts,
    }


def parse_trace_events(base):
    path = find_trace_log(base)
    events = []
    if not path:
        return None, events
    for match in TRACE_RE.finditer(path.read_text(errors="replace")):
        ts = int(match.group(1))
        real = int(match.group(2))
        dummy = int(match.group(3))
        events.append((ts, real, dummy))
    return path, events


def filter_trace_events(events, start_ns=None, end_ns=None):
    out = []
    for event in events:
        ts = event[0]
        if start_ns is not None and ts < start_ns:
            continue
        if end_ns is not None and ts > end_ns:
            continue
        out.append(event)
    return out


def parse_trace_features(base, windows=None):
    path, events = parse_trace_events(base)
    if not path:
        base_summary = empty_trace()
    else:
        base_summary = summarize_trace_events(events, path)
    if windows:
        base_summary["windows"] = {}
        for name, bounds in windows.items():
            selected = filter_trace_events(events, bounds.get("start_ns"), bounds.get("end_ns"))
            base_summary["windows"][name] = summarize_trace_events(selected, path)
    return base_summary

def parse_bridge_line(base):
    path = base / "bridge_line.txt"
    if not path.exists():
        return {"ip": None, "port": None, "line": None}
    line = path.read_text(errors="replace").strip()
    parts = line.split()
    if len(parts) < 3 or ":" not in parts[2]:
        return {"ip": None, "port": None, "line": line}
    host, port = parts[2].rsplit(":", 1)
    return {"ip": host, "port": parse_int(port), "line": line}


def load_existing_json(path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(errors="replace"))
    except json.JSONDecodeError:
        return None


def pcap_candidates(base):
    return [
        base / "client_to_bridge_google.pcap",
        base / "client_to_bridge_pt.pcap",
        base / "google_client_to_bridge.pcap",
    ]


def find_pcap(base):
    for candidate in pcap_candidates(base):
        if candidate.exists() and candidate.stat().st_size > 0:
            return candidate
    for candidate in pcap_candidates(base):
        if candidate.exists():
            return candidate
    return None


def parse_tcpdump_line(line, bridge):
    match = TCPDUMP_RE.match(line)
    if not match:
        return None
    rest = match.group("rest")
    seq_start = seq_end = None
    seq_match = SEQ_RANGE_RE.search(rest)
    if seq_match:
        seq_start = int(seq_match.group(1))
        seq_end = int(seq_match.group(2))
    else:
        seq_match = SEQ_SINGLE_RE.search(rest)
        if seq_match:
            seq_start = seq_end = int(seq_match.group(1))
    ack_match = ACK_RE.search(rest)
    len_match = LENGTH_RE.search(rest)
    src_port = int(match.group("src_port"))
    dst_port = int(match.group("dst_port"))
    packet = {
        "timestamp": float(match.group("ts")),
        "iface": match.group("iface"),
        "capture_direction": match.group("cooked_dir"),
        "src": match.group("src"),
        "src_port": src_port,
        "dst": match.group("dst"),
        "dst_port": dst_port,
        "flags": match.group("flags"),
        "seq_start": seq_start,
        "seq_end": seq_end,
        "ack": int(ack_match.group(1)) if ack_match else None,
        "payload_bytes": int(len_match.group(1)) if len_match else 0,
        "raw": line,
    }
    packet["direction"] = infer_direction(packet, bridge)
    return packet


def infer_direction(packet, bridge):
    bridge_ip = bridge.get("ip")
    bridge_port = bridge.get("port")
    if bridge_ip and bridge_port:
        if packet["dst"] == bridge_ip and packet["dst_port"] == bridge_port:
            return "client_to_bridge"
        if packet["src"] == bridge_ip and packet["src_port"] == bridge_port:
            return "bridge_to_client"
    if bridge_port:
        if packet["dst_port"] == bridge_port:
            return "client_to_bridge"
        if packet["src_port"] == bridge_port:
            return "bridge_to_client"
    return "unknown"


def decode_pcap(base, pcap):
    existing = load_existing_json(base / "pcap_metrics.json")
    if not shutil.which("tcpdump"):
        if existing:
            return None, existing
        return None, {
            "pcap_path": str(pcap) if pcap else None,
            "pcap_available": bool(pcap),
            "parse_error": "tcpdump binary not found; cannot decode pcap",
        }
    proc = subprocess.run(
        ["tcpdump", "-tt", "-n", "-r", str(pcap)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    (base / "tcpdump_decoded.txt").write_text(proc.stdout)
    (base / "tcpdump_decode.stderr").write_text(proc.stderr)
    if proc.returncode != 0 and not proc.stdout:
        return None, {
            "pcap_path": str(pcap),
            "pcap_available": pcap.exists(),
            "parse_error": (proc.stderr.strip() or f"tcpdump exited with {proc.returncode}"),
        }
    return proc.stdout.splitlines(), None


def estimate_ack_rtts(packets):
    pending = {}
    samples = {
        "client_to_bridge": [],
        "bridge_to_client": [],
        "unknown": [],
    }
    for packet in sorted(packets, key=lambda item: item["timestamp"]):
        if packet["payload_bytes"] > 0 and packet["seq_end"] is not None:
            key = (packet["src"], packet["src_port"], packet["dst"], packet["dst_port"])
            pending.setdefault(key, []).append({
                "seq_end": packet["seq_end"],
                "timestamp": packet["timestamp"],
                "direction": packet["direction"],
            })
        if packet["ack"] is None:
            continue
        reverse_key = (packet["dst"], packet["dst_port"], packet["src"], packet["src_port"])
        entries = pending.get(reverse_key, [])
        remaining = []
        for entry in entries:
            if packet["ack"] >= entry["seq_end"]:
                sample = packet["timestamp"] - entry["timestamp"]
                if sample >= 0:
                    samples.setdefault(entry["direction"], []).append(sample)
            else:
                remaining.append(entry)
        pending[reverse_key] = remaining
    return samples


def summarize_values(prefix, values):
    return {
        f"{prefix}_count": len(values),
        f"{prefix}_mean_s": mean(values),
        f"{prefix}_p50_s": percentile(values, 0.50),
        f"{prefix}_p95_s": percentile(values, 0.95),
        f"{prefix}_max_s": max(values) if values else None,
    }


def write_packet_traces(base, packets):
    packet_csv = base / "packet_trace.csv"
    fields = [
        "idx", "timestamp", "relative_time_s", "inter_packet_delay_s", "direction",
        "iface", "capture_direction", "src", "src_port", "dst", "dst_port",
        "flags", "seq_start", "seq_end",
        "ack", "payload_bytes", "raw",
    ]
    first_ts = packets[0]["timestamp"] if packets else None
    prev_ts = None
    with packet_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for idx, packet in enumerate(packets):
            ts = packet["timestamp"]
            row = dict(packet)
            row["idx"] = idx
            row["relative_time_s"] = ts - first_ts if first_ts is not None else None
            row["inter_packet_delay_s"] = ts - prev_ts if prev_ts is not None else None
            writer.writerow({key: row.get(key) for key in fields})
            prev_ts = ts

    wf_csv = base / "wf_packet_trace.csv"
    with wf_csv.open("w", newline="") as f:
        fields = ["idx", "timestamp", "relative_time_s", "direction", "payload_bytes", "signed_payload_bytes"]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        wf_idx = 0
        for packet in packets:
            if packet["payload_bytes"] <= 0 or packet["direction"] == "unknown":
                continue
            sign = 1 if packet["direction"] == "client_to_bridge" else -1
            writer.writerow({
                "idx": wf_idx,
                "timestamp": packet["timestamp"],
                "relative_time_s": packet["timestamp"] - first_ts if first_ts is not None else None,
                "direction": sign,
                "payload_bytes": packet["payload_bytes"],
                "signed_payload_bytes": sign * packet["payload_bytes"],
            })
            wf_idx += 1
    return str(packet_csv), str(wf_csv)


def summarize_packets(base, pcap, packets, prefix=""):
    packet_csv = wf_csv = None
    if prefix == "":
        packet_csv, wf_csv = write_packet_traces(base, packets)

    timestamps = [packet["timestamp"] for packet in packets]
    payload_packets = [packet for packet in packets if packet["payload_bytes"] > 0]
    payload_timestamps = [packet["timestamp"] for packet in payload_packets]
    inter_packet_delays = [b - a for a, b in zip(timestamps, timestamps[1:]) if b >= a]
    payload_inter_delays = [b - a for a, b in zip(payload_timestamps, payload_timestamps[1:]) if b >= a]
    by_dir = {
        "client_to_bridge": [packet for packet in packets if packet["direction"] == "client_to_bridge"],
        "bridge_to_client": [packet for packet in packets if packet["direction"] == "bridge_to_client"],
        "unknown": [packet for packet in packets if packet["direction"] == "unknown"],
    }
    payload_by_dir = {
        key: [packet for packet in values if packet["payload_bytes"] > 0]
        for key, values in by_dir.items()
    }

    retrans_total = 0
    retrans_by_dir = {"client_to_bridge": 0, "bridge_to_client": 0, "unknown": 0}
    seen_payload_segments = set()
    for packet in payload_packets:
        if packet["seq_start"] is None or packet["seq_end"] is None:
            continue
        key = (
            packet["direction"], packet["src"], packet["src_port"],
            packet["dst"], packet["dst_port"], packet["seq_start"],
            packet["seq_end"], packet["payload_bytes"],
        )
        if key in seen_payload_segments:
            retrans_total += 1
            retrans_by_dir[packet["direction"]] = retrans_by_dir.get(packet["direction"], 0) + 1
        else:
            seen_payload_segments.add(key)

    ack_rtts = estimate_ack_rtts(packets)
    metrics = {
        "pcap_path": str(pcap),
        "pcap_available": pcap.exists() and pcap.stat().st_size > 0,
        "pcap_bytes": pcap.stat().st_size if pcap.exists() else 0,
        "packet_trace_csv": packet_csv,
        "wf_packet_trace_csv": wf_csv,
        "packet_count": len(packets),
        "payload_packet_count": len(payload_packets),
        "first_packet_ts": timestamps[0] if timestamps else None,
        "last_packet_ts": timestamps[-1] if timestamps else None,
        "flow_completion_time_s": (timestamps[-1] - timestamps[0]) if len(timestamps) >= 2 else None,
        "payload_flow_completion_time_s": (payload_timestamps[-1] - payload_timestamps[0]) if len(payload_timestamps) >= 2 else None,
        "payload_bytes_total": sum(packet["payload_bytes"] for packet in payload_packets),
        "client_to_bridge_packets": len(by_dir["client_to_bridge"]),
        "bridge_to_client_packets": len(by_dir["bridge_to_client"]),
        "unknown_direction_packets": len(by_dir["unknown"]),
        "client_to_bridge_payload_packets": len(payload_by_dir["client_to_bridge"]),
        "bridge_to_client_payload_packets": len(payload_by_dir["bridge_to_client"]),
        "client_to_bridge_payload_bytes": sum(packet["payload_bytes"] for packet in payload_by_dir["client_to_bridge"]),
        "bridge_to_client_payload_bytes": sum(packet["payload_bytes"] for packet in payload_by_dir["bridge_to_client"]),
        "tcp_retrans_estimated": retrans_total,
        "tcp_retrans_estimated_client_to_bridge": retrans_by_dir["client_to_bridge"],
        "tcp_retrans_estimated_bridge_to_client": retrans_by_dir["bridge_to_client"],
        "latency_note": "Single-end pcap cannot measure true one-way packet delay; inter-packet delay and ACK RTT estimates are reported instead.",
        "parse_error": None,
    }
    metrics.update(summarize_values("inter_packet_delay", inter_packet_delays))
    metrics.update(summarize_values("payload_inter_packet_delay", payload_inter_delays))
    for direction in ("client_to_bridge", "bridge_to_client"):
        direction_times = [packet["timestamp"] for packet in payload_by_dir[direction]]
        direction_inter = [b - a for a, b in zip(direction_times, direction_times[1:]) if b >= a]
        metrics.update(summarize_values(f"{direction}_payload_inter_packet_delay", direction_inter))
        metrics.update(summarize_values(f"{direction}_ack_rtt", ack_rtts.get(direction, [])))
    return metrics


def filter_packets(packets, start_s=None, end_s=None):
    out = []
    for packet in packets:
        ts = packet["timestamp"]
        if start_s is not None and ts < start_s:
            continue
        if end_s is not None and ts > end_s:
            continue
        out.append(packet)
    return out


def parse_pcap_metrics(base, bridge, windows=None):
    pcap = find_pcap(base)
    if not pcap:
        metrics = {
            "pcap_path": None,
            "pcap_available": False,
            "parse_error": "no client-to-bridge pcap found",
        }
        (base / "pcap_metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n")
        return metrics

    lines, early_metrics = decode_pcap(base, pcap)
    if early_metrics is not None:
        (base / "pcap_metrics.json").write_text(json.dumps(early_metrics, indent=2, sort_keys=True) + "\n")
        return early_metrics

    packets = []
    for line in lines:
        packet = parse_tcpdump_line(line, bridge)
        if packet:
            packets.append(packet)
    packets.sort(key=lambda item: item["timestamp"])
    metrics = summarize_packets(base, pcap, packets)
    if windows:
        metrics["windows"] = {}
        for name, bounds in windows.items():
            selected = filter_packets(packets, bounds.get("start_s"), bounds.get("end_s"))
            metrics["windows"][name] = summarize_packets(base, pcap, selected, prefix=name)
    (base / "pcap_metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n")
    return metrics

def main():
    if len(sys.argv) != 3:
        print("usage: analyze_capture.py CAPTURE_DIR LABEL", file=sys.stderr)
        return 2

    base = Path(sys.argv[1])
    label = sys.argv[2]
    metrics = parse_key_value_file(base / "curl_metrics.txt")
    run_state = parse_key_value_file(base / "run_state.txt")
    check_tor = (base / "check_tor.json").read_text(errors="replace").strip() if (base / "check_tor.json").exists() else ""
    html_path = base / "google_home.html"

    before = parse_nstat(base / "nstat_before_google.txt")
    after = parse_nstat(base / "nstat_after_google.txt")
    delta = nstat_delta(before, after)
    google_start_ns = parse_int(run_state.get("google_start_ns"))
    google_end_ns = parse_int(run_state.get("google_end_ns"))
    google_start_s = parse_epoch_s(run_state.get("google_start_epoch_s")) or ns_to_epoch_s(run_state.get("google_start_ns"))
    google_end_s = parse_epoch_s(run_state.get("google_end_epoch_s")) or ns_to_epoch_s(run_state.get("google_end_ns"))
    pcap_windows = {}
    trace_windows = {}
    if google_start_s is not None and google_end_s is not None:
        pcap_windows["curl"] = {"start_s": google_start_s, "end_s": google_end_s}
        pcap_windows["post_curl"] = {"start_s": google_end_s, "end_s": None}
    if google_start_ns is not None and google_end_ns is not None:
        trace_windows["curl"] = {"start_ns": google_start_ns, "end_ns": google_end_ns}
        trace_windows["post_curl"] = {"start_ns": google_end_ns, "end_ns": None}
    trace = parse_trace_features(base, trace_windows)
    bridge = parse_bridge_line(base)
    pcap = parse_pcap_metrics(base, bridge, pcap_windows)

    time_total = parse_float(metrics.get("time_total"))
    result = {
        "label": label,
        "capture_dir": str(base),
        "bridge": bridge,
        "check_tor": check_tor,
        "http_code": metrics.get("http_code"),
        "visit_time_s": time_total,
        "curl_flow_completion_time_s": time_total,
        "time_total": time_total,
        "time_namelookup": parse_float(metrics.get("time_namelookup")),
        "time_connect": parse_float(metrics.get("time_connect")),
        "time_appconnect": parse_float(metrics.get("time_appconnect")),
        "time_starttransfer": parse_float(metrics.get("time_starttransfer")),
        "size_download": int(metrics["size_download"]) if metrics.get("size_download", "").isdigit() else None,
        "html_bytes": html_path.stat().st_size if html_path.exists() else 0,
        "has_html": ("<html" in html_path.read_text(errors="replace")[:3000].lower()) if html_path.exists() else False,
        "has_google": ("Google" in html_path.read_text(errors="replace")[:10000]) if html_path.exists() else False,
        "google_ok": run_state.get("google_ok"),
        "google_attempts": parse_int(run_state.get("google_attempts")),
        "google_start_ns": google_start_ns,
        "google_end_ns": google_end_ns,
        "google_start_epoch_s": google_start_s,
        "google_end_epoch_s": google_end_s,
        "tcpdump_status": run_state.get("tcpdump_status"),
        "tcp_google_delta": delta,
        "loss_proxy_note": "tcp_retrans_per_outseg is a TCP retransmission proxy, not true path packet loss.",
        "trace_features": trace,
        "pcap_metrics": pcap,
    }

    (base / "efficiency_metrics.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (base / "trace_features.json").write_text(json.dumps(trace, indent=2, sort_keys=True) + "\n")

    print(f"label={label}")
    print(f"check_tor={check_tor}")
    print(f"http_code={result['http_code']}")
    print(f"visit_time_s={result['visit_time_s']}")
    print(f"time_starttransfer={result['time_starttransfer']}")
    print(f"html_bytes={result['html_bytes']}")
    print(f"has_html={result['has_html']}")
    print(f"has_google={result['has_google']}")
    print(f"google_ok={result['google_ok']}")
    print(f"google_attempts={result['google_attempts']}")
    print(f"tcpdump_status={result['tcpdump_status']}")
    for key, value in delta.items():
        print(f"tcp_google_delta.{key}={value}")
    print(f"trace.event_count={trace['event_count']}")
    print(f"trace.real_abs_bytes={trace['real_abs_bytes']}")
    print(f"trace.dummy_abs_bytes={trace['dummy_abs_bytes']}")
    print(f"trace.dummy_to_real_ratio={trace['dummy_to_real_ratio']}")
    print(f"pcap.path={pcap.get('pcap_path')}")
    print(f"pcap.packet_count={pcap.get('packet_count')}")
    print(f"pcap.payload_packet_count={pcap.get('payload_packet_count')}")
    print(f"pcap.flow_completion_time_s={pcap.get('flow_completion_time_s')}")
    print(f"pcap.payload_flow_completion_time_s={pcap.get('payload_flow_completion_time_s')}")
    print(f"pcap.inter_packet_delay_mean_s={pcap.get('inter_packet_delay_mean_s')}")
    print(f"pcap.inter_packet_delay_p95_s={pcap.get('inter_packet_delay_p95_s')}")
    print(f"pcap.client_to_bridge_ack_rtt_mean_s={pcap.get('client_to_bridge_ack_rtt_mean_s')}")
    print(f"pcap.tcp_retrans_estimated={pcap.get('tcp_retrans_estimated')}")
    for window_name, window in (pcap.get('windows') or {}).items():
        print(f"pcap.{window_name}.packet_count={window.get('packet_count')}")
        print(f"pcap.{window_name}.payload_packet_count={window.get('payload_packet_count')}")
        print(f"pcap.{window_name}.flow_completion_time_s={window.get('flow_completion_time_s')}")
        print(f"pcap.{window_name}.payload_bytes_total={window.get('payload_bytes_total')}")
    for window_name, window in (trace.get('windows') or {}).items():
        print(f"trace.{window_name}.event_count={window.get('event_count')}")
        print(f"trace.{window_name}.real_abs_bytes={window.get('real_abs_bytes')}")
        print(f"trace.{window_name}.dummy_abs_bytes={window.get('dummy_abs_bytes')}")
    print(f"pcap.parse_error={pcap.get('parse_error')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
