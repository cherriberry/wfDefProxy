#!/usr/bin/env python3
import json
import re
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


TRACE_RE = re.compile(r"\[TRACE_LOG\]\s+(\d+)\s+(-?\d+)\s+(-?\d+)")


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


def parse_trace_features(base):
    path = find_trace_log(base)
    events = []
    if not path:
        return {
            "trace_log": None,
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
    for match in TRACE_RE.finditer(path.read_text(errors="replace")):
        ts = int(match.group(1))
        real = int(match.group(2))
        dummy = int(match.group(3))
        events.append((ts, real, dummy))
    if not events:
        return {
            "trace_log": str(path),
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
        "trace_log": str(path),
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
    }


def main():
    if len(sys.argv) != 3:
        print("usage: analyze_capture.py CAPTURE_DIR LABEL", file=sys.stderr)
        return 2

    base = Path(sys.argv[1])
    label = sys.argv[2]
    metrics = parse_key_value_file(base / "curl_metrics.txt")
    check_tor = (base / "check_tor.json").read_text(errors="replace").strip() if (base / "check_tor.json").exists() else ""
    html_path = base / "google_home.html"

    before = parse_nstat(base / "nstat_before_google.txt")
    after = parse_nstat(base / "nstat_after_google.txt")
    delta = nstat_delta(before, after)
    trace = parse_trace_features(base)

    result = {
        "label": label,
        "capture_dir": str(base),
        "check_tor": check_tor,
        "http_code": metrics.get("http_code"),
        "time_total": parse_float(metrics.get("time_total")),
        "time_starttransfer": parse_float(metrics.get("time_starttransfer")),
        "size_download": int(metrics["size_download"]) if metrics.get("size_download", "").isdigit() else None,
        "html_bytes": html_path.stat().st_size if html_path.exists() else 0,
        "has_html": ("<html" in html_path.read_text(errors="replace")[:3000].lower()) if html_path.exists() else False,
        "has_google": ("Google" in html_path.read_text(errors="replace")[:10000]) if html_path.exists() else False,
        "tcp_google_delta": delta,
        "loss_proxy_note": "tcp_retrans_per_outseg is a TCP retransmission proxy, not true path packet loss.",
        "trace_features": trace,
    }

    (base / "efficiency_metrics.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    (base / "trace_features.json").write_text(json.dumps(trace, indent=2, sort_keys=True) + "\n")

    print(f"label={label}")
    print(f"check_tor={check_tor}")
    print(f"http_code={result['http_code']}")
    print(f"time_total={result['time_total']}")
    print(f"html_bytes={result['html_bytes']}")
    print(f"has_html={result['has_html']}")
    print(f"has_google={result['has_google']}")
    for key, value in delta.items():
        print(f"tcp_google_delta.{key}={value}")
    print(f"trace.event_count={trace['event_count']}")
    print(f"trace.real_abs_bytes={trace['real_abs_bytes']}")
    print(f"trace.dummy_abs_bytes={trace['dummy_abs_bytes']}")
    print(f"trace.dummy_to_real_ratio={trace['dummy_to_real_ratio']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
