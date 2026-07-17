#!/usr/bin/env python3
import argparse
import csv
import json
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


TOR_BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
NSTAT_KEYS = [
    "TcpOutSegs",
    "TcpRetransSegs",
    "TcpInSegs",
    "TcpInErrs",
    "TcpActiveOpens",
    "TcpPassiveOpens",
    "TcpAttemptFails",
    "TcpEstabResets",
    "TcpOutRsts",
    "IpInReceives",
    "IpInDelivers",
    "IpOutRequests",
    "IpOutDiscards",
    "IpOutNoRoutes",
    "TcpExtTCPSynRetrans",
    "TcpExtTCPTimeouts",
    "TcpExtTCPAbortOnTimeout",
    "TcpExtTCPSpuriousRTOs",
    "TcpExtTCPLostRetransmit",
    "TcpExtTCPSackRecovery",
]

TCPDUMP_RE = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?)\s+"
    r"(?:(?P<iface>\S+)\s+(?P<cooked_dir>In|Out)\s+)?"
    r"IP6?\s+"
    r"(?P<src>.+)\.(?P<src_port>\d+)\s+>\s+"
    r"(?P<dst>.+)\.(?P<dst_port>\d+):\s+Flags\s+"
    r"\[(?P<flags>[^\]]*)\](?P<rest>.*)$"
)
LENGTH_RE = re.compile(r"\blength\s+(\d+)")
SEQ_RANGE_RE = re.compile(r"\bseq\s+(\d+):(\d+)")
SEQ_SINGLE_RE = re.compile(r"\bseq\s+(\d+)(?:,|\s)")


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_key_values(text):
    out = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key] = value
    return out


def as_float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def as_int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def normalize_url(url):
    url = (url or "").strip()
    if not url:
        return ""
    if not urlparse(url).scheme:
        return "https://" + url
    return url


def safe_slug(rank, site_domain):
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", site_domain or "site").strip("._")
    return f"{int(rank):03d}_{slug[:80]}"


def run_quiet(cmd):
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def parse_nstat(text):
    stats = {}
    for line in text.splitlines():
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


def read_nstat(output_path):
    proc = subprocess.run(["nstat", "-az"], text=True, capture_output=True, check=False)
    output_path.write_text(proc.stdout + proc.stderr, encoding="utf-8", errors="replace")
    return parse_nstat(proc.stdout)


def nstat_delta(before, after):
    delta = {}
    for key in NSTAT_KEYS:
        if key in before and key in after:
            delta[key] = after[key] - before[key]
        else:
            delta[key] = ""
    out_segs = delta.get("TcpOutSegs")
    retrans = delta.get("TcpRetransSegs")
    if isinstance(out_segs, int) and out_segs > 0 and isinstance(retrans, int):
        delta["TcpRetransPerOutSeg"] = retrans / out_segs
    else:
        delta["TcpRetransPerOutSeg"] = ""
    return delta


def summarize_pcap(pcap_path, bridge_ip, bridge_port, output_json):
    summary = {
        "pcap_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
        "pcap_packet_count": 0,
        "pcap_duration_s": "",
        "pcap_first_ts": "",
        "pcap_last_ts": "",
        "pcap_client_to_bridge_packets": 0,
        "pcap_bridge_to_client_packets": 0,
        "pcap_client_to_bridge_payload_bytes": 0,
        "pcap_bridge_to_client_payload_bytes": 0,
        "pcap_unknown_packets": 0,
        "pcap_tcp_syn": 0,
        "pcap_tcp_fin": 0,
        "pcap_tcp_rst": 0,
        "pcap_tcp_retrans_estimate": 0,
        "pcap_tcp_flow_count": 0,
        "pcap_decode_error": "",
    }
    if not pcap_path.exists() or summary["pcap_bytes"] == 0:
        output_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary

    proc = subprocess.run(
        ["tcpdump", "-tt", "-n", "-r", str(pcap_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        summary["pcap_decode_error"] = proc.stderr.strip()[:500]
        output_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary

    first_ts = None
    last_ts = None
    seen_segments = set()
    flows = set()
    for line in proc.stdout.splitlines():
        match = TCPDUMP_RE.match(line)
        if not match:
            continue
        ts = as_float(match.group("ts"))
        if ts is None:
            continue
        first_ts = ts if first_ts is None else min(first_ts, ts)
        last_ts = ts if last_ts is None else max(last_ts, ts)
        src = match.group("src")
        dst = match.group("dst")
        src_port = int(match.group("src_port"))
        dst_port = int(match.group("dst_port"))
        flags = match.group("flags")
        rest = match.group("rest")
        payload_len = as_int((LENGTH_RE.search(rest) or [None, "0"])[1])
        flow = tuple(sorted([(src, src_port), (dst, dst_port)]))
        flows.add(flow)

        summary["pcap_packet_count"] += 1
        if "S" in flags:
            summary["pcap_tcp_syn"] += 1
        if "F" in flags:
            summary["pcap_tcp_fin"] += 1
        if "R" in flags:
            summary["pcap_tcp_rst"] += 1

        if dst == bridge_ip and dst_port == bridge_port:
            summary["pcap_client_to_bridge_packets"] += 1
            summary["pcap_client_to_bridge_payload_bytes"] += payload_len
        elif src == bridge_ip and src_port == bridge_port:
            summary["pcap_bridge_to_client_packets"] += 1
            summary["pcap_bridge_to_client_payload_bytes"] += payload_len
        else:
            summary["pcap_unknown_packets"] += 1

        seq_start = seq_end = None
        seq_range = SEQ_RANGE_RE.search(rest)
        if seq_range:
            seq_start = int(seq_range.group(1))
            seq_end = int(seq_range.group(2))
        else:
            seq_single = SEQ_SINGLE_RE.search(rest)
            if seq_single:
                seq_start = int(seq_single.group(1))
                seq_end = seq_start + payload_len
        if seq_start is not None and (payload_len > 0 or "S" in flags or "F" in flags):
            segment_key = (src, src_port, dst, dst_port, seq_start, seq_end, payload_len, "S" in flags, "F" in flags)
            if segment_key in seen_segments:
                summary["pcap_tcp_retrans_estimate"] += 1
            else:
                seen_segments.add(segment_key)

    if first_ts is not None and last_ts is not None:
        summary["pcap_first_ts"] = first_ts
        summary["pcap_last_ts"] = last_ts
        summary["pcap_duration_s"] = max(0.0, last_ts - first_ts)
    summary["pcap_tcp_flow_count"] = len(flows)
    output_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def load_rows(input_csv, target):
    rows = []
    with input_csv.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            url = normalize_url(row.get("url") or row.get("URL"))
            if not url:
                continue
            rank = row.get("rank") or str(len(rows) + 1)
            host = row.get("host") or (urlparse(url).hostname or "")
            site_domain = row.get("site_domain") or host
            rows.append(
                {
                    "rank": rank,
                    "source_index": row.get("source_index", ""),
                    "source_order": row.get("source_order", ""),
                    "url": url,
                    "site_domain": site_domain,
                    "host": host,
                }
            )
            if target and len(rows) >= target:
                break
    return rows


def write_csv(path, rows):
    base_fields = [
        "rank",
        "source_index",
        "source_order",
        "url",
        "site_domain",
        "host",
        "accessible",
        "attempts",
        "successful_attempt",
        "curl_exit",
        "http_code",
        "final_url",
        "content_type",
        "download_bytes",
        "speed_download_Bps",
        "remote_ip",
        "num_redirects",
        "num_connects",
        "time_namelookup_s",
        "time_connect_s",
        "time_appconnect_s",
        "time_pretransfer_s",
        "time_starttransfer_s",
        "time_total_s",
        "flow_completion_time_s",
        "wall_time_s",
        "started_at",
        "ended_at",
        "trace_pcap",
        "visit_dir",
        "tcpdump_status",
        "error",
    ]
    nstat_fields = [f"nstat_{key}" for key in NSTAT_KEYS] + ["nstat_TcpRetransPerOutSeg"]
    pcap_fields = [
        "pcap_bytes",
        "pcap_packet_count",
        "pcap_duration_s",
        "pcap_client_to_bridge_packets",
        "pcap_bridge_to_client_packets",
        "pcap_client_to_bridge_payload_bytes",
        "pcap_bridge_to_client_payload_bytes",
        "pcap_tcp_syn",
        "pcap_tcp_fin",
        "pcap_tcp_rst",
        "pcap_tcp_retrans_estimate",
        "pcap_tcp_flow_count",
        "pcap_decode_error",
    ]
    fields = base_fields + nstat_fields + pcap_fields
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fields})


def start_tor(args, data_dir, result_dir):
    bridge_port = 34000
    socks_port = args.socks_port
    control_port = args.control_port
    bridge_ip = args.bridge_ip.strip()
    bridge_fingerprint = args.bridge_fingerprint.strip()
    bridge_args = args.front_args_b64.strip()
    if bridge_args:
        bridge_args = subprocess.check_output(["base64", "-d"], input=bridge_args, text=True).strip()

    bridge_line = f"Bridge front {bridge_ip}:{bridge_port} {bridge_fingerprint}"
    if bridge_args:
        bridge_line += f" {bridge_args}"
    (result_dir / "bridge_line.txt").write_text(bridge_line + "\n", encoding="utf-8")

    torrc = data_dir.parent / "torrc"
    torrc.write_text(
        "\n".join(
            [
                f"DataDirectory {data_dir}",
                f"Log notice file {data_dir / 'tor.log'}",
                "RunAsDaemon 1",
                f"PidFile {data_dir / 'tor.pid'}",
                "AvoidDiskWrites 1",
                f"SOCKSPort 127.0.0.1:{socks_port} IsolateSOCKSAuth",
                f"ControlPort 127.0.0.1:{control_port}",
                "CookieAuthentication 1",
                "UseBridges 1",
                bridge_line,
                "ClientTransportPlugin front exec /wfdef/obfs4proxy/obfs4proxy",
                "",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run([args.tor_bin, "-f", str(torrc)], check=True)
    deadline = time.time() + args.bootstrap_timeout
    tor_log = data_dir / "tor.log"
    while time.time() < deadline:
        if tor_log.exists() and "Bootstrapped 100% (done): Done" in tor_log.read_text(errors="replace"):
            return
        time.sleep(1)
    raise TimeoutError(f"client Tor did not bootstrap within {args.bootstrap_timeout}s")


def stop_tor(data_dir):
    pid_path = data_dir / "tor.pid"
    if not pid_path.exists():
        return
    try:
        pid = int(pid_path.read_text().strip())
    except ValueError:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.5)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def curl_visit(url, socks_port, proxy_user, visit_dir, attempt, connect_timeout, max_time):
    headers = visit_dir / f"attempt_{attempt}_headers.txt"
    body = visit_dir / f"attempt_{attempt}_response.body"
    metrics = visit_dir / f"attempt_{attempt}_curl_metrics.txt"
    stderr_path = visit_dir / f"attempt_{attempt}_curl.stderr"
    cmd = [
        "curl",
        "--socks5-hostname",
        f"127.0.0.1:{socks_port}",
        "--proxy-user",
        proxy_user,
        "--connect-timeout",
        str(connect_timeout),
        "--max-time",
        str(max_time),
        "--max-redirs",
        "8",
        "-L",
        "--compressed",
        "-A",
        TOR_BROWSER_UA,
        "-H",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "-H",
        "Accept-Language: en-US,en;q=0.9",
        "-D",
        str(headers),
        "-o",
        str(body),
        "-sS",
        "-w",
        "\n".join(
            [
                "http_code=%{http_code}",
                "url_effective=%{url_effective}",
                "content_type=%{content_type}",
                "remote_ip=%{remote_ip}",
                "size_download=%{size_download}",
                "speed_download=%{speed_download}",
                "num_redirects=%{num_redirects}",
                "num_connects=%{num_connects}",
                "time_namelookup=%{time_namelookup}",
                "time_connect=%{time_connect}",
                "time_appconnect=%{time_appconnect}",
                "time_pretransfer=%{time_pretransfer}",
                "time_starttransfer=%{time_starttransfer}",
                "time_total=%{time_total}",
                "",
            ]
        ),
        url,
    ]
    started = time.time()
    started_at = utc_now()
    with metrics.open("w", encoding="utf-8") as stdout, stderr_path.open("w", encoding="utf-8") as stderr:
        proc = subprocess.run(cmd, text=True, stdout=stdout, stderr=stderr, check=False)
    ended_at = utc_now()
    wall_time = time.time() - started
    parsed = parse_key_values(metrics.read_text(errors="replace") if metrics.exists() else "")
    err = stderr_path.read_text(errors="replace").strip().replace("\n", " ")[:500] if stderr_path.exists() else ""
    return {
        "curl_exit": proc.returncode,
        "http_code": as_int(parsed.get("http_code"), 0),
        "final_url": parsed.get("url_effective", ""),
        "content_type": parsed.get("content_type", ""),
        "download_bytes": as_int(parsed.get("size_download"), 0),
        "speed_download_Bps": parsed.get("speed_download", ""),
        "remote_ip": parsed.get("remote_ip", ""),
        "num_redirects": parsed.get("num_redirects", ""),
        "num_connects": parsed.get("num_connects", ""),
        "time_namelookup_s": parsed.get("time_namelookup", ""),
        "time_connect_s": parsed.get("time_connect", ""),
        "time_appconnect_s": parsed.get("time_appconnect", ""),
        "time_pretransfer_s": parsed.get("time_pretransfer", ""),
        "time_starttransfer_s": parsed.get("time_starttransfer", ""),
        "time_total_s": parsed.get("time_total", ""),
        "flow_completion_time_s": parsed.get("time_total", ""),
        "wall_time_s": f"{wall_time:.6f}",
        "started_at": started_at,
        "ended_at": ended_at,
        "error": err,
        "body_path": str(body),
    }


def start_tcpdump(visit_dir, attempt, bridge_ip, bridge_port):
    pcap = visit_dir / f"attempt_{attempt}_client_to_bridge_front.pcap"
    stdout = (visit_dir / f"attempt_{attempt}_tcpdump.stdout").open("w", encoding="utf-8")
    stderr = (visit_dir / f"attempt_{attempt}_tcpdump.stderr").open("w", encoding="utf-8")
    proc = subprocess.Popen(
        ["tcpdump", "-i", "any", "-U", "-w", str(pcap), "host", bridge_ip, "and", "port", str(bridge_port)],
        stdout=stdout,
        stderr=stderr,
        text=True,
    )
    time.sleep(1)
    status = "started"
    if proc.poll() is not None:
        status = "exited_early"
    return proc, pcap, stdout, stderr, status


def stop_tcpdump(proc, stdout, stderr):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    stdout.close()
    stderr.close()


def run_visit(row, args, result_dir):
    rank = row["rank"]
    visit_dir = result_dir / "visits" / safe_slug(rank, row["site_domain"])
    visit_dir.mkdir(parents=True, exist_ok=True)
    best = None
    attempts_used = 0
    for attempt in range(1, args.attempts + 1):
        attempts_used = attempt
        before = read_nstat(visit_dir / f"attempt_{attempt}_nstat_before.txt")
        tcpdump_proc, pcap, tcpdump_stdout, tcpdump_stderr, tcpdump_status = start_tcpdump(
            visit_dir, attempt, args.bridge_ip, 34000
        )
        curl_result = None
        try:
            proxy_user = f"wfdef{rank}_{attempt}:site"
            curl_result = curl_visit(
                row["url"],
                args.socks_port,
                proxy_user,
                visit_dir,
                attempt,
                args.connect_timeout,
                args.max_time,
            )
        finally:
            time.sleep(args.post_visit_hold)
            stop_tcpdump(tcpdump_proc, tcpdump_stdout, tcpdump_stderr)
        after = read_nstat(visit_dir / f"attempt_{attempt}_nstat_after.txt")
        deltas = nstat_delta(before, after)
        pcap_json = visit_dir / f"attempt_{attempt}_pcap_metrics.json"
        pcap_summary = summarize_pcap(pcap, args.bridge_ip, 34000, pcap_json)
        curl_result = curl_result or {}
        accessible = (
            curl_result.get("curl_exit") == 0
            and 200 <= curl_result.get("http_code", 0) < 400
            and curl_result.get("download_bytes", 0) >= args.min_download_bytes
        )
        candidate = {
            **row,
            **curl_result,
            "accessible": "1" if accessible else "0",
            "attempts": attempts_used,
            "successful_attempt": attempt if accessible else "",
            "trace_pcap": str(pcap),
            "visit_dir": str(visit_dir),
            "tcpdump_status": tcpdump_status,
        }
        for key, value in deltas.items():
            candidate[f"nstat_{key}"] = value
        candidate.update(pcap_summary)
        (visit_dir / f"attempt_{attempt}_metrics.json").write_text(
            json.dumps(candidate, indent=2, sort_keys=True), encoding="utf-8"
        )
        best = candidate
        if accessible:
            break
        time.sleep(args.retry_sleep)
    if best:
        best["attempts"] = attempts_used
    return best


def copy_tor_artifacts(data_dir, result_dir):
    tor_log = data_dir / "tor.log"
    if tor_log.exists():
        shutil.copy2(tor_log, result_dir / "tor_client.log")
    pt_state = data_dir / "pt_state"
    if pt_state.exists():
        dst = result_dir / "pt_state"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(pt_state, dst)


def write_summary(result_dir, rows, started_at):
    finished_at = utc_now()
    accessible = [row for row in rows if row.get("accessible") == "1"]
    fcts = [as_float(row.get("flow_completion_time_s")) for row in accessible]
    fcts = [value for value in fcts if value is not None]
    retrans = [as_int(row.get("nstat_TcpRetransSegs"), 0) for row in rows]
    outsegs = [as_int(row.get("nstat_TcpOutSegs"), 0) for row in rows]
    packet_counts = [as_int(row.get("pcap_packet_count"), 0) for row in rows]
    summary = {
        "started_at": started_at,
        "finished_at": finished_at,
        "attempted_urls": len(rows),
        "accessible_urls": len(accessible),
        "failed_urls": len(rows) - len(accessible),
        "mean_flow_completion_time_s": statistics.mean(fcts) if fcts else None,
        "median_flow_completion_time_s": statistics.median(fcts) if fcts else None,
        "p95_flow_completion_time_s": statistics.quantiles(fcts, n=20)[18] if len(fcts) >= 20 else None,
        "total_nstat_tcp_retranssegs": sum(retrans),
        "total_nstat_tcp_outsegs": sum(outsegs),
        "aggregate_tcp_retrans_per_outseg": (sum(retrans) / sum(outsegs)) if sum(outsegs) else None,
        "total_pcap_packets": sum(packet_counts),
        "metrics_csv": str(result_dir / "visit_metrics.csv"),
        "manifest_jsonl": str(result_dir / "manifest.jsonl"),
    }
    (result_dir / "run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [
        "# FRONT URL Batch Summary",
        "",
        f"- started_at: {started_at}",
        f"- finished_at: {finished_at}",
        f"- attempted_urls: {summary['attempted_urls']}",
        f"- accessible_urls: {summary['accessible_urls']}",
        f"- failed_urls: {summary['failed_urls']}",
        f"- mean_flow_completion_time_s: {summary['mean_flow_completion_time_s']}",
        f"- median_flow_completion_time_s: {summary['median_flow_completion_time_s']}",
        f"- p95_flow_completion_time_s: {summary['p95_flow_completion_time_s']}",
        f"- total_nstat_tcp_retranssegs: {summary['total_nstat_tcp_retranssegs']}",
        f"- aggregate_tcp_retrans_per_outseg: {summary['aggregate_tcp_retrans_per_outseg']}",
        f"- total_pcap_packets: {summary['total_pcap_packets']}",
        "",
        "Per-URL rows are in `visit_metrics.csv`; packet traces are under `visits/*/*.pcap`.",
        "",
    ]
    (result_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--bridge-ip", required=True)
    parser.add_argument("--bridge-fingerprint", required=True)
    parser.add_argument("--front-args-b64", default="")
    parser.add_argument("--target", type=int, default=100)
    parser.add_argument("--attempts", type=int, default=2)
    parser.add_argument("--connect-timeout", type=int, default=45)
    parser.add_argument("--max-time", type=int, default=180)
    parser.add_argument("--bootstrap-timeout", type=int, default=600)
    parser.add_argument("--post-visit-hold", type=float, default=2.0)
    parser.add_argument("--retry-sleep", type=float, default=5.0)
    parser.add_argument("--min-download-bytes", type=int, default=512)
    parser.add_argument("--socks-port", type=int, default=19250)
    parser.add_argument("--control-port", type=int, default=19251)
    parser.add_argument("--tor-bin", default="/usr/bin/tor")
    args = parser.parse_args()

    started_at = utc_now()
    rows = load_rows(args.input, args.target)
    args.result_dir.mkdir(parents=True, exist_ok=True)
    base_dir = Path("/home/vagrant/wfdef-lab/front-url-batch-client")
    data_dir = base_dir / "data"

    run_quiet(["pkill", "-f", f"DataDirectory {data_dir}"])
    run_quiet(["fuser", "-k", f"{args.socks_port}/tcp"])
    run_quiet(["fuser", "-k", f"{args.control_port}/tcp"])
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    completed = []
    manifest = args.result_dir / "manifest.jsonl"
    csv_path = args.result_dir / "visit_metrics.csv"
    try:
        start_tor(args, data_dir, args.result_dir)
        check_dir = args.result_dir / "tor_check"
        check_dir.mkdir(exist_ok=True)
        check = curl_visit(
            "https://check.torproject.org/api/ip",
            args.socks_port,
            "wfdefcheck:site",
            check_dir,
            1,
            30,
            90,
        )
        (args.result_dir / "check_tor_result.json").write_text(json.dumps(check, indent=2), encoding="utf-8")
        for row in rows:
            result = run_visit(row, args, args.result_dir)
            completed.append(result)
            with manifest.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(result, sort_keys=True) + "\n")
            write_csv(csv_path, completed)
            print(
                f"rank={result['rank']} accessible={result['accessible']} "
                f"http={result.get('http_code')} fct={result.get('flow_completion_time_s')} "
                f"retrans={result.get('nstat_TcpRetransSegs')} url={result['url']}",
                flush=True,
            )
    finally:
        copy_tor_artifacts(data_dir, args.result_dir)
        stop_tor(data_dir)
        if completed:
            write_csv(csv_path, completed)
            write_summary(args.result_dir, completed, started_at)

    return 0


if __name__ == "__main__":
    sys.exit(main())
