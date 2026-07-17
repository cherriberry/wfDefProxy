#!/usr/bin/env python3
import argparse
import csv
import json
import multiprocessing
import os
import queue
import signal
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from selenium import webdriver
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.remote_connection import FirefoxRemoteConnection
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.remote.client_config import ClientConfig

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from client_batch_front_urls import (  # noqa: E402
    NSTAT_KEYS,
    copy_tor_artifacts,
    load_rows,
    nstat_delta,
    read_nstat,
    run_quiet,
    safe_slug,
    start_tcpdump,
    start_tor,
    stop_tcpdump,
    stop_tor,
    summarize_pcap,
)


BLOCK_PATTERNS = [
    "403 forbidden",
    "access denied",
    "request blocked",
    "you have been blocked",
    "not allowed",
    "captcha",
    "verify you are human",
    "checking your browser",
    "attention required",
]


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def find_firefox(tbb_dir):
    candidates = [
        tbb_dir / "Browser" / "firefox",
        tbb_dir / "Browser" / "firefox.real",
        tbb_dir / "firefox",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"Could not find Firefox binary under {tbb_dir}")


def find_profile(tbb_dir):
    candidates = [
        tbb_dir / "Browser" / "TorBrowser" / "Data" / "Browser" / "profile.default",
        tbb_dir / "TorBrowser" / "Data" / "Browser" / "profile.default",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"Could not find Tor Browser profile.default under {tbb_dir}")


def reset_tbb_copy(template_dir, work_dir):
    work_dir.parent.mkdir(parents=True, exist_ok=True)
    if work_dir.exists():
        subprocess.run(["rsync", "-a", "--delete", f"{template_dir}/", f"{work_dir}/"], check=True)
    else:
        subprocess.run(["rsync", "-a", f"{template_dir}/", f"{work_dir}/"], check=True)


def configure_profile(profile_dir, socks_port, control_port):
    user_js = profile_dir / "user.js"
    user_js.write_text(
        "\n".join(
            [
                'user_pref("network.proxy.type", 1);',
                'user_pref("network.proxy.socks", "127.0.0.1");',
                f'user_pref("network.proxy.socks_port", {socks_port});',
                'user_pref("network.proxy.socks_version", 5);',
                'user_pref("network.proxy.socks_remote_dns", true);',
                'user_pref("extensions.torlauncher.start_tor", false);',
                'user_pref("extensions.torlauncher.prompt_at_startup", false);',
                'user_pref("extensions.torlauncher.control_host", "127.0.0.1");',
                f'user_pref("extensions.torlauncher.control_port", {control_port});',
                'user_pref("extensions.torbutton.inserted_button", true);',
                'user_pref("extensions.torbutton.launch_warning", false);',
                'user_pref("extensions.torbutton.loglevel", 2);',
                'user_pref("extensions.torbutton.logmethod", 0);',
                'user_pref("browser.cache.disk.enable", false);',
                'user_pref("browser.cache.memory.enable", false);',
                'user_pref("browser.sessionstore.resume_from_crash", false);',
                'user_pref("browser.startup.page", 0);',
                'user_pref("browser.startup.homepage", "about:blank");',
                'user_pref("browser.startup.homepage_override.mstone", "ignore");',
                'user_pref("browser.aboutwelcome.enabled", false);',
                'user_pref("datareporting.healthreport.uploadEnabled", false);',
                'user_pref("toolkit.telemetry.enabled", false);',
                'user_pref("startup.homepage_welcome_url", "about:blank");',
                'user_pref("browser.shell.checkDefaultBrowser", false);',
                'user_pref("layers.acceleration.disabled", true);',
                'user_pref("gfx.webrender.all", false);',
                'user_pref("gfx.webrender.software", false);',
                'user_pref("media.hardware-video-decoding.enabled", false);',
                "",
            ]
        ),
        encoding="utf-8",
    )


def start_xvfb(visit_dir):
    for display_no in range(90, 120):
        display = f":{display_no}"
        log_path = visit_dir / f"xvfb_{display_no}.log"
        log_fh = log_path.open("w", encoding="utf-8")
        proc = subprocess.Popen(
            ["Xvfb", display, "-screen", "0", "1280x900x24", "-nolisten", "tcp"],
            stdout=log_fh,
            stderr=log_fh,
        )
        time.sleep(0.5)
        if proc.poll() is None:
            return proc, log_fh, display
        log_fh.close()
    return None, None, ""


def stop_xvfb(proc, log_fh):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    if log_fh is not None:
        log_fh.close()


class BrowserStartupTimeout(Exception):
    pass


def raise_browser_startup_timeout(signum, frame):
    raise BrowserStartupTimeout("browser startup timed out")


class PageLoadHardTimeout(Exception):
    pass


def raise_page_load_hard_timeout(signum, frame):
    raise PageLoadHardTimeout("page load hard timeout")


def blocked_heuristic(title, body_text):
    text = f"{title}\n{body_text[:4000]}".lower()
    return any(pattern in text for pattern in BLOCK_PATTERNS)


def run_browser_visit(row, args, visit_dir):
    template_dir = Path(args.tbb_template)
    work_dir = visit_dir / "tor-browser-work"
    reset_tbb_copy(template_dir, work_dir)
    firefox_bin = find_firefox(work_dir)
    profile_dir = find_profile(work_dir)
    configure_profile(profile_dir, args.socks_port, args.control_port)

    gecko_log = visit_dir / "geckodriver.log"
    screenshot = visit_dir / "final.png"
    options = Options()
    options.binary_location = str(firefox_bin)
    options.add_argument("-no-remote")
    options.add_argument("-profile")
    options.add_argument(str(profile_dir))

    env = os.environ.copy()
    xvfb_proc, xvfb_log_fh, display = start_xvfb(visit_dir)
    if display:
        env["DISPLAY"] = display
    env["TOR_PROVIDER"] = "none"
    env["GSETTINGS_BACKEND"] = "memory"
    env["MOZ_ENABLE_WAYLAND"] = "0"
    env["MOZ_WEBRENDER"] = "0"
    env["LIBGL_ALWAYS_SOFTWARE"] = "1"
    service = Service(executable_path=args.geckodriver, log_output=str(gecko_log), env=env)

    result = {
        "page_loaded": "0",
        "page_timeout": "0",
        "browser_accessible": "0",
        "blocked_by_page_heuristic": "0",
        "document_ready_state": "",
        "title": "",
        "current_url": "",
        "body_text_bytes": "",
        "html_bytes": "",
        "page_load_time_s": "",
        "post_load_wait_s": args.post_load_wait,
        "browser_startup_timeout_s": args.browser_startup_timeout,
        "selenium_read_timeout_s": args.selenium_read_timeout,
        "browser_visit_hard_timeout_s": args.browser_visit_hard_timeout,
        "browser_visit_wall_time_s": "",
        "flow_completion_time_s": "",
        "screenshot": str(screenshot),
        "browser_error": "",
    }
    started = time.monotonic()
    driver = None
    previous_signal_handler = None
    force_kill_browser = False
    try:
        previous_signal_handler = signal.signal(signal.SIGALRM, raise_browser_startup_timeout)
        signal.setitimer(signal.ITIMER_REAL, args.browser_startup_timeout)
        service.start()
        client_config = ClientConfig(
            remote_server_addr=service.service_url,
            keep_alive=True,
            timeout=args.selenium_read_timeout,
        )
        executor = FirefoxRemoteConnection(
            remote_server_addr=service.service_url,
            keep_alive=True,
            ignore_proxy=options._ignore_local_proxy,
            client_config=client_config,
        )
        driver = webdriver.Remote(command_executor=executor, options=options)
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_signal_handler)
        previous_signal_handler = None
        driver.set_page_load_timeout(args.page_load_timeout)
        load_start = time.monotonic()
        try:
            previous_signal_handler = signal.signal(signal.SIGALRM, raise_page_load_hard_timeout)
            signal.setitimer(signal.ITIMER_REAL, args.page_load_timeout)
            driver.get(row["url"])
            result["page_loaded"] = "1"
            result["page_load_time_s"] = f"{time.monotonic() - load_start:.6f}"
            result["flow_completion_time_s"] = result["page_load_time_s"]
        except (TimeoutException, PageLoadHardTimeout) as exc:
            result["page_timeout"] = "1"
            result["page_load_time_s"] = f"{time.monotonic() - load_start:.6f}"
            result["flow_completion_time_s"] = result["page_load_time_s"]
            if isinstance(exc, PageLoadHardTimeout):
                force_kill_browser = True
                result["browser_error"] = f"hard page load timeout after {args.page_load_timeout}s"
            else:
                result["browser_error"] = str(exc).splitlines()[0][:500]
                try:
                    driver.execute_script("window.stop();")
                except WebDriverException:
                    pass
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous_signal_handler is not None:
                signal.signal(signal.SIGALRM, previous_signal_handler)
                previous_signal_handler = None

        if not force_kill_browser:
            try:
                result["document_ready_state"] = driver.execute_script("return document.readyState") or ""
            except WebDriverException:
                pass
            try:
                result["title"] = driver.title or ""
            except WebDriverException:
                pass
            try:
                result["current_url"] = driver.current_url or ""
            except WebDriverException:
                pass
            body_text = ""
            html = ""
            try:
                body_text = driver.execute_script("return document.body ? document.body.innerText : ''") or ""
                result["body_text_bytes"] = len(body_text.encode("utf-8", errors="ignore"))
            except WebDriverException:
                result["body_text_bytes"] = 0
            try:
                html = driver.page_source or ""
                result["html_bytes"] = len(html.encode("utf-8", errors="ignore"))
                (visit_dir / "page_source.html").write_text(html, encoding="utf-8", errors="replace")
            except WebDriverException:
                result["html_bytes"] = 0
            result["blocked_by_page_heuristic"] = "1" if blocked_heuristic(result["title"], body_text) else "0"
            if result["page_loaded"] == "1" and result["blocked_by_page_heuristic"] == "0" and as_int(result["html_bytes"]) >= args.min_html_bytes:
                result["browser_accessible"] = "1"

        time.sleep(args.post_load_wait)
        if not force_kill_browser:
            try:
                driver.save_screenshot(str(screenshot))
            except WebDriverException:
                result["screenshot"] = ""
        else:
            result["screenshot"] = ""
    except Exception as exc:
        result["browser_error"] = str(exc).splitlines()[0][:500]
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous_signal_handler is not None:
                signal.signal(signal.SIGALRM, previous_signal_handler)
        except ValueError:
            pass
        if force_kill_browser:
            run_quiet(["pkill", "-f", str(work_dir)])
        if driver is not None and not force_kill_browser:
            try:
                driver.quit()
            except WebDriverException:
                pass
        try:
            service.stop()
        except Exception:
            pass
        run_quiet(["pkill", "-f", str(work_dir)])
        stop_xvfb(xvfb_proc, xvfb_log_fh)
        result["browser_visit_wall_time_s"] = f"{time.monotonic() - started:.6f}"
    return result


def browser_timeout_result(args, visit_dir, started, reason):
    return {
        "page_loaded": "0",
        "page_timeout": "1",
        "browser_accessible": "0",
        "blocked_by_page_heuristic": "0",
        "document_ready_state": "",
        "title": "",
        "current_url": "",
        "body_text_bytes": "",
        "html_bytes": "",
        "page_load_time_s": f"{args.page_load_timeout:.6f}",
        "post_load_wait_s": args.post_load_wait,
        "browser_startup_timeout_s": args.browser_startup_timeout,
        "selenium_read_timeout_s": args.selenium_read_timeout,
        "browser_visit_hard_timeout_s": args.browser_visit_hard_timeout,
        "browser_visit_wall_time_s": f"{time.monotonic() - started:.6f}",
        "flow_completion_time_s": f"{args.page_load_timeout:.6f}",
        "screenshot": "",
        "browser_error": reason[:500],
    }


def browser_visit_child(row, args, visit_dir, result_queue):
    result_queue.put(run_browser_visit(row, args, visit_dir))


def cleanup_browser_processes(visit_dir, args):
    work_dir = visit_dir / "tor-browser-work"
    run_quiet(["pkill", "-f", str(work_dir)])
    run_quiet(["pkill", "-f", args.geckodriver])
    run_quiet(["pkill", "-f", "Xvfb :"])


def run_browser_visit_with_timeout(row, args, visit_dir):
    if args.browser_visit_hard_timeout <= 0:
        return run_browser_visit(row, args, visit_dir)

    started = time.monotonic()
    ctx = multiprocessing.get_context("fork")
    result_queue = ctx.Queue(maxsize=1)
    proc = ctx.Process(target=browser_visit_child, args=(row, args, visit_dir, result_queue))
    proc.start()
    proc.join(args.browser_visit_hard_timeout)
    if proc.is_alive():
        proc.terminate()
        proc.join(10)
        if proc.is_alive():
            proc.kill()
            proc.join(5)
        cleanup_browser_processes(visit_dir, args)
        return browser_timeout_result(
            args,
            visit_dir,
            started,
            f"browser visit hard timeout after {args.browser_visit_hard_timeout}s",
        )

    try:
        return result_queue.get(timeout=10)
    except queue.Empty:
        cleanup_browser_processes(visit_dir, args)
        return browser_timeout_result(
            args,
            visit_dir,
            started,
            f"browser visit child exited with code {proc.exitcode} before returning metrics",
        )


def write_csv(path, rows):
    base_fields = [
        "rank",
        "source_index",
        "source_order",
        "url",
        "site_domain",
        "host",
        "browser_accessible",
        "page_loaded",
        "page_timeout",
        "blocked_by_page_heuristic",
        "document_ready_state",
        "title",
        "current_url",
        "body_text_bytes",
        "html_bytes",
        "page_load_time_s",
        "post_load_wait_s",
        "browser_startup_timeout_s",
        "selenium_read_timeout_s",
        "browser_visit_hard_timeout_s",
        "browser_visit_wall_time_s",
        "flow_completion_time_s",
        "started_at",
        "ended_at",
        "trace_pcap",
        "visit_dir",
        "tcpdump_status",
        "screenshot",
        "browser_error",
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


def run_visit(row, args, result_dir):
    visit_dir = result_dir / "visits" / safe_slug(row["rank"], row["site_domain"])
    visit_dir.mkdir(parents=True, exist_ok=True)
    started_at = utc_now()
    before = read_nstat(visit_dir / "nstat_before.txt")
    tcpdump_proc, pcap, tcpdump_stdout, tcpdump_stderr, tcpdump_status = start_tcpdump(visit_dir, 1, args.bridge_ip, 34000)
    browser_result = None
    try:
        browser_result = run_browser_visit_with_timeout(row, args, visit_dir)
    finally:
        time.sleep(args.post_capture_hold)
        stop_tcpdump(tcpdump_proc, tcpdump_stdout, tcpdump_stderr)
    ended_at = utc_now()
    after = read_nstat(visit_dir / "nstat_after.txt")
    deltas = nstat_delta(before, after)
    pcap_summary = summarize_pcap(pcap, args.bridge_ip, 34000, visit_dir / "pcap_metrics.json")
    result = {
        **row,
        **(browser_result or {}),
        "started_at": started_at,
        "ended_at": ended_at,
        "trace_pcap": str(pcap),
        "visit_dir": str(visit_dir),
        "tcpdump_status": tcpdump_status,
    }
    for key, value in deltas.items():
        result[f"nstat_{key}"] = value
    result.update(pcap_summary)
    (visit_dir / "metrics.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    if args.discard_runtime_copy and (visit_dir / "tor-browser-work").exists():
        shutil.rmtree(visit_dir / "tor-browser-work", ignore_errors=True)
    return result


def write_summary(result_dir, rows, started_at, args):
    finished_at = utc_now()
    accessible = [row for row in rows if row.get("browser_accessible") == "1"]
    loaded = [row for row in rows if row.get("page_loaded") == "1"]
    blocked = [row for row in rows if row.get("blocked_by_page_heuristic") == "1"]
    timeouts = [row for row in rows if row.get("page_timeout") == "1"]
    fcts = [as_float(row.get("flow_completion_time_s")) for row in accessible]
    fcts = [value for value in fcts if value is not None]
    retrans = [as_int(row.get("nstat_TcpRetransSegs"), 0) for row in rows]
    outsegs = [as_int(row.get("nstat_TcpOutSegs"), 0) for row in rows]
    summary = {
        "standard": "Tor Browser Bundle fresh reset, max 70s page load, 5s post-load wait, browser closed after visit",
        "started_at": started_at,
        "finished_at": finished_at,
        "attempted_urls": len(rows),
        "page_loaded_urls": len(loaded),
        "browser_accessible_urls": len(accessible),
        "blocked_by_page_heuristic_urls": len(blocked),
        "page_timeout_urls": len(timeouts),
        "mean_flow_completion_time_s": statistics.mean(fcts) if fcts else None,
        "median_flow_completion_time_s": statistics.median(fcts) if fcts else None,
        "p95_flow_completion_time_s": statistics.quantiles(fcts, n=20)[18] if len(fcts) >= 20 else None,
        "total_nstat_tcp_retranssegs": sum(retrans),
        "total_nstat_tcp_outsegs": sum(outsegs),
        "aggregate_tcp_retrans_per_outseg": (sum(retrans) / sum(outsegs)) if sum(outsegs) else None,
        "total_pcap_packets": sum(as_int(row.get("pcap_packet_count"), 0) for row in rows),
        "page_load_timeout_s": args.page_load_timeout,
        "post_load_wait_s": args.post_load_wait,
        "browser_visit_hard_timeout_s": args.browser_visit_hard_timeout,
        "metrics_csv": str(result_dir / "browser_metrics.csv"),
        "stop_after_accessible": args.stop_after_accessible,
        "selected_output": str(args.selected_output) if args.selected_output else "",
    }
    (result_dir / "run_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [
        "# FRONT TBB URL Batch Summary",
        "",
        f"- standard: {summary['standard']}",
        f"- attempted_urls: {summary['attempted_urls']}",
        f"- page_loaded_urls: {summary['page_loaded_urls']}",
        f"- browser_accessible_urls: {summary['browser_accessible_urls']}",
        f"- blocked_by_page_heuristic_urls: {summary['blocked_by_page_heuristic_urls']}",
        f"- page_timeout_urls: {summary['page_timeout_urls']}",
        f"- mean_flow_completion_time_s: {summary['mean_flow_completion_time_s']}",
        f"- median_flow_completion_time_s: {summary['median_flow_completion_time_s']}",
        f"- p95_flow_completion_time_s: {summary['p95_flow_completion_time_s']}",
        f"- total_nstat_tcp_retranssegs: {summary['total_nstat_tcp_retranssegs']}",
        f"- aggregate_tcp_retrans_per_outseg: {summary['aggregate_tcp_retrans_per_outseg']}",
        f"- total_pcap_packets: {summary['total_pcap_packets']}",
        "",
        "Per-URL rows are in `browser_metrics.csv`; packet traces are under `visits/*/*.pcap`.",
        "",
    ]
    (result_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")


def write_selected_urls(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    selected = [row for row in rows if row.get("browser_accessible") == "1"]
    fields = [
        "selected_order",
        "rank",
        "source_index",
        "source_order",
        "URL",
        "site_domain",
        "host",
        "flow_completion_time_s",
        "page_load_time_s",
        "document_ready_state",
        "title",
        "current_url",
        "html_bytes",
        "body_text_bytes",
        "nstat_TcpRetransSegs",
        "nstat_TcpOutSegs",
        "pcap_packet_count",
        "pcap_bytes",
        "trace_pcap",
        "visit_dir",
    ]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for idx, row in enumerate(selected, start=1):
            writer.writerow(
                {
                    "selected_order": idx,
                    "rank": row.get("rank", ""),
                    "source_index": row.get("source_index", ""),
                    "source_order": row.get("source_order", ""),
                    "URL": row.get("url", ""),
                    "site_domain": row.get("site_domain", ""),
                    "host": row.get("host", ""),
                    "flow_completion_time_s": row.get("flow_completion_time_s", ""),
                    "page_load_time_s": row.get("page_load_time_s", ""),
                    "document_ready_state": row.get("document_ready_state", ""),
                    "title": row.get("title", ""),
                    "current_url": row.get("current_url", ""),
                    "html_bytes": row.get("html_bytes", ""),
                    "body_text_bytes": row.get("body_text_bytes", ""),
                    "nstat_TcpRetransSegs": row.get("nstat_TcpRetransSegs", ""),
                    "nstat_TcpOutSegs": row.get("nstat_TcpOutSegs", ""),
                    "pcap_packet_count": row.get("pcap_packet_count", ""),
                    "pcap_bytes": row.get("pcap_bytes", ""),
                    "trace_pcap": row.get("trace_pcap", ""),
                    "visit_dir": row.get("visit_dir", ""),
                }
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--result-dir", required=True, type=Path)
    parser.add_argument("--bridge-ip", required=True)
    parser.add_argument("--bridge-fingerprint", required=True)
    parser.add_argument("--front-args-b64", default="")
    parser.add_argument("--target", type=int, default=100)
    parser.add_argument("--page-load-timeout", type=int, default=70)
    parser.add_argument("--browser-startup-timeout", type=int, default=90)
    parser.add_argument("--selenium-read-timeout", type=int, default=240)
    parser.add_argument("--browser-visit-hard-timeout", type=int, default=330)
    parser.add_argument("--post-load-wait", type=float, default=5.0)
    parser.add_argument("--post-capture-hold", type=float, default=1.0)
    parser.add_argument("--min-html-bytes", type=int, default=512)
    parser.add_argument("--bootstrap-timeout", type=int, default=600)
    parser.add_argument("--socks-port", type=int, default=19350)
    parser.add_argument("--control-port", type=int, default=19351)
    parser.add_argument("--tor-bin", default="/usr/bin/tor")
    parser.add_argument("--tbb-template", default="/home/vagrant/wfdef-lab/tbb/template/tor-browser")
    parser.add_argument("--geckodriver", default="/home/vagrant/wfdef-lab/tbb/geckodriver/geckodriver")
    parser.add_argument("--discard-runtime-copy", action="store_true")
    parser.add_argument("--stop-after-accessible", type=int, default=0)
    parser.add_argument("--selected-output", type=Path)
    args = parser.parse_args()

    started_at = utc_now()
    rows = load_rows(args.input, args.target)
    args.result_dir.mkdir(parents=True, exist_ok=True)
    base_dir = Path("/home/vagrant/wfdef-lab/front-tbb-batch-client")
    data_dir = base_dir / "data"
    run_quiet(["pkill", "-f", f"DataDirectory {data_dir}"])
    run_quiet(["fuser", "-k", f"{args.socks_port}/tcp"])
    run_quiet(["fuser", "-k", f"{args.control_port}/tcp"])
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    completed = []
    manifest = args.result_dir / "manifest.jsonl"
    csv_path = args.result_dir / "browser_metrics.csv"
    try:
        start_tor(args, data_dir, args.result_dir)
        for row in rows:
            result = run_visit(row, args, args.result_dir)
            completed.append(result)
            with manifest.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(result, sort_keys=True) + "\n")
            write_csv(csv_path, completed)
            if args.selected_output:
                write_selected_urls(args.selected_output, completed)
            print(
                f"rank={result['rank']} browser_accessible={result.get('browser_accessible')} "
                f"loaded={result.get('page_loaded')} timeout={result.get('page_timeout')} "
                f"blocked={result.get('blocked_by_page_heuristic')} "
                f"load={result.get('page_load_time_s')} retrans={result.get('nstat_TcpRetransSegs')} "
                f"url={result['url']}",
                flush=True,
            )
            if args.stop_after_accessible and sum(row.get("browser_accessible") == "1" for row in completed) >= args.stop_after_accessible:
                break
    finally:
        copy_tor_artifacts(data_dir, args.result_dir)
        stop_tor(data_dir)
        if completed:
            write_csv(csv_path, completed)
            if args.selected_output:
                write_selected_urls(args.selected_output, completed)
            write_summary(args.result_dir, completed, started_at, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
