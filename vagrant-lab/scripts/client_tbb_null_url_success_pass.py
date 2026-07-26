#!/usr/bin/env python3
import argparse
import csv
import json
import os
import shutil
import signal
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

from client_tbb_null_url_success import (
    as_int,
    blocked_heuristic,
    check_tor_socks,
    copy_tor_artifacts,
    find_firefox,
    find_profile,
    load_rows,
    probe_png_content,
    safe_slug,
    start_tor,
    stop_tor,
    write_per_url_csv,
    write_top_csv,
)


class BrowserStartupTimeout(Exception):
    pass


class PageLoadHardTimeout(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def raise_browser_startup_timeout(signum, frame):
    raise BrowserStartupTimeout('browser startup timed out')


def raise_page_load_hard_timeout(signum, frame):
    raise PageLoadHardTimeout('page load hard timeout')


def run_quiet(cmd):
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def reset_profile_copy(template_profile, profile_dir):
    if profile_dir.exists():
        shutil.rmtree(profile_dir)
    profile_dir.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['rsync', '-a', f'{template_profile}/', f'{profile_dir}/'], check=True)


def configure_pass_profile(profile_dir, socks_port, control_port):
    user_js = profile_dir / 'user.js'
    user_js.write_text(
        '\n'.join(
            [
                'user_pref("network.proxy.type", 1);',
                'user_pref("network.proxy.socks", "127.0.0.1");',
                f'user_pref("network.proxy.socks_port", {socks_port});',
                'user_pref("network.proxy.socks_version", 5);',
                'user_pref("network.proxy.socks_remote_dns", true);',
                'user_pref("network.proxy.no_proxies_on", "");',
                'user_pref("extensions.torlauncher.start_tor", false);',
                'user_pref("extensions.torlauncher.prompt_at_startup", false);',
                'user_pref("extensions.torlauncher.control_host", "127.0.0.1");',
                f'user_pref("extensions.torlauncher.control_port", {control_port});',
                'user_pref("extensions.torbutton.launch_warning", false);',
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
                'user_pref("marionette.enabled", true);',
                'user_pref("devtools.debugger.remote-enabled", true);',
                'user_pref("devtools.chrome.enabled", true);',
                'user_pref("layers.acceleration.disabled", true);',
                'user_pref("gfx.webrender.all", false);',
                'user_pref("gfx.webrender.software", false);',
                'user_pref("media.hardware-video-decoding.enabled", false);',
                '',
            ]
        ),
        encoding='utf-8',
    )


def attempt_fields():
    return [
        'source_index',
        'source_order',
        'url',
        'site_domain',
        'host',
        'visit_no',
        'pass_no',
        'success',
        'page_loaded',
        'page_timeout',
        'blocked_by_page_heuristic',
        'failure_scope',
        'failure_phase',
        'document_ready_state',
        'title',
        'current_url',
        'body_text_bytes',
        'html_bytes',
        'page_load_time_s',
        'post_load_wait_s',
        'visit_wall_time_s',
        'started_at',
        'ended_at',
        'screenshot',
        'screenshot_bytes',
        'screenshot_width',
        'screenshot_height',
        'screenshot_has_content',
        'screenshot_probe_error',
        'browser_error',
    ]


def write_attempt_csv(path, rows):
    fields = attempt_fields()
    with path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, '') for key in fields})


def load_attempt_csv(path):
    if not path.exists():
        return []
    fields = attempt_fields()
    indexed = {}
    with path.open('r', encoding='utf-8-sig', newline='') as fh:
        reader = csv.DictReader(fh)
        for item in reader:
            row = {key: item.get(key, '') for key in fields}
            key = (
                row.get('source_order', ''),
                row.get('url', ''),
                row.get('visit_no') or row.get('pass_no') or '',
            )
            if not key[0] or not key[1] or not key[2]:
                continue
            indexed[key] = row
    return sorted(indexed.values(), key=lambda item: (as_int(item.get('visit_no')), as_int(item.get('source_order'))))


def attempt_key(row, pass_no):
    return (str(row.get('source_order', '')), row.get('url', ''), str(pass_no))


def row_attempt_key(row):
    return attempt_key(row, row.get('visit_no') or row.get('pass_no') or '')


def valid_attempt_rows(attempt_rows):
    return [row for row in attempt_rows if row.get('failure_scope') != 'non_site']


def failed_url_keys(attempt_rows):
    failed = set()
    for row in valid_attempt_rows(attempt_rows):
        if row.get('success') != '1':
            failed.add((row.get('source_order', ''), row.get('url', '')))
    return failed


def aggregate_rows(input_rows, attempt_rows, visits_per_url):
    by_key = {(row['source_order'], row['url']): [] for row in input_rows}
    for row in valid_attempt_rows(attempt_rows):
        by_key.setdefault((row.get('source_order', ''), row.get('url', '')), []).append(row)
    out = []
    input_by_key = {(row['source_order'], row['url']): row for row in input_rows}
    for key, attempts in by_key.items():
        base = input_by_key.get(key)
        if not base:
            continue
        attempts = sorted(attempts, key=lambda item: as_int(item.get('visit_no')))
        completed = len(attempts)
        successes = sum(1 for item in attempts if item.get('success') == '1')
        denominator = visits_per_url if completed >= visits_per_url else max(completed, 1)
        successful_attempt = next((item for item in attempts if item.get('success') == '1'), {})
        out.append(
            {
                **base,
                'attempts_completed': str(completed),
                'attempts_expected': str(visits_per_url),
                'successes': str(successes),
                'success_rate': f'{(successes / denominator):.6f}' if denominator else '0.000000',
                'best_title': successful_attempt.get('title', ''),
                'best_screenshot': successful_attempt.get('screenshot', ''),
            }
        )
    return out


def write_summary(result_dir, input_rows, attempt_rows, per_url_rows, args, started_at):
    valid_rows = valid_attempt_rows(attempt_rows)
    total_visits = len(valid_rows)
    successful_visits = sum(1 for row in valid_rows if row.get('success') == '1')
    non_site_attempts = len(attempt_rows) - len(valid_rows)
    full_urls = [row for row in per_url_rows if as_int(row.get('attempts_completed')) >= args.visits_per_url]
    full_success = [row for row in per_url_rows if as_int(row.get('successes')) >= args.visits_per_url]
    summary = {
        'standard': 'WFDefProxy null transport, pass-based fresh Tor Browser profile, one browser per URL-list pass, max 70s page load, 5s post-load wait, no pcap/nstat capture',
        'started_at': started_at,
        'finished_at': utc_now(),
        'target_urls': args.target,
        'loaded_input_urls': len(input_rows),
        'visits_per_url': args.visits_per_url,
        'total_visits_completed': total_visits,
        'non_site_attempts_excluded_from_success_rate': non_site_attempts,
        'successful_visits': successful_visits,
        'overall_visit_success_rate': (successful_visits / total_visits) if total_visits else 0.0,
        'urls_completed_all_visits': len(full_urls),
        'urls_5_of_5_success': len(full_success),
        'top_limit': args.top_limit,
        'top_output_csv': str(args.top_output) if args.top_output else '',
    }
    (result_dir / 'run_summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    lines = ['# WFDefProxy Null TBB Pass-Based URL Success Summary', '']
    for key, value in summary.items():
        lines.append(f'- {key}: {value}')
    lines.append('')
    (result_dir / 'summary.md').write_text('\n'.join(lines), encoding='utf-8')


def start_browser_for_pass(args, pass_dir):
    template_dir = Path(args.tbb_template)
    firefox_bin = find_firefox(template_dir)
    template_profile = find_profile(template_dir)
    profile_dir = pass_dir / 'profile.default'
    reset_profile_copy(template_profile, profile_dir)
    configure_pass_profile(profile_dir, args.socks_port, args.control_port)

    options = Options()
    options.binary_location = str(firefox_bin)
    options.add_argument('-headless')
    options.add_argument('-no-remote')
    options.add_argument('-profile')
    options.add_argument(str(profile_dir))
    options.set_preference('marionette.enabled', True)
    if args.page_load_strategy:
        options.page_load_strategy = args.page_load_strategy

    env = os.environ.copy()
    env['TOR_PROVIDER'] = 'none'
    env['GSETTINGS_BACKEND'] = 'memory'
    env['MOZ_ENABLE_WAYLAND'] = '0'
    env['MOZ_WEBRENDER'] = '0'
    env['LIBGL_ALWAYS_SOFTWARE'] = '1'
    env['MOZ_HEADLESS'] = '1'
    service = Service(executable_path=args.geckodriver, log_output=str(pass_dir / 'geckodriver.log'), env=env)

    previous = signal.signal(signal.SIGALRM, raise_browser_startup_timeout)
    signal.setitimer(signal.ITIMER_REAL, args.browser_startup_timeout)
    try:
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
        driver._wfdef_service = service
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        driver.set_window_size(1280, 900)
        driver.set_page_load_timeout(args.page_load_timeout)
        return driver
    except Exception:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        try:
            service.stop()
        except Exception:
            pass
        run_quiet(['pkill', '-f', str(profile_dir)])
        raise


def stop_driver(driver):
    service = getattr(driver, '_wfdef_service', None) if driver is not None else None
    if driver is not None:
        try:
            driver.quit()
        except Exception:
            pass
    if service is not None:
        try:
            service.stop()
        except Exception:
            pass


def start_browser_with_retries(args, pass_dir, label):
    last_error = None
    for attempt in range(1, args.browser_start_retries + 2):
        try:
            return start_browser_for_pass(args, pass_dir)
        except Exception as exc:
            last_error = exc
            print(
                f'browser_start_retry label={label} attempt={attempt}/{args.browser_start_retries + 1} '
                f'error={str(exc)[:220]!r}',
                flush=True,
            )
            run_quiet(['pkill', '-f', str(pass_dir / 'profile.default')])
            run_quiet(['pkill', '-f', args.geckodriver])
            time.sleep(min(10, 2 * attempt))
    raise last_error


def visit_url(driver, row, args, visit_dir, pass_no):
    visit_dir.mkdir(parents=True, exist_ok=True)
    screenshot = visit_dir / 'final.png'
    result = {
        **row,
        'visit_no': str(pass_no),
        'pass_no': str(pass_no),
        'success': '0',
        'page_loaded': '0',
        'page_timeout': '0',
        'blocked_by_page_heuristic': '0',
        'failure_scope': '',
        'failure_phase': 'page_loading',
        'document_ready_state': '',
        'title': '',
        'current_url': '',
        'body_text_bytes': '0',
        'html_bytes': '0',
        'page_load_time_s': '',
        'post_load_wait_s': str(args.post_load_wait),
        'visit_wall_time_s': '',
        'started_at': utc_now(),
        'ended_at': '',
        'screenshot': str(screenshot),
        'screenshot_bytes': '0',
        'screenshot_width': '',
        'screenshot_height': '',
        'screenshot_has_content': '0',
        'screenshot_probe_error': '',
        'browser_error': '',
    }
    started = time.monotonic()
    body_text = ''
    try:
        result['failure_phase'] = 'prepare_blank'
        try:
            driver.delete_all_cookies()
        except WebDriverException:
            pass
        try:
            driver.get('about:blank')
        except WebDriverException as exc:
            result['failure_scope'] = 'non_site'
            result['browser_error'] = f'prepare_blank failed: {str(exc).splitlines()[0][:420]}; restart_browser_after_non_site'
            return result
        load_start = time.monotonic()
        result['failure_phase'] = 'page_loading'
        previous = signal.signal(signal.SIGALRM, raise_page_load_hard_timeout)
        signal.setitimer(signal.ITIMER_REAL, args.page_load_timeout + 5)
        try:
            driver.get(row['url'])
            result['page_loaded'] = '1'
            result['page_load_time_s'] = f'{time.monotonic() - load_start:.6f}'
        except (TimeoutException, PageLoadHardTimeout) as exc:
            result['page_timeout'] = '1'
            result['page_load_time_s'] = f'{time.monotonic() - load_start:.6f}'
            result['browser_error'] = (
                f'hard page load timeout after {args.page_load_timeout}s'
                if isinstance(exc, PageLoadHardTimeout)
                else str(exc).splitlines()[0][:500]
            )
            result['failure_scope'] = 'site'
            result['failure_phase'] = 'page_loading'
            result['ended_at'] = utc_now()
            result['visit_wall_time_s'] = f'{time.monotonic() - started:.6f}'
            result['browser_error'] = result['browser_error'] + '; restart_browser_after_timeout'
            return result
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

        result['failure_phase'] = 'collect_page'
        try:
            result['document_ready_state'] = driver.execute_script('return document.readyState') or ''
        except WebDriverException:
            pass
        try:
            result['title'] = driver.title or ''
        except WebDriverException:
            pass
        try:
            result['current_url'] = driver.current_url or ''
        except WebDriverException:
            pass
        try:
            body_text = driver.execute_script("return document.body ? document.body.innerText : ''") or ''
            result['body_text_bytes'] = str(len(body_text.encode('utf-8', errors='ignore')))
        except WebDriverException:
            pass
        try:
            html = driver.page_source or ''
            result['html_bytes'] = str(len(html.encode('utf-8', errors='ignore')))
        except WebDriverException:
            pass
        result['blocked_by_page_heuristic'] = '1' if blocked_heuristic(
            result['title'], body_text, result['current_url']
        ) else '0'

        result['failure_phase'] = 'post_load_wait'
        time.sleep(args.post_load_wait)
        result['failure_phase'] = 'screenshot'
        try:
            driver.save_screenshot(str(screenshot))
            result.update(probe_png_content(screenshot))
        except WebDriverException as exc:
            result['screenshot'] = ''
            result['screenshot_probe_error'] = str(exc).splitlines()[0][:300]

        html_bytes = as_int(result.get('html_bytes'))
        body_bytes = as_int(result.get('body_text_bytes'))
        has_title = bool(result.get('title', '').strip())
        has_content = result.get('screenshot_has_content') == '1' or body_bytes >= args.min_body_bytes or has_title
        current_url = result.get('current_url', '').lower()
        net_error = current_url.startswith('about:neterror') or current_url.startswith('about:certerror')
        if (
            result['page_loaded'] == '1'
            and result['page_timeout'] == '0'
            and result['blocked_by_page_heuristic'] == '0'
            and not net_error
            and html_bytes >= args.min_html_bytes
            and has_content
        ):
            result['success'] = '1'
        result['failure_scope'] = '' if result['success'] == '1' else 'site'
    except PageLoadHardTimeout:
        result['page_timeout'] = '1'
        result['failure_scope'] = 'site'
        result['failure_phase'] = 'page_loading'
        result['browser_error'] = f'hard page load timeout after {args.page_load_timeout}s; restart_browser_after_timeout'
    except Exception as exc:
        message = str(exc).splitlines()[0][:500]
        if result.get('failure_phase') == 'page_loading':
            result['page_timeout'] = '1'
            result['failure_scope'] = 'site'
            result['browser_error'] = (message or 'page loading failed') + '; restart_browser_after_timeout'
        else:
            result['failure_scope'] = 'non_site'
            result['browser_error'] = message
    finally:
        result['ended_at'] = utc_now()
        result['visit_wall_time_s'] = f'{time.monotonic() - started:.6f}'
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True, type=Path)
    parser.add_argument('--result-dir', required=True, type=Path)
    parser.add_argument('--bridge-ip', required=True)
    parser.add_argument('--bridge-fingerprint', required=True)
    parser.add_argument('--bridge-port', type=int, default=34001)
    parser.add_argument('--target', type=int, default=250)
    parser.add_argument('--visits-per-url', type=int, default=5)
    parser.add_argument('--top-limit', type=int, default=110)
    parser.add_argument('--top-output', type=Path)
    parser.add_argument('--early-stop-full-success', type=int, default=0)
    parser.add_argument('--page-load-timeout', type=int, default=70)
    parser.add_argument('--browser-startup-timeout', type=int, default=240)
    parser.add_argument('--browser-start-retries', type=int, default=2)
    parser.add_argument('--selenium-read-timeout', type=int, default=100)
    parser.add_argument('--page-load-strategy', default='eager', choices=['normal', 'eager', 'none'])
    parser.add_argument('--post-load-wait', type=float, default=5.0)
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--system-retries', type=int, default=2)
    parser.add_argument(
        '--skip-after-site-failure',
        action='store_true',
        help='Skip later passes for URLs that already have a valid site failure and cannot become 5/5.',
    )
    parser.add_argument('--min-html-bytes', type=int, default=512)
    parser.add_argument('--min-body-bytes', type=int, default=64)
    parser.add_argument('--bootstrap-timeout', type=int, default=600)
    parser.add_argument('--socks-port', type=int, default=19450)
    parser.add_argument('--control-port', type=int, default=19451)
    parser.add_argument('--tor-bin', default='/usr/bin/tor')
    parser.add_argument('--tbb-template', default='/home/vagrant/wfdef-lab/tbb/template/tor-browser')
    parser.add_argument('--geckodriver', default='/home/vagrant/wfdef-lab/tbb/geckodriver/geckodriver')
    parser.add_argument('--discard-runtime-copy', action='store_true')
    args = parser.parse_args()

    started_at = utc_now()
    args.result_dir.mkdir(parents=True, exist_ok=True)
    input_rows = load_rows(args.input, args.target)
    attempt_csv = args.result_dir / 'attempt_results.csv'
    per_url_csv = args.result_dir / 'per_url_success.csv'
    manifest = args.result_dir / 'manifest.jsonl'
    attempt_rows = load_attempt_csv(attempt_csv) if args.resume else []
    completed_keys = {row_attempt_key(row) for row in valid_attempt_rows(attempt_rows)}
    failed_keys = failed_url_keys(attempt_rows) if args.skip_after_site_failure else set()
    if attempt_rows:
        print(f'resume_loaded_attempt_rows={len(attempt_rows)} valid_attempt_rows={len(valid_attempt_rows(attempt_rows))}', flush=True)

    base_dir = Path('/home/vagrant/wfdef-lab/null-tbb-url-success-client')
    data_dir = base_dir / 'data'
    run_quiet(['pkill', '-f', f'DataDirectory {data_dir}'])
    run_quiet(['fuser', '-k', f'{args.socks_port}/tcp'])
    run_quiet(['fuser', '-k', f'{args.control_port}/tcp'])
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    try:
        start_tor(args, data_dir, args.result_dir)
        if not check_tor_socks(args, args.result_dir):
            return 1
        for pass_no in range(1, args.visits_per_url + 1):
            pass_dir = args.result_dir / 'passes' / f'pass_{pass_no:02d}'
            pass_dir.mkdir(parents=True, exist_ok=True)
            remaining_rows = [
                row for row in input_rows
                if attempt_key(row, pass_no) not in completed_keys
                and (row['source_order'], row['url']) not in failed_keys
            ]
            if not remaining_rows:
                print(f'pass={pass_no}/{args.visits_per_url} resume_skip=complete', flush=True)
                continue
            stop_requested = False
            driver = None
            try:
                driver = start_browser_with_retries(args, pass_dir, f'pass_{pass_no:02d}_initial')
                for row_index, row in enumerate(input_rows, start=1):
                    if attempt_key(row, pass_no) in completed_keys:
                        continue
                    if (row['source_order'], row['url']) in failed_keys:
                        continue
                    visit_dir = args.result_dir / 'visits' / safe_slug(row['source_order'], row['site_domain']) / f'pass_{pass_no:02d}'
                    system_retry = 0
                    while True:
                        result = visit_url(driver, row, args, visit_dir, pass_no)
                        if result.get('failure_scope') != 'non_site' or system_retry >= args.system_retries:
                            break
                        system_retry += 1
                        print(
                            f'non_site_retry pass={pass_no}/{args.visits_per_url} '
                            f'url={row_index}/{len(input_rows)} retry={system_retry}/{args.system_retries} '
                            f'phase={result.get("failure_phase", "")} error={result.get("browser_error", "")[:160]!r}',
                            flush=True,
                        )
                        stop_driver(driver)
                        run_quiet(['pkill', '-f', str(pass_dir / 'profile.default')])
                        driver = start_browser_with_retries(args, pass_dir, f'pass_{pass_no:02d}_system_retry')
                    attempt_rows.append(result)
                    if result.get('failure_scope') != 'non_site':
                        completed_keys.add(attempt_key(row, pass_no))
                    if args.skip_after_site_failure and result.get('failure_scope') != 'non_site' and result.get('success') != '1':
                        failed_keys.add((row['source_order'], row['url']))
                    with manifest.open('a', encoding='utf-8') as fh:
                        fh.write(json.dumps(result, sort_keys=True, ensure_ascii=False) + '\n')
                    per_url_rows = aggregate_rows(input_rows, attempt_rows, args.visits_per_url)
                    write_attempt_csv(attempt_csv, attempt_rows)
                    write_per_url_csv(per_url_csv, per_url_rows)
                    if args.top_output:
                        write_top_csv(args.top_output, per_url_rows, args.top_limit)
                    write_summary(args.result_dir, input_rows, attempt_rows, per_url_rows, args, started_at)
                    url_attempts = [item for item in attempt_rows if item.get('source_order') == row['source_order']]
                    successes = sum(1 for item in url_attempts if item.get('success') == '1')
                    full_success = sum(1 for item in per_url_rows if as_int(item.get('successes')) >= args.visits_per_url)
                    print(
                        f'pass={pass_no}/{args.visits_per_url} url={row_index}/{len(input_rows)} '
                        f'success={result.get("success")} url_successes={successes}/{len(url_attempts)} '
                        f'full_success_urls={full_success} title={result.get("title", "")[:100]!r} url={row["url"]}',
                        flush=True,
                    )
                    if args.early_stop_full_success > 0 and full_success >= args.early_stop_full_success:
                        print(
                            f'early_stop=full_success target={args.early_stop_full_success} '
                            f'full_success_urls={full_success} during_pass={pass_no}/{args.visits_per_url}',
                            flush=True,
                        )
                        stop_requested = True
                        break
                    if 'restart_browser_after_timeout' in result.get('browser_error', ''):
                        stop_driver(driver)
                        run_quiet(['pkill', '-f', str(pass_dir / 'profile.default')])
                        driver = start_browser_with_retries(args, pass_dir, f'pass_{pass_no:02d}_after_timeout')
                    elif 'restart_browser_after_non_site' in result.get('browser_error', ''):
                        stop_driver(driver)
                        run_quiet(['pkill', '-f', str(pass_dir / 'profile.default')])
                        driver = start_browser_with_retries(args, pass_dir, f'pass_{pass_no:02d}_after_non_site')
                if stop_requested:
                    break
            except Exception as exc:
                (pass_dir / 'browser_start_error.txt').write_text(str(exc) + '\n', encoding='utf-8')
                print(f'pass={pass_no}/{args.visits_per_url} browser_start_failed error={str(exc)[:300]!r}', flush=True)
                return 2
            finally:
                if driver is not None:
                    stop_driver(driver)
                run_quiet(['pkill', '-f', str(pass_dir)])
                if args.discard_runtime_copy:
                    shutil.rmtree(pass_dir / 'profile.default', ignore_errors=True)
            per_url_rows = aggregate_rows(input_rows, attempt_rows, args.visits_per_url)
            full_success_rows = [item for item in per_url_rows if as_int(item.get('successes')) >= args.visits_per_url]
            if args.early_stop_full_success > 0 and len(full_success_rows) >= args.early_stop_full_success:
                print(
                    f'early_stop=full_success target={args.early_stop_full_success} '
                    f'full_success_urls={len(full_success_rows)} after_pass={pass_no}/{args.visits_per_url}',
                    flush=True,
                )
                break
    finally:
        copy_tor_artifacts(data_dir, args.result_dir)
        stop_tor(data_dir)
        if attempt_rows:
            per_url_rows = aggregate_rows(input_rows, attempt_rows, args.visits_per_url)
            write_attempt_csv(attempt_csv, attempt_rows)
            write_per_url_csv(per_url_csv, per_url_rows)
            if args.top_output:
                write_top_csv(args.top_output, per_url_rows, args.top_limit)
            write_summary(args.result_dir, input_rows, attempt_rows, per_url_rows, args, started_at)
    return 0


if __name__ == '__main__':
    sys.exit(main())
