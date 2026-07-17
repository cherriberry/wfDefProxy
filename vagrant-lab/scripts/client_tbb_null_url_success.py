#!/usr/bin/env python3
import argparse
import csv
import json
import multiprocessing
import os
import queue
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from selenium import webdriver
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.remote_connection import FirefoxRemoteConnection
from selenium.webdriver.firefox.service import Service
from selenium.webdriver.remote.client_config import ClientConfig


BLOCK_PATTERNS = [
    '403 forbidden',
    'access denied',
    'request blocked',
    'you have been blocked',
    'not allowed',
    'captcha',
    'verify you are human',
    'are you a robot',
    'checking your browser',
    'just a moment',
    'attention required',
    'проверяем, что вы не робот',
    'secure connection failed',
    'problem loading page',
    'server not found',
    'unable to connect',
    'the connection has timed out',
    'service unavailable',
    'request could not be satisfied',
]
SECOND_LEVEL_SUFFIXES = {'ac', 'co', 'com', 'edu', 'gov', 'net', 'org'}


class BrowserStartupTimeout(Exception):
    pass


class PageLoadHardTimeout(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def as_int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def as_float(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def normalize_url(raw_url):
    raw_url = (raw_url or '').strip()
    if not raw_url:
        return ''
    if not urlparse(raw_url).scheme:
        raw_url = 'https://' + raw_url
    return raw_url


def host_from_url(raw_url):
    host = (urlparse(normalize_url(raw_url)).hostname or '').strip('.').lower()
    if host.startswith('www.'):
        host = host[4:]
    return host


def site_domain(host):
    labels = [part for part in host.split('.') if part]
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL_SUFFIXES:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def safe_slug(order, domain):
    slug = re.sub(r'[^A-Za-z0-9_.-]+', '_', domain or 'site').strip('._')
    return f'{int(order):03d}_{slug[:80]}'


def run_quiet(cmd):
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def load_rows(input_csv, target):
    rows = []
    with input_csv.open('r', encoding='utf-8-sig', newline='') as fh:
        reader = csv.DictReader(fh)
        for pos, item in enumerate(reader, start=1):
            raw_url = item.get('URL') or item.get('url') or ''
            url = normalize_url(raw_url)
            host = host_from_url(url)
            if not url or not host:
                continue
            source_index = item.get('序号') or item.get('source_index') or item.get('rank') or str(pos)
            rows.append(
                {
                    'source_order': str(pos),
                    'source_index': str(source_index),
                    'url': url,
                    'site_domain': site_domain(host),
                    'host': host,
                }
            )
            if target and len(rows) >= target:
                break
    return rows


def find_firefox(tbb_dir):
    candidates = [
        tbb_dir / 'Browser' / 'firefox',
        tbb_dir / 'Browser' / 'firefox.real',
        tbb_dir / 'firefox',
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f'Could not find Firefox binary under {tbb_dir}')


def find_profile(tbb_dir):
    candidates = [
        tbb_dir / 'Browser' / 'TorBrowser' / 'Data' / 'Browser' / 'profile.default',
        tbb_dir / 'TorBrowser' / 'Data' / 'Browser' / 'profile.default',
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f'Could not find Tor Browser profile.default under {tbb_dir}')


def reset_tbb_copy(template_dir, work_dir):
    work_dir.parent.mkdir(parents=True, exist_ok=True)
    if work_dir.exists():
        subprocess.run(['rsync', '-a', '--delete', f'{template_dir}/', f'{work_dir}/'], check=True)
    else:
        subprocess.run(['rsync', '-a', f'{template_dir}/', f'{work_dir}/'], check=True)


def configure_profile(profile_dir, socks_port, control_port):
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
                'user_pref("layers.acceleration.disabled", true);',
                'user_pref("gfx.webrender.all", false);',
                'user_pref("gfx.webrender.software", false);',
                'user_pref("media.hardware-video-decoding.enabled", false);',
                '',
            ]
        ),
        encoding='utf-8',
    )


def start_xvfb(visit_dir):
    for display_no in range(90, 180):
        display = f':{display_no}'
        log_path = visit_dir / f'xvfb_{display_no}.log'
        log_fh = log_path.open('w', encoding='utf-8')
        proc = subprocess.Popen(
            ['Xvfb', display, '-screen', '0', '1280x900x24', '-nolisten', 'tcp'],
            stdout=log_fh,
            stderr=log_fh,
        )
        time.sleep(0.5)
        if proc.poll() is None:
            return proc, log_fh, display
        log_fh.close()
    return None, None, ''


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


def raise_browser_startup_timeout(signum, frame):
    raise BrowserStartupTimeout('browser startup timed out')


def raise_page_load_hard_timeout(signum, frame):
    raise PageLoadHardTimeout('page load hard timeout')


def blocked_heuristic(title, body_text, current_url):
    text = f'{title}\n{current_url}\n{body_text[:5000]}'.lower()
    return any(pattern in text for pattern in BLOCK_PATTERNS)


def paeth(a, b, c):
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def probe_png_content(path):
    result = {
        'screenshot_bytes': '0',
        'screenshot_width': '',
        'screenshot_height': '',
        'screenshot_has_content': '0',
        'screenshot_probe_error': '',
    }
    if not path.exists():
        return result
    size = path.stat().st_size
    result['screenshot_bytes'] = str(size)
    if size < 3000:
        return result
    try:
        data = path.read_bytes()
        if not data.startswith(b'\x89PNG\r\n\x1a\n'):
            result['screenshot_has_content'] = '1' if size > 15000 else '0'
            return result
        pos = 8
        width = height = bit_depth = color_type = None
        idat = []
        while pos + 8 <= len(data):
            length = struct.unpack('>I', data[pos:pos + 4])[0]
            chunk_type = data[pos + 4:pos + 8]
            chunk_data = data[pos + 8:pos + 8 + length]
            pos += 12 + length
            if chunk_type == b'IHDR':
                width, height, bit_depth, color_type = struct.unpack('>IIBB', chunk_data[:10])[:4]
            elif chunk_type == b'IDAT':
                idat.append(chunk_data)
            elif chunk_type == b'IEND':
                break
        if not width or not height:
            result['screenshot_has_content'] = '1' if size > 15000 else '0'
            return result
        result['screenshot_width'] = str(width)
        result['screenshot_height'] = str(height)
        if bit_depth != 8 or color_type not in (2, 6) or not idat:
            result['screenshot_has_content'] = '1' if size > 15000 else '0'
            return result
        channels = 3 if color_type == 2 else 4
        bpp = channels
        stride = width * channels
        raw = zlib.decompress(b''.join(idat))
        offset = 0
        prev = bytearray(stride)
        unique = set()
        nonwhite = 0
        total = 0
        row_step = max(1, height // 90)
        col_step = max(1, width // 120)
        for y in range(height):
            if offset + 1 + stride > len(raw):
                break
            filter_type = raw[offset]
            scan = bytearray(raw[offset + 1:offset + 1 + stride])
            offset += 1 + stride
            for i in range(stride):
                left = scan[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                if filter_type == 1:
                    scan[i] = (scan[i] + left) & 0xFF
                elif filter_type == 2:
                    scan[i] = (scan[i] + up) & 0xFF
                elif filter_type == 3:
                    scan[i] = (scan[i] + ((left + up) // 2)) & 0xFF
                elif filter_type == 4:
                    scan[i] = (scan[i] + paeth(left, up, up_left)) & 0xFF
            if y % row_step == 0:
                for x in range(0, width, col_step):
                    idx = x * channels
                    if idx + 2 >= len(scan):
                        continue
                    r, g, b = scan[idx], scan[idx + 1], scan[idx + 2]
                    unique.add((r // 16, g // 16, b // 16))
                    if not (r > 245 and g > 245 and b > 245):
                        nonwhite += 1
                    total += 1
            prev = scan
        result['screenshot_has_content'] = '1' if len(unique) >= 4 and nonwhite >= 20 and total >= 20 else '0'
    except Exception as exc:
        result['screenshot_probe_error'] = str(exc).splitlines()[0][:300]
        result['screenshot_has_content'] = '1' if size > 15000 else '0'
    return result


def write_phase(visit_dir, phase):
    try:
        (visit_dir / 'phase.txt').write_text(phase + '\n', encoding='utf-8')
    except OSError:
        pass


def read_phase(visit_dir):
    phase_path = visit_dir / 'phase.txt'
    if not phase_path.exists():
        return ''
    try:
        return phase_path.read_text(encoding='utf-8', errors='replace').strip().splitlines()[0]
    except (OSError, IndexError):
        return ''


def mark_phase(result, visit_dir, phase):
    result['failure_phase'] = phase
    write_phase(visit_dir, phase)


def is_non_site_failure(result):
    return result.get('success') != '1' and result.get('failure_scope') == 'non_site'


def run_browser_visit(row, args, visit_dir, visit_no):
    template_dir = Path(args.tbb_template)
    work_dir = visit_dir / 'tor-browser-work'
    gecko_log = visit_dir / 'geckodriver.log'
    screenshot = visit_dir / 'final.png'

    result = {
        **row,
        'visit_no': str(visit_no),
        'system_retry': '',
        'success': '0',
        'page_loaded': '0',
        'page_timeout': '0',
        'blocked_by_page_heuristic': '0',
        'failure_scope': '',
        'failure_phase': 'init',
        'document_ready_state': '',
        'title': '',
        'current_url': '',
        'body_text_bytes': '0',
        'html_bytes': '0',
        'page_load_time_s': '',
        'post_load_wait_s': str(args.post_load_wait),
        'browser_visit_wall_time_s': '',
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
    driver = None
    previous_signal_handler = None
    force_kill_browser = False
    body_text = ''
    xvfb_proc = None
    xvfb_log_fh = None
    service = None
    try:
        mark_phase(result, visit_dir, 'copy_tbb')
        reset_tbb_copy(template_dir, work_dir)
        mark_phase(result, visit_dir, 'configure_profile')
        firefox_bin = find_firefox(work_dir)
        profile_dir = find_profile(work_dir)
        configure_profile(profile_dir, args.socks_port, args.control_port)

        options = Options()
        options.binary_location = str(firefox_bin)
        options.add_argument('-no-remote')
        options.add_argument('-profile')
        options.add_argument(str(profile_dir))

        env = os.environ.copy()
        mark_phase(result, visit_dir, 'start_xvfb')
        xvfb_proc, xvfb_log_fh, display = start_xvfb(visit_dir)
        if display:
            env['DISPLAY'] = display
        env['TOR_PROVIDER'] = 'none'
        env['GSETTINGS_BACKEND'] = 'memory'
        env['MOZ_ENABLE_WAYLAND'] = '0'
        env['MOZ_WEBRENDER'] = '0'
        env['LIBGL_ALWAYS_SOFTWARE'] = '1'
        service = Service(executable_path=args.geckodriver, log_output=str(gecko_log), env=env)

        previous_signal_handler = signal.signal(signal.SIGALRM, raise_browser_startup_timeout)
        signal.setitimer(signal.ITIMER_REAL, args.browser_startup_timeout)
        mark_phase(result, visit_dir, 'start_geckodriver')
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
        mark_phase(result, visit_dir, 'create_webdriver')
        driver = webdriver.Remote(command_executor=executor, options=options)
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_signal_handler)
        previous_signal_handler = None
        mark_phase(result, visit_dir, 'browser_ready')
        driver.set_window_size(1280, 900)
        driver.set_page_load_timeout(args.page_load_timeout)
        load_start = time.monotonic()
        try:
            previous_signal_handler = signal.signal(signal.SIGALRM, raise_page_load_hard_timeout)
            signal.setitimer(signal.ITIMER_REAL, args.page_load_timeout + 5)
            mark_phase(result, visit_dir, 'page_loading')
            driver.get(row['url'])
            result['page_loaded'] = '1'
            result['page_load_time_s'] = f'{time.monotonic() - load_start:.6f}'
        except (TimeoutException, PageLoadHardTimeout) as exc:
            result['page_timeout'] = '1'
            result['page_load_time_s'] = f'{time.monotonic() - load_start:.6f}'
            if isinstance(exc, PageLoadHardTimeout):
                force_kill_browser = True
                result['browser_error'] = f'hard page load timeout after {args.page_load_timeout}s'
            else:
                result['browser_error'] = str(exc).splitlines()[0][:500]
                try:
                    driver.execute_script('window.stop();')
                except WebDriverException:
                    pass
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous_signal_handler is not None:
                signal.signal(signal.SIGALRM, previous_signal_handler)
                previous_signal_handler = None

        if not force_kill_browser:
            mark_phase(result, visit_dir, 'collect_page')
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

        mark_phase(result, visit_dir, 'post_load_wait')
        time.sleep(args.post_load_wait)
        if not force_kill_browser:
            mark_phase(result, visit_dir, 'screenshot')
            try:
                driver.save_screenshot(str(screenshot))
                result.update(probe_png_content(screenshot))
            except WebDriverException as exc:
                result['screenshot'] = ''
                result['screenshot_probe_error'] = str(exc).splitlines()[0][:300]
        else:
                result['screenshot'] = ''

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
        if result['success'] != '1' and not result.get('failure_scope'):
            result['failure_scope'] = 'site'
    except Exception as exc:
        result['browser_error'] = str(exc).splitlines()[0][:500]
        if result.get('failure_phase') not in ('page_loading', 'collect_page', 'post_load_wait', 'screenshot'):
            result['failure_scope'] = 'non_site'
        elif not result.get('failure_scope'):
            result['failure_scope'] = 'site'
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if previous_signal_handler is not None:
                signal.signal(signal.SIGALRM, previous_signal_handler)
        except ValueError:
            pass
        if force_kill_browser:
            run_quiet(['pkill', '-f', str(work_dir)])
        if driver is not None and not force_kill_browser:
            try:
                driver.quit()
            except WebDriverException:
                pass
        if service is not None:
            try:
                service.stop()
            except Exception:
                pass
        run_quiet(['pkill', '-f', str(work_dir)])
        stop_xvfb(xvfb_proc, xvfb_log_fh)
        write_phase(visit_dir, 'done')
        result['ended_at'] = utc_now()
        result['browser_visit_wall_time_s'] = f'{time.monotonic() - started:.6f}'
    return result


def browser_timeout_result(row, args, visit_dir, visit_no, started, reason, phase=None):
    phase = phase or read_phase(visit_dir) or 'unknown'
    failure_scope = 'site' if phase in ('page_loading', 'collect_page', 'post_load_wait', 'screenshot') else 'non_site'
    return {
        **row,
        'visit_no': str(visit_no),
        'system_retry': '',
        'success': '0',
        'page_loaded': '0',
        'page_timeout': '1' if failure_scope == 'site' else '0',
        'blocked_by_page_heuristic': '0',
        'failure_scope': failure_scope,
        'failure_phase': phase,
        'document_ready_state': '',
        'title': '',
        'current_url': '',
        'body_text_bytes': '0',
        'html_bytes': '0',
        'page_load_time_s': f'{args.page_load_timeout:.6f}' if failure_scope == 'site' else '',
        'post_load_wait_s': str(args.post_load_wait),
        'browser_visit_wall_time_s': f'{time.monotonic() - started:.6f}',
        'started_at': utc_now(),
        'ended_at': utc_now(),
        'screenshot': '',
        'screenshot_bytes': '0',
        'screenshot_width': '',
        'screenshot_height': '',
        'screenshot_has_content': '0',
        'screenshot_probe_error': '',
        'browser_error': f'{reason}; phase={phase}; scope={failure_scope}'[:500],
    }


def browser_visit_child(row, args, visit_dir, visit_no, result_queue):
    result_queue.put(run_browser_visit(row, args, visit_dir, visit_no))


def cleanup_browser_processes(visit_dir, args):
    work_dir = visit_dir / 'tor-browser-work'
    run_quiet(['pkill', '-f', str(work_dir)])
    run_quiet(['pkill', '-f', args.geckodriver])
    run_quiet(['pkill', '-f', 'Xvfb :'])


def run_browser_visit_with_timeout(row, args, visit_dir, visit_no):
    if args.browser_visit_hard_timeout <= 0:
        return run_browser_visit(row, args, visit_dir, visit_no)
    started = time.monotonic()
    ctx = multiprocessing.get_context('fork')
    result_queue = ctx.Queue(maxsize=1)
    proc = ctx.Process(target=browser_visit_child, args=(row, args, visit_dir, visit_no, result_queue))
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
            row,
            args,
            visit_dir,
            visit_no,
            started,
            f'browser visit hard timeout after {args.browser_visit_hard_timeout}s',
            read_phase(visit_dir),
        )
    try:
        return result_queue.get(timeout=10)
    except queue.Empty:
        cleanup_browser_processes(visit_dir, args)
        return browser_timeout_result(
            row,
            args,
            visit_dir,
            visit_no,
            started,
            f'browser visit child exited with code {proc.exitcode} before returning metrics',
            read_phase(visit_dir),
        )


def start_tor(args, data_dir, result_dir):
    bridge_line = f'Bridge null {args.bridge_ip.strip()}:{args.bridge_port} {args.bridge_fingerprint.strip()}'
    (result_dir / 'bridge_line.txt').write_text(bridge_line + '\n', encoding='utf-8')
    torrc = data_dir.parent / 'torrc'
    torrc.write_text(
        '\n'.join(
            [
                f'DataDirectory {data_dir}',
                f'Log notice file {data_dir / "tor.log"}',
                'RunAsDaemon 1',
                f'PidFile {data_dir / "tor.pid"}',
                'AvoidDiskWrites 1',
                f'SOCKSPort 127.0.0.1:{args.socks_port} IsolateSOCKSAuth',
                f'ControlPort 127.0.0.1:{args.control_port}',
                'CookieAuthentication 1',
                'UseBridges 1',
                bridge_line,
                'ClientTransportPlugin null exec /wfdef/obfs4proxy/obfs4proxy',
                '',
            ]
        ),
        encoding='utf-8',
    )
    subprocess.run([args.tor_bin, '-f', str(torrc)], check=True)
    deadline = time.time() + args.bootstrap_timeout
    tor_log = data_dir / 'tor.log'
    while time.time() < deadline:
        if tor_log.exists() and 'Bootstrapped 100% (done): Done' in tor_log.read_text(errors='replace'):
            return
        time.sleep(1)
    raise TimeoutError(f'client Tor did not bootstrap within {args.bootstrap_timeout}s')


def stop_tor(data_dir):
    pid_path = data_dir / 'tor.pid'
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


def copy_tor_artifacts(data_dir, result_dir):
    tor_log = data_dir / 'tor.log'
    if tor_log.exists():
        shutil.copy2(tor_log, result_dir / 'tor_client.log')
    pt_state = data_dir / 'pt_state'
    if pt_state.exists():
        dst = result_dir / 'pt_state'
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(pt_state, dst)


def check_tor_socks(args, result_dir):
    check_dir = result_dir / 'tor_check'
    check_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = check_dir / 'check_tor.json'
    stderr_path = check_dir / 'check_tor.stderr'
    cmd = [
        'curl',
        '--socks5-hostname',
        f'127.0.0.1:{args.socks_port}',
        '--connect-timeout',
        '30',
        '--max-time',
        '90',
        '-sS',
        'https://check.torproject.org/api/ip',
    ]
    with stdout_path.open('w', encoding='utf-8') as stdout, stderr_path.open('w', encoding='utf-8') as stderr:
        proc = subprocess.run(cmd, text=True, stdout=stdout, stderr=stderr, check=False)
    text = stdout_path.read_text(errors='replace') if stdout_path.exists() else ''
    ok = proc.returncode == 0 and '"IsTor":true' in text.replace(' ', '')
    result = {'ok': ok, 'returncode': proc.returncode, 'stdout': text[:1000]}
    (check_dir / 'check_result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return ok


def attempt_fields():
    return [
        'source_index',
        'source_order',
        'url',
        'site_domain',
        'host',
        'visit_no',
        'system_retry',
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
        'browser_visit_wall_time_s',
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


def aggregate_rows(input_rows, attempt_rows, visits_per_url):
    by_key = {(row['source_order'], row['url']): [] for row in input_rows}
    for row in attempt_rows:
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


def write_per_url_csv(path, rows):
    fields = [
        'source_index',
        'source_order',
        'url',
        'site_domain',
        'host',
        'attempts_completed',
        'attempts_expected',
        'successes',
        'success_rate',
        'best_title',
        'best_screenshot',
    ]
    with path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, '') for key in fields})


def write_top_csv(path, per_url_rows, limit):
    fields = ['rank', 'source_index', 'source_order', 'URL', 'successes', 'attempts', 'success_rate']
    ranked = sorted(
        per_url_rows,
        key=lambda item: (-as_float(item.get('success_rate'), 0.0), -as_int(item.get('successes')), as_int(item.get('source_order'))),
    )[:limit]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for rank, row in enumerate(ranked, start=1):
            writer.writerow(
                {
                    'rank': rank,
                    'source_index': row.get('source_index', ''),
                    'source_order': row.get('source_order', ''),
                    'URL': row.get('url', ''),
                    'successes': row.get('successes', ''),
                    'attempts': row.get('attempts_expected', ''),
                    'success_rate': row.get('success_rate', ''),
                }
            )


def write_summary(result_dir, input_rows, attempt_rows, per_url_rows, args, started_at):
    total_visits = len(attempt_rows)
    successful_visits = sum(1 for row in attempt_rows if row.get('success') == '1')
    full_urls = [row for row in per_url_rows if as_int(row.get('attempts_completed')) >= args.visits_per_url]
    summary = {
        'standard': 'WFDefProxy null transport, Tor Browser fresh copy per visit, max 70s page load, 5s post-load wait, no pcap/nstat capture',
        'started_at': started_at,
        'finished_at': utc_now(),
        'target_urls': args.target,
        'loaded_input_urls': len(input_rows),
        'visits_per_url': args.visits_per_url,
        'total_visits_completed': total_visits,
        'successful_visits': successful_visits,
        'overall_visit_success_rate': (successful_visits / total_visits) if total_visits else 0.0,
        'urls_completed_all_visits': len(full_urls),
        'top_limit': args.top_limit,
        'attempt_results_csv': str(result_dir / 'attempt_results.csv'),
        'per_url_success_csv': str(result_dir / 'per_url_success.csv'),
        'top_output_csv': str(args.top_output) if args.top_output else '',
    }
    (result_dir / 'run_summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    lines = [
        '# WFDefProxy Null TBB URL Success Summary',
        '',
        f'- standard: {summary["standard"]}',
        f'- loaded_input_urls: {summary["loaded_input_urls"]}',
        f'- visits_per_url: {summary["visits_per_url"]}',
        f'- total_visits_completed: {summary["total_visits_completed"]}',
        f'- successful_visits: {summary["successful_visits"]}',
        f'- overall_visit_success_rate: {summary["overall_visit_success_rate"]:.6f}',
        f'- urls_completed_all_visits: {summary["urls_completed_all_visits"]}',
        f'- top_output_csv: {summary["top_output_csv"]}',
        '',
    ]
    (result_dir / 'summary.md').write_text('\n'.join(lines), encoding='utf-8')


def load_existing_attempts(path):
    if not path.exists():
        return []
    with path.open('r', encoding='utf-8', newline='') as fh:
        return list(csv.DictReader(fh))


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
    parser.add_argument('--browser-startup-timeout', type=int, default=180)
    parser.add_argument('--selenium-read-timeout', type=int, default=240)
    parser.add_argument('--browser-visit-hard-timeout', type=int, default=330)
    parser.add_argument('--post-load-wait', type=float, default=5.0)
    parser.add_argument('--min-html-bytes', type=int, default=512)
    parser.add_argument('--min-body-bytes', type=int, default=64)
    parser.add_argument('--bootstrap-timeout', type=int, default=600)
    parser.add_argument('--socks-port', type=int, default=19450)
    parser.add_argument('--control-port', type=int, default=19451)
    parser.add_argument('--tor-bin', default='/usr/bin/tor')
    parser.add_argument('--tbb-template', default='/home/vagrant/wfdef-lab/tbb/template/tor-browser')
    parser.add_argument('--geckodriver', default='/home/vagrant/wfdef-lab/tbb/geckodriver/geckodriver')
    parser.add_argument('--discard-runtime-copy', action='store_true')
    parser.add_argument('--resume', action='store_true')
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--max-system-retries', type=int, default=2)
    args = parser.parse_args()

    started_at = utc_now()
    args.result_dir.mkdir(parents=True, exist_ok=True)
    base_dir = Path('/home/vagrant/wfdef-lab/null-tbb-url-success-client')
    data_dir = base_dir / 'data'
    run_quiet(['pkill', '-f', f'DataDirectory {data_dir}'])
    run_quiet(['fuser', '-k', f'{args.socks_port}/tcp'])
    run_quiet(['fuser', '-k', f'{args.control_port}/tcp'])
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    attempt_csv = args.result_dir / 'attempt_results.csv'
    per_url_csv = args.result_dir / 'per_url_success.csv'
    manifest = args.result_dir / 'manifest.jsonl'
    input_rows = load_rows(args.input, args.target)
    completed = load_existing_attempts(attempt_csv) if args.resume else []
    completed_keys = {(row.get('source_order'), row.get('url'), row.get('visit_no')) for row in completed}

    try:
        start_tor(args, data_dir, args.result_dir)
        check_ok = check_tor_socks(args, args.result_dir)
        if args.check_only:
            return 0 if check_ok else 1
        for row_index, row in enumerate(input_rows, start=1):
            for visit_no in range(1, args.visits_per_url + 1):
                key = (row['source_order'], row['url'], str(visit_no))
                if key in completed_keys:
                    continue
                result = None
                for retry_no in range(0, args.max_system_retries + 1):
                    retry_suffix = f'_retry_{retry_no:02d}' if retry_no else ''
                    visit_dir = (
                        args.result_dir / 'visits' / safe_slug(row['source_order'], row['site_domain'])
                        / f'visit_{visit_no:02d}{retry_suffix}'
                    )
                    visit_dir.mkdir(parents=True, exist_ok=True)
                    result = run_browser_visit_with_timeout(row, args, visit_dir, visit_no)
                    result['system_retry'] = str(retry_no)
                    if not is_non_site_failure(result) or retry_no >= args.max_system_retries:
                        break
                    print(
                        f'non_site_retry url={row_index}/{len(input_rows)} visit={visit_no}/{args.visits_per_url} '
                        f'retry={retry_no + 1}/{args.max_system_retries} '
                        f'phase={result.get("failure_phase", "")} error={result.get("browser_error", "")[:120]!r}',
                        flush=True,
                    )
                    if args.discard_runtime_copy and (visit_dir / 'tor-browser-work').exists():
                        shutil.rmtree(visit_dir / 'tor-browser-work', ignore_errors=True)
                if result is None:
                    continue
                completed.append(result)
                completed_keys.add(key)
                with manifest.open('a', encoding='utf-8') as fh:
                    fh.write(json.dumps(result, sort_keys=True, ensure_ascii=False) + '\n')
                write_attempt_csv(attempt_csv, completed)
                per_url_rows = aggregate_rows(input_rows, completed, args.visits_per_url)
                write_per_url_csv(per_url_csv, per_url_rows)
                if args.top_output:
                    write_top_csv(args.top_output, per_url_rows, args.top_limit)
                write_summary(args.result_dir, input_rows, completed, per_url_rows, args, started_at)
                url_attempts = [item for item in completed if item.get('source_order') == row['source_order']]
                successes = sum(1 for item in url_attempts if item.get('success') == '1')
                print(
                    f'url={row_index}/{len(input_rows)} visit={visit_no}/{args.visits_per_url} '
                    f'success={result.get("success")} url_successes={successes}/{len(url_attempts)} '
                    f'title={result.get("title", "")[:120]!r} url={row["url"]}',
                    flush=True,
                )
                if args.discard_runtime_copy and (visit_dir / 'tor-browser-work').exists():
                    shutil.rmtree(visit_dir / 'tor-browser-work', ignore_errors=True)
            if args.early_stop_full_success > 0:
                per_url_rows = aggregate_rows(input_rows, completed, args.visits_per_url)
                full_successes = [
                    item for item in per_url_rows
                    if as_int(item.get('attempts_completed')) >= args.visits_per_url
                    and as_int(item.get('successes')) >= args.visits_per_url
                ]
                if len(full_successes) >= args.early_stop_full_success:
                    print(
                        f'early_stop=full_success target={args.early_stop_full_success} '
                        f'full_success_urls={len(full_successes)} after_url={row_index}/{len(input_rows)}',
                        flush=True,
                    )
                    break
    finally:
        copy_tor_artifacts(data_dir, args.result_dir)
        stop_tor(data_dir)
        if completed:
            per_url_rows = aggregate_rows(input_rows, completed, args.visits_per_url)
            write_attempt_csv(attempt_csv, completed)
            write_per_url_csv(per_url_csv, per_url_rows)
            if args.top_output:
                write_top_csv(args.top_output, per_url_rows, args.top_limit)
            write_summary(args.result_dir, input_rows, completed, per_url_rows, args, started_at)
    return 0


if __name__ == '__main__':
    sys.exit(main())
