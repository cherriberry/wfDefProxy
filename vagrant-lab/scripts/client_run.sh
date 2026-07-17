#!/usr/bin/env bash
set -euo pipefail

transport="${1:?usage: client_run.sh null|front}"
bridge_ip="${BRIDGE_IP:?BRIDGE_IP is required}"
bridge_fingerprint="${BRIDGE_FINGERPRINT:?BRIDGE_FINGERPRINT is required}"
front_args_b64="${FRONT_ARGS_B64:-}"

case "$transport" in
  null)
    bridge_port=34001
    socks_port=19150
    control_port=19151
    bridge_args=""
    ;;
  front)
    bridge_port=34000
    socks_port=19250
    control_port=19251
    bridge_args="$(printf '%s' "$front_args_b64" | base64 -d)"
    ;;
  *)
    echo "unknown transport: $transport" >&2
    exit 2
    ;;
esac

tor_bin="${TOR_BIN:-/usr/bin/tor}"
tor_lib="${TOR_LIB:-}"
obfs4proxy="/wfdef/obfs4proxy/obfs4proxy"
base_dir="/home/vagrant/wfdef-lab/${transport}-client"
data_dir="${base_dir}/data"
result_dir="/home/vagrant/wfdef-lab/results/${transport}"
torrc="${base_dir}/torrc"

mkdir -p "$base_dir"
if [ -f "${data_dir}/tor.pid" ]; then
  old_pid="$(cat "${data_dir}/tor.pid" 2>/dev/null || true)"
  if [ -n "$old_pid" ]; then
    kill "$old_pid" 2>/dev/null || true
  fi
fi
pkill -f "DataDirectory ${data_dir}" 2>/dev/null || true
fuser -k "${socks_port}/tcp" 2>/dev/null || true
fuser -k "${control_port}/tcp" 2>/dev/null || true
rm -rf "$data_dir" "$result_dir"
mkdir -p "$data_dir" "$result_dir"

bridge_line="Bridge ${transport} ${bridge_ip}:${bridge_port} ${bridge_fingerprint}"
if [ -n "$bridge_args" ]; then
  bridge_line="${bridge_line} ${bridge_args}"
fi
printf '%s\n' "$bridge_line" > "${result_dir}/bridge_line.txt"

cat > "$torrc" <<EOF_TORRC
DataDirectory ${data_dir}
Log notice file ${data_dir}/tor.log
RunAsDaemon 1
PidFile ${data_dir}/tor.pid
AvoidDiskWrites 1
SOCKSPort 127.0.0.1:${socks_port}
ControlPort 127.0.0.1:${control_port}
CookieAuthentication 1
UseBridges 1
${bridge_line}
ClientTransportPlugin ${transport} exec ${obfs4proxy}
EOF_TORRC

if [ -n "$tor_lib" ]; then
  env LD_LIBRARY_PATH="$tor_lib" "$tor_bin" -f "$torrc"
else
  "$tor_bin" -f "$torrc"
fi

for _ in $(seq 1 "${TOR_BOOTSTRAP_WAIT:-600}"); do
  if grep -q "Bootstrapped 100% (done): Done" "${data_dir}/tor.log" 2>/dev/null; then
    break
  fi
  sleep 1
done

if ! grep -q "Bootstrapped 100% (done): Done" "${data_dir}/tor.log" 2>/dev/null; then
  echo "client tor did not bootstrap" >&2
  tail -160 "${data_dir}/tor.log" >&2 || true
  exit 1
fi

check_ok=0
for attempt in 1 2 3; do
  if curl --socks5-hostname "127.0.0.1:${socks_port}" \
      --connect-timeout 30 --max-time 90 \
      -sS https://check.torproject.org/api/ip \
      > "${result_dir}/check_tor.json" 2> "${result_dir}/check_tor.stderr"; then
    check_ok=1
    break
  fi
  sleep 5
done

nstat -az > "${result_dir}/nstat_before_google.txt" 2> "${result_dir}/nstat_before_google.stderr" || true

pcap_path="${result_dir}/client_to_bridge_google.pcap"
tcpdump_pid=""
tcpdump_status="not_started"
if command -v tcpdump >/dev/null 2>&1; then
  tcpdump -i any -U -w "$pcap_path" "host ${bridge_ip} and port ${bridge_port}" \
    > "${result_dir}/tcpdump.stdout" \
    2> "${result_dir}/tcpdump.stderr" &
  tcpdump_pid="$!"
  tcpdump_status="started"
  sleep 2
  if ! kill -0 "$tcpdump_pid" 2>/dev/null; then
    wait "$tcpdump_pid" 2>/dev/null || true
    tcpdump_pid=""
    tcpdump_status="exited_early"
  fi
else
  printf '%s\n' "tcpdump not found" > "${result_dir}/tcpdump.stderr"
  tcpdump_status="missing"
fi

stop_tcpdump() {
  if [ -n "$tcpdump_pid" ] && kill -0 "$tcpdump_pid" 2>/dev/null; then
    kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true
  fi
}
trap stop_tcpdump EXIT

google_ok=0
google_attempts=0
google_start_ns=""
google_end_ns=""
google_start_epoch_s=""
google_end_epoch_s=""
for attempt in 1 2 3; do
  google_attempts="$attempt"
  google_start_ns="$(date +%s%N)"
  google_start_epoch_s="$(date +%s.%N)"
  if curl --socks5-hostname "127.0.0.1:${socks_port}" \
      --connect-timeout 45 --max-time 180 \
      -L --compressed \
      -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36' \
      -H 'Accept-Language: en-US,en;q=0.9' \
      -D "${result_dir}/google_home.headers" \
      -o "${result_dir}/google_home.html" \
      -w 'http_code=%{http_code}\nurl_effective=%{url_effective}\nremote_ip=%{remote_ip}\nsize_download=%{size_download}\ntime_namelookup=%{time_namelookup}\ntime_connect=%{time_connect}\ntime_appconnect=%{time_appconnect}\ntime_starttransfer=%{time_starttransfer}\ntime_total=%{time_total}\n' \
      https://www.google.com/ \
      > "${result_dir}/curl_metrics.txt" \
      2> "${result_dir}/curl.stderr"; then
    google_end_ns="$(date +%s%N)"
    google_end_epoch_s="$(date +%s.%N)"
    google_ok=1
    break
  fi
  google_end_ns="$(date +%s%N)"
  google_end_epoch_s="$(date +%s.%N)"
  sleep 5
done

sleep 2
stop_tcpdump
trap - EXIT

nstat -az > "${result_dir}/nstat_after_google.txt" 2> "${result_dir}/nstat_after_google.stderr" || true
pcap_bytes=0
if [ -f "$pcap_path" ]; then
  pcap_bytes="$(wc -c < "$pcap_path" | tr -d ' ')"
fi
cat > "${result_dir}/run_state.txt" <<EOF_STATE
google_ok=${google_ok}
google_attempts=${google_attempts}
google_start_ns=${google_start_ns}
google_end_ns=${google_end_ns}
google_start_epoch_s=${google_start_epoch_s}
google_end_epoch_s=${google_end_epoch_s}
tcpdump_status=${tcpdump_status}
pcap_path=${pcap_path}
pcap_bytes=${pcap_bytes}
bridge_ip=${bridge_ip}
bridge_port=${bridge_port}
socks_port=${socks_port}
control_port=${control_port}
EOF_STATE
cp "${data_dir}/tor.log" "${result_dir}/tor_client.log"
if [ -f "${data_dir}/pt_state/obfs4proxy.log" ]; then
  mkdir -p "${result_dir}/pt_state"
  cp "${data_dir}/pt_state/obfs4proxy.log" "${result_dir}/pt_state/obfs4proxy.log"
fi

python3 - <<PY > "${result_dir}/summary.txt"
from pathlib import Path
import json

result = Path("${result_dir}")
html_path = result / "google_home.html"
metrics_path = result / "curl_metrics.txt"
check_path = result / "check_tor.json"

html = html_path.read_text(errors="replace") if html_path.exists() else ""
metrics = metrics_path.read_text(errors="replace") if metrics_path.exists() else ""
check = check_path.read_text(errors="replace").strip() if check_path.exists() else ""

print("transport=${transport}")
print("check_ok=${check_ok}")
print("google_ok=${google_ok}")
print("check_tor=" + check)
print(metrics.strip())
print(f"html_bytes={html_path.stat().st_size if html_path.exists() else 0}")
print(f"has_html={'<html' in html[:3000].lower()}")
print(f"has_google={'Google' in html[:10000]}")
PY

python3 /wfdef/vagrant-lab/scripts/analyze_capture.py "${result_dir}" "${transport}" > "${result_dir}/efficiency_summary.txt" || true
cat "${result_dir}/summary.txt"
cat "${result_dir}/efficiency_summary.txt" 2>/dev/null || true
