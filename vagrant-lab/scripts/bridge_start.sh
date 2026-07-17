#!/usr/bin/env bash
set -euo pipefail

transport="${1:?usage: bridge_start.sh null|front}"
bridge_ip="${BRIDGE_IP:-192.168.56.20}"

case "$transport" in
  null)
    listen_port=34001
    transport_options=""
    ;;
  front)
    listen_port=34000
    transport_options="ServerTransportOptions front w-min=1 w-max=13 n-client=3000 n-server=3000"
    ;;
  *)
    echo "unknown transport: $transport" >&2
    exit 2
    ;;
esac

tor_bin="${TOR_BIN:-/usr/bin/tor}"
tor_lib="${TOR_LIB:-}"
obfs4proxy="/wfdef/obfs4proxy/obfs4proxy"
base_dir="/home/vagrant/wfdef-lab/${transport}-bridge"
data_dir="${base_dir}/data"
torrc="${base_dir}/torrc"
info_file="/home/vagrant/wfdef-lab/bridge-info-${transport}.env"

mkdir -p "$base_dir"
if [ -f "${data_dir}/tor.pid" ]; then
  old_pid="$(cat "${data_dir}/tor.pid" 2>/dev/null || true)"
  if [ -n "$old_pid" ]; then
    kill "$old_pid" 2>/dev/null || true
  fi
fi
pkill -f "DataDirectory ${data_dir}" 2>/dev/null || true
fuser -k "${listen_port}/tcp" 2>/dev/null || true
rm -rf "$data_dir"
mkdir -p "$data_dir"

cat > "$torrc" <<EOF_TORRC
DataDirectory ${data_dir}
Log notice file ${data_dir}/tor.log
RunAsDaemon 1
PidFile ${data_dir}/tor.pid
AvoidDiskWrites 1
SocksPort 0
AssumeReachable 1
PublishServerDescriptor 0
ExitPolicy reject *:*
ORPort auto
ExtORPort auto
Nickname wfdefvm${transport}
BridgeRelay 1
ServerTransportListenAddr ${transport} 0.0.0.0:${listen_port}
ServerTransportPlugin ${transport} exec ${obfs4proxy}
${transport_options}
EOF_TORRC

if [ -n "$tor_lib" ]; then
  env LD_LIBRARY_PATH="$tor_lib" "$tor_bin" -f "$torrc"
else
  "$tor_bin" -f "$torrc"
fi

for _ in $(seq 1 "${TOR_BOOTSTRAP_WAIT:-600}"); do
  if grep -q "Bootstrapped 100% (done): Done" "${data_dir}/tor.log" 2>/dev/null &&
     [ -f "${data_dir}/fingerprint" ]; then
    if [ "$transport" = "null" ]; then
      break
    fi
    if grep -R -q "cert=" "${data_dir}/pt_state" 2>/dev/null; then
      break
    fi
  fi
  sleep 1
done

if ! grep -q "Bootstrapped 100% (done): Done" "${data_dir}/tor.log" 2>/dev/null; then
  echo "bridge tor did not bootstrap" >&2
  tail -120 "${data_dir}/tor.log" >&2 || true
  exit 1
fi

fingerprint="$(awk '{print $2}' "${data_dir}/fingerprint")"
front_args=""
if [ "$transport" = "front" ]; then
  front_line="$(grep -R -h -m1 "cert=" "${data_dir}/pt_state" 2>/dev/null || true)"
  if [ -z "$front_line" ]; then
    echo "front bridgeline with cert= was not generated" >&2
    find "${data_dir}/pt_state" -maxdepth 2 -type f -print -exec sed -n '1,20p' {} \; >&2 || true
    exit 1
  fi
  front_args="$(printf '%s' "$front_line" | sed -E 's/^.*cert=/cert=/')"
fi

cat > "$info_file" <<EOF_INFO
TRANSPORT=${transport}
BRIDGE_IP=${bridge_ip}
BRIDGE_PORT=${listen_port}
BRIDGE_FINGERPRINT=${fingerprint}
FRONT_ARGS=${front_args}
DATA_DIR=${data_dir}
TOR_LOG=${data_dir}/tor.log
EOF_INFO

cat "$info_file"
