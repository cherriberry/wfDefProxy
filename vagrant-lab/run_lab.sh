#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wfdef_dir="$(cd "${lab_dir}/.." && pwd)"
captures_dir="${wfdef_dir}/captures"
run_id="${WFDEF_RUN_ID:-tor_vm_$(date -u +%Y%m%d_%H%M%S)}"
run_dir="${captures_dir}/${run_id}"

mkdir -p "$run_dir"
printf '%s\n' "$run_dir" > "${captures_dir}/LATEST_VM_RUN"

milestone_file="${run_dir}/MILESTONES.md"

milestone() {
  local status="$1"
  local message="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  mkdir -p "$run_dir"
  if [ ! -f "$milestone_file" ]; then
    {
      echo "# WFDefProxy VM Experiment Milestones"
      echo
      echo "Run directory: ${run_dir}"
      echo
    } > "$milestone_file"
  fi
  printf -- '- `%s` **%s** %s\n' "$ts" "$status" "$message" | tee -a "$milestone_file"
}

if ! id -nG | tr ' ' '\n' | grep -qx libvirt; then
  mkdir -p "$run_dir"
  milestone "START" "Current shell lacks libvirt group; re-execing under sg libvirt."
  exec sg libvirt -c "cd '${lab_dir}' && WFDEF_RUN_ID='${run_id}' bash './run_lab.sh'"
fi

cd "$lab_dir"

run_vagrant() {
  vagrant "$@"
}

run_vagrant_retry() {
  local attempts="$1"
  shift
  local attempt=1
  while [ "$attempt" -le "$attempts" ]; do
    if run_vagrant "$@"; then
      return 0
    fi
    if [ "$attempt" -eq "$attempts" ]; then
      return 1
    fi
    sleep 10
    attempt=$((attempt + 1))
  done
}

ensure_vm_running() {
  local vm="$1"
  milestone "START" "Ensuring ${vm} VM is running."
  run_vagrant up --provider=libvirt "$vm"
  milestone "DONE" "${vm} VM is running."
}

copy_from_vm() {
  local vm="$1"
  local remote_path="$2"
  local local_path="$3"
  local cfg
  cfg="$(mktemp)"
  run_vagrant ssh-config "$vm" > "$cfg"
  scp -F "$cfg" -r "${vm}:${remote_path}" "$local_path"
  rm -f "$cfg"
}

read_bridge_info_value() {
  local key="$1"
  local file="$2"
  awk -v key="$key" 'index($0, key "=") == 1 {print substr($0, length(key) + 2); exit}' "$file"
}

run_plain_tor_baseline() {
  local out="${run_dir}/step1_plain_tor_host"
  milestone "START" "Step 1 host Tor baseline: curl Google through 127.0.0.1:19050."
  mkdir -p "$out"
  curl --socks5-hostname 127.0.0.1:19050 --connect-timeout 20 --max-time 60 \
    -sS https://check.torproject.org/api/ip > "${out}/check_tor.json"
  nstat -az > "${out}/nstat_before_google.txt" 2> "${out}/nstat_before_google.stderr" || true
  curl --socks5-hostname 127.0.0.1:19050 \
    --connect-timeout 30 --max-time 120 \
    -L --compressed \
    -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36' \
    -H 'Accept-Language: en-US,en;q=0.9' \
    -D "${out}/google_home.headers" \
    -o "${out}/google_home.html" \
    -w 'http_code=%{http_code}\nurl_effective=%{url_effective}\nremote_ip=%{remote_ip}\nsize_download=%{size_download}\ntime_namelookup=%{time_namelookup}\ntime_connect=%{time_connect}\ntime_appconnect=%{time_appconnect}\ntime_starttransfer=%{time_starttransfer}\ntime_total=%{time_total}\n' \
    https://www.google.com/ > "${out}/curl_metrics.txt"
  nstat -az > "${out}/nstat_after_google.txt" 2> "${out}/nstat_after_google.stderr" || true
  python3 "${lab_dir}/scripts/summarize_capture.py" "$out" plain_tor_host > "${out}/summary.txt"
  python3 "${lab_dir}/scripts/analyze_capture.py" "$out" plain_tor_host > "${out}/efficiency_summary.txt" || true
  cat "${out}/summary.txt"
  cat "${out}/efficiency_summary.txt" 2>/dev/null || true
  milestone "DONE" "Step 1 host Tor baseline completed; artifacts in ${out}."
}

run_transport() {
  local transport="$1"
  local step_name="$2"
  local out="${run_dir}/${step_name}"
  milestone "START" "${step_name}: starting ${transport} bridge VM service."
  mkdir -p "$out"

  ensure_vm_running wf-bridge
  ensure_vm_running wf-client

  run_vagrant ssh wf-bridge -c "bash /wfdef/vagrant-lab/scripts/bridge_start.sh ${transport}" | tee "${out}/bridge_start.stdout"
  run_vagrant ssh wf-bridge -c "cat /home/vagrant/wfdef-lab/bridge-info-${transport}.env" > "${out}/bridge-info.env"
  milestone "DONE" "${step_name}: bridge side generated bridge info."

  local bridge_ip
  local bridge_fingerprint
  local front_args
  local data_dir
  bridge_ip="$(read_bridge_info_value BRIDGE_IP "${out}/bridge-info.env")"
  bridge_fingerprint="$(read_bridge_info_value BRIDGE_FINGERPRINT "${out}/bridge-info.env")"
  front_args="$(read_bridge_info_value FRONT_ARGS "${out}/bridge-info.env")"
  data_dir="$(read_bridge_info_value DATA_DIR "${out}/bridge-info.env")"

  local front_args_b64=""
  if [ "${transport}" = "front" ]; then
    front_args_b64="$(printf '%s' "${front_args}" | base64 -w0)"
  fi

  run_vagrant ssh wf-client -c \
    "BRIDGE_IP='${bridge_ip}' BRIDGE_FINGERPRINT='${bridge_fingerprint}' FRONT_ARGS_B64='${front_args_b64}' bash /wfdef/vagrant-lab/scripts/client_run.sh ${transport}" \
    | tee "${out}/client_run.stdout"
  milestone "DONE" "${step_name}: client Tor run and Google fetch completed."

  copy_from_vm wf-client "/home/vagrant/wfdef-lab/results/${transport}" "${out}/client"
  copy_from_vm wf-bridge "${data_dir}/tor.log" "${out}/bridge_tor.log"
  copy_from_vm wf-bridge "${data_dir}/pt_state" "${out}/bridge_pt_state"
  python3 "${lab_dir}/scripts/analyze_capture.py" "${out}/client" "${transport}" > "${out}/client/host_efficiency_summary.txt" || true
  milestone "DONE" "${step_name}: copied VM artifacts to ${out}."
}

echo "run_dir=${run_dir}" | tee "${run_dir}/run.log"
date -u +"started_at=%Y-%m-%dT%H:%M:%SZ" | tee -a "${run_dir}/run.log"
milestone "START" "Experiment run started."

run_plain_tor_baseline 2>&1 | tee -a "${run_dir}/run.log" || milestone "WARN" "Step 1 host Tor baseline failed; continuing with VM null/front measurement."

milestone "START" "Starting wf-bridge VM with libvirt."
run_vagrant up --provider=libvirt wf-bridge 2>&1 | tee "${run_dir}/vagrant_up_bridge.log"
milestone "DONE" "wf-bridge VM is up."
milestone "START" "Starting wf-client VM with libvirt."
run_vagrant up --provider=libvirt wf-client 2>&1 | tee "${run_dir}/vagrant_up_client.log"
milestone "DONE" "wf-client VM is up."

milestone "START" "Syncing updated lab scripts into VMs."
run_vagrant rsync wf-bridge 2>&1 | tee "${run_dir}/vagrant_rsync_bridge.log"
run_vagrant rsync wf-client 2>&1 | tee "${run_dir}/vagrant_rsync_client.log"
milestone "DONE" "Updated lab scripts synced into VMs."

milestone "START" "Provisioning VM dependencies including tcpdump."
run_vagrant_retry 2 provision wf-bridge 2>&1 | tee "${run_dir}/vagrant_provision_bridge.log"
run_vagrant_retry 2 provision wf-client 2>&1 | tee "${run_dir}/vagrant_provision_client.log"
milestone "DONE" "VM dependencies provisioned."

run_transport null step2_wfdefproxy_null_vm 2>&1 | tee "${run_dir}/step2.log"
milestone "DONE" "Step 2 null transport experiment finished."
run_transport front step3_wfdefproxy_front_vm 2>&1 | tee "${run_dir}/step3.log"
milestone "DONE" "Step 3 FRONT transport experiment finished."

milestone "START" "Running basic Google single-trace null-vs-FRONT classification sanity check."
python3 "${lab_dir}/scripts/basic_trace_classifier.py" "${run_dir}" | tee "${run_dir}/classification_sanity_google.txt" || true
milestone "DONE" "Google single-trace classification sanity check recorded."

date -u +"finished_at=%Y-%m-%dT%H:%M:%SZ" | tee -a "${run_dir}/run.log"
milestone "DONE" "Experiment run finished."
echo "done: ${run_dir}" | tee -a "${run_dir}/run.log"
