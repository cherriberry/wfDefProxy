#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wfdef_dir="$(cd "${lab_dir}/.." && pwd)"
repo_root="$(cd "${wfdef_dir}/.." && pwd)"

input_csv="${1:-${repo_root}/clean_urls_350.csv}"
run_id="${WFDEF_TBB_SELECT_RUN_ID:-front_tbb_url_select_$(date -u +%Y%m%d_%H%M%S)}"
target_attempts="${WFDEF_TBB_SELECT_TARGET_ATTEMPTS:-350}"
target_accessible="${WFDEF_TBB_SELECT_TARGET_ACCESSIBLE:-100}"
selected_output="${WFDEF_TBB_SELECTED_OUTPUT:-${repo_root}/clean_urls_100_wfdef_front_accessible.csv}"
results_root="${repo_root}/results/wfdef/front_tbb_url_select"
host_run_dir="${results_root}/${run_id}"
milestone_file="${host_run_dir}/MILESTONES.md"
record_file="${host_run_dir}/EXPERIMENT_RECORD.md"

mkdir -p "${host_run_dir}" "$(dirname "${selected_output}")"

milestone() {
  local status="$1"
  local message="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  if [ ! -f "$milestone_file" ]; then
    {
      echo "# WFDefProxy FRONT TBB URL Selection Milestones"
      echo
      echo "Run directory: ${host_run_dir}"
      echo
    } > "$milestone_file"
  fi
  printf -- '- `%s` **%s** %s\n' "$ts" "$status" "$message" | tee -a "$milestone_file"
  if [ -f "$record_file" ]; then
    printf -- '- `%s` **%s** %s\n' "$ts" "$status" "$message" >> "$record_file"
  fi
}

if [ ! -f "$input_csv" ]; then
  echo "missing input CSV: ${input_csv}" >&2
  exit 2
fi

if ! id -nG | tr ' ' '\n' | grep -qx libvirt; then
  milestone "START" "Current shell lacks libvirt group; re-execing under sg libvirt."
  exec sg libvirt -c "cd '${lab_dir}' && WFDEF_TBB_SELECT_RUN_ID='${run_id}' WFDEF_TBB_SELECT_TARGET_ATTEMPTS='${target_attempts}' WFDEF_TBB_SELECT_TARGET_ACCESSIBLE='${target_accessible}' WFDEF_TBB_SELECTED_OUTPUT='${selected_output}' bash './run_front_tbb_select_accessible_urls.sh' '${input_csv}'"
fi

cd "$lab_dir"

run_vagrant() {
  vagrant "$@"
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
  awk -v key="$key" 'index($0, key "=") == 1 {value = substr($0, length(key) + 2); sub(/\r$/, "", value); print value; exit}' "$file"
}

url_list_dir="${lab_dir}/url_lists"
mkdir -p "$url_list_dir"
url_list_name="${run_id}_urls.csv"
url_list_host="${url_list_dir}/${url_list_name}"
cp "$input_csv" "$url_list_host"

remote_input="/wfdef/vagrant-lab/url_lists/${url_list_name}"
remote_result_dir="/home/vagrant/wfdef-lab/results/front-tbb-url-select/${run_id}"
remote_selected_output="${remote_result_dir}/selected_accessible_urls_${target_accessible}.csv"

{
  echo "run_id=${run_id}"
  echo "input_csv=${input_csv}"
  echo "selected_output=${selected_output}"
  echo "target_attempts=${target_attempts}"
  echo "target_accessible=${target_accessible}"
  echo "host_run_dir=${host_run_dir}"
  echo "remote_input=${remote_input}"
  echo "remote_result_dir=${remote_result_dir}"
  echo "remote_selected_output=${remote_selected_output}"
  echo "standard=max_70s_page_load_plus_5s_post_load_fresh_tbb_reset_stop_after_${target_accessible}_accessible"
} | tee "${host_run_dir}/run.env"

{
  echo "# WFDefProxy FRONT TBB Accessible URL Selection Record"
  echo
  echo "Run directory: ${host_run_dir}"
  echo "Run ID: ${run_id}"
  echo "Created UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo
  echo "## Experiment Plan"
  echo
  echo "- Read candidate URLs sequentially from ${input_csv}."
  echo "- Use WFDefProxy FRONT with wf-client as browser/client and wf-bridge as bridge."
  echo "- Use one fresh Tor Browser Bundle copy per visit."
  echo "- Limit page load to 70s, wait 5s after page load/timeout handling, then close the browser."
  echo "- Continue until ${target_accessible} URLs have browser_accessible=1 or ${target_attempts} candidates have been attempted."
  echo "- Capture per-visit pcap, nstat before/after deltas, page load status, timeout status, byte counts, packet counts, retransmission metrics, screenshots, page source, and selected URL CSV."
  echo
  echo "## Code Changes Applied For This Run"
  echo
  echo "- Added --stop-after-accessible and --selected-output to client_tbb_batch_front_urls.py."
  echo "- Added a per-navigation SIGALRM guard for normal Selenium timeout handling."
  echo "- Added a per-visit child-process hard wall timeout of 330s to terminate Selenium/geckodriver stalls and still write a timeout row."
  echo "- Added run_front_tbb_select_accessible_urls.sh to run sequential selection from a larger candidate CSV."
  echo
  echo "## Folder Architecture"
  echo
  echo "- Host run dir: ${host_run_dir}"
  echo "- Host logs: ${host_run_dir}/*.log and ${host_run_dir}/*.stdout"
  echo "- Host copied client artifacts: ${host_run_dir}/client/"
  echo "- Host selected CSV: ${host_run_dir}/selected_accessible_urls_${target_accessible}.csv"
  echo "- Requested selected CSV copy: ${selected_output}"
  echo "- VM client live result dir: ${remote_result_dir}"
  echo "- VM per-visit artifacts: ${remote_result_dir}/visits/<rank>_<domain>/"
  echo "- Bridge log source: bridge DATA_DIR/tor.log copied to ${host_run_dir}/bridge_tor.log"
  echo
  echo "## Experiment Steps And Milestones"
  echo
} > "$record_file"

milestone "START" "Ensuring wf-bridge VM is running."
run_vagrant up --provider=libvirt wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_up_bridge.log"
milestone "DONE" "wf-bridge VM is running."

milestone "START" "Ensuring wf-client browser VM is running."
run_vagrant up --provider=libvirt wf-client 2>&1 | tee "${host_run_dir}/vagrant_up_client.log"
milestone "DONE" "wf-client browser VM is running."

milestone "START" "Syncing updated scripts and URL list into VMs."
run_vagrant rsync wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_rsync_bridge.log"
run_vagrant rsync wf-client 2>&1 | tee "${host_run_dir}/vagrant_rsync_client.log"
milestone "DONE" "Scripts and URL list synced."

milestone "START" "Provisioning Tor Browser Bundle on wf-client."
run_vagrant ssh wf-client -c "sudo bash /wfdef/vagrant-lab/scripts/provision_tor_browser_bundle.sh" \
  2>&1 | tee "${host_run_dir}/provision_tbb_client.log"
milestone "DONE" "Tor Browser Bundle is ready on wf-client."

milestone "START" "Starting FRONT bridge on wf-bridge."
run_vagrant ssh wf-bridge -c "bash /wfdef/vagrant-lab/scripts/bridge_start.sh front" \
  2>&1 | tee "${host_run_dir}/bridge_start.stdout"
run_vagrant ssh wf-bridge -c "cat /home/vagrant/wfdef-lab/bridge-info-front.env" \
  | tr -d '\r' > "${host_run_dir}/bridge-info.env"
milestone "DONE" "FRONT bridge generated bridge info."

bridge_ip="$(read_bridge_info_value BRIDGE_IP "${host_run_dir}/bridge-info.env")"
bridge_fingerprint="$(read_bridge_info_value BRIDGE_FINGERPRINT "${host_run_dir}/bridge-info.env")"
front_args="$(read_bridge_info_value FRONT_ARGS "${host_run_dir}/bridge-info.env")"
bridge_data_dir="$(read_bridge_info_value DATA_DIR "${host_run_dir}/bridge-info.env")"
front_args_b64="$(printf '%s' "${front_args}" | base64 -w0)"

milestone "START" "Selecting first ${target_accessible} browser-accessible URLs on wf-client."
client_status=0
set +e
run_vagrant ssh wf-client -c \
  "python3 /wfdef/vagrant-lab/scripts/client_tbb_batch_front_urls.py \
    --input '${remote_input}' \
    --result-dir '${remote_result_dir}' \
    --bridge-ip '${bridge_ip}' \
    --bridge-fingerprint '${bridge_fingerprint}' \
    --front-args-b64 '${front_args_b64}' \
    --target '${target_attempts}' \
    --stop-after-accessible '${target_accessible}' \
    --selected-output '${remote_selected_output}' \
    --page-load-timeout 70 \
    --browser-startup-timeout 180 \
    --selenium-read-timeout 240 \
    --browser-visit-hard-timeout 330 \
    --post-load-wait 5 \
    --discard-runtime-copy" \
  2>&1 | tee "${host_run_dir}/client_tbb_select.stdout"
client_status="${PIPESTATUS[0]}"
set -e
if [ "$client_status" -eq 0 ]; then
  milestone "DONE" "Selection run finished on wf-client."
else
  milestone "FAIL" "Selection run exited with status ${client_status}; copying available artifacts."
fi

milestone "START" "Copying selection traces, metrics, screenshots, and bridge logs back to host."
copy_from_vm wf-client "${remote_result_dir}" "${host_run_dir}/client"
copy_from_vm wf-bridge "${bridge_data_dir}/tor.log" "${host_run_dir}/bridge_tor.log" || true
copy_from_vm wf-bridge "${bridge_data_dir}/pt_state" "${host_run_dir}/bridge_pt_state" || true
milestone "DONE" "Artifacts copied to ${host_run_dir}."

if [ -f "${host_run_dir}/client/browser_metrics.csv" ]; then
  cp "${host_run_dir}/client/browser_metrics.csv" "${host_run_dir}/browser_metrics.csv"
fi
if [ -f "${host_run_dir}/client/run_summary.json" ]; then
  cp "${host_run_dir}/client/run_summary.json" "${host_run_dir}/run_summary.json"
fi
if [ -f "${host_run_dir}/client/summary.md" ]; then
  cp "${host_run_dir}/client/summary.md" "${host_run_dir}/summary.md"
fi
if [ -f "${host_run_dir}/client/selected_accessible_urls_${target_accessible}.csv" ]; then
  python3 - "${host_run_dir}/client/selected_accessible_urls_${target_accessible}.csv" \
    "${host_run_dir}/selected_accessible_urls_${target_accessible}.csv" \
    "${selected_output}" \
    "${remote_result_dir}" \
    "${host_run_dir}/client" <<'PY'
import csv
import sys
from pathlib import Path

src = Path(sys.argv[1])
host_selected = Path(sys.argv[2])
requested = Path(sys.argv[3])
remote_base = sys.argv[4]
host_base = sys.argv[5]

rows = list(csv.DictReader(src.open(newline="", encoding="utf-8")))
fields = list(rows[0].keys()) if rows else []
for row in rows:
    for key in ("trace_pcap", "visit_dir"):
        value = row.get(key, "")
        if value.startswith(remote_base):
            row[key] = value.replace(remote_base, host_base, 1)
for path in (host_selected, requested):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
PY
fi

printf '%s\n' "${host_run_dir}" > "${results_root}/LATEST_FRONT_TBB_URL_SELECT"
milestone "DONE" "Run complete: ${host_run_dir}."
{
  echo
  echo "## Actual Results"
  echo
  echo "- Finished UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "- Metrics CSV: ${host_run_dir}/browser_metrics.csv"
  echo "- Run summary JSON: ${host_run_dir}/run_summary.json"
  echo "- Human summary: ${host_run_dir}/summary.md"
  echo "- Selected URL CSV: ${host_run_dir}/selected_accessible_urls_${target_accessible}.csv"
  echo "- Requested selected URL CSV copy: ${selected_output}"
  echo "- Per-visit pcap/trace artifacts: ${host_run_dir}/client/visits/"
} >> "$record_file"

if [ "$client_status" -ne 0 ]; then
  exit "$client_status"
fi

echo "done: ${host_run_dir}"
echo "selected: ${selected_output}"
