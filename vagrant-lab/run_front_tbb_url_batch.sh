#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wfdef_dir="$(cd "${lab_dir}/.." && pwd)"
repo_root="$(cd "${wfdef_dir}/.." && pwd)"

input_csv="${1:-${repo_root}/clean_urls_100_tor_accessible.csv}"
run_id="${WFDEF_TBB_URL_RUN_ID:-front_tbb_url_batch_$(date -u +%Y%m%d_%H%M%S)}"
results_root="${repo_root}/results/wfdef/front_tbb_url_batch"
host_run_dir="${results_root}/${run_id}"
milestone_file="${host_run_dir}/MILESTONES.md"
record_file="${host_run_dir}/EXPERIMENT_RECORD.md"

mkdir -p "${host_run_dir}"

milestone() {
  local status="$1"
  local message="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  if [ ! -f "$milestone_file" ]; then
    {
      echo "# WFDefProxy FRONT TBB URL Batch Milestones"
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
  exec sg libvirt -c "cd '${lab_dir}' && WFDEF_TBB_URL_RUN_ID='${run_id}' bash './run_front_tbb_url_batch.sh' '${input_csv}'"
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
remote_result_dir="/home/vagrant/wfdef-lab/results/front-tbb-url-batch/${run_id}"

{
  echo "run_id=${run_id}"
  echo "input_csv=${input_csv}"
  echo "host_run_dir=${host_run_dir}"
  echo "remote_input=${remote_input}"
  echo "remote_result_dir=${remote_result_dir}"
  echo "standard=max_70s_page_load_plus_5s_post_load_fresh_tbb_reset"
} | tee "${host_run_dir}/run.env"

{
  echo "# WFDefProxy FRONT TBB URL Batch Experiment Record"
  echo
  echo "Run directory: ${host_run_dir}"
  echo "Run ID: ${run_id}"
  echo "Created UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo
  echo "## Experiment Plan"
  echo
  echo "- Run 100 URLs from ${input_csv}."
  echo "- Use one fresh Tor Browser Bundle copy per visit."
  echo "- Use WFDefProxy FRONT with wf-client as browser/client and wf-bridge as bridge."
  echo "- Limit page load to 70s, wait 5s after page load/timeout handling, then close the browser."
  echo "- Capture per-visit pcap, nstat before/after deltas, page load status, timeout status, byte counts, packet counts, retransmission metrics, screenshots, and page source."
  echo
  echo "## Code State"
  echo
  echo "- Runner: wfdef/vagrant-lab/run_front_tbb_url_batch.sh"
  echo "- Browser batch script: wfdef/vagrant-lab/scripts/client_tbb_batch_front_urls.py"
  echo "- Shared FRONT client helpers: wfdef/vagrant-lab/scripts/client_batch_front_urls.py"
  echo "- Bridge starter: wfdef/vagrant-lab/scripts/bridge_start.sh"
  echo "- TBB provisioner: wfdef/vagrant-lab/scripts/provision_tor_browser_bundle.sh"
  echo "- Important guard: runner strips CR from bridge-info values before passing them to wf-client."
  echo
  echo "## Code Changes Applied Before This Run"
  echo
  echo "- Normalized bridge-info copied from wf-bridge by deleting CR characters before host parsing."
  echo "- Hardened read_bridge_info_value() to remove a trailing CR from each parsed value."
  echo "- Hardened client FRONT helper to strip bridge IP, bridge fingerprint, and base64 FRONT args before writing torrc."
  echo "- Added this experiment record file so plan, code state, folder architecture, milestones, and final result links live with the run artifacts."
  echo
  echo "## Folder Architecture"
  echo
  echo "- Host run dir: ${host_run_dir}"
  echo "- Host logs: ${host_run_dir}/*.log and ${host_run_dir}/*.stdout"
  echo "- Host copied client artifacts: ${host_run_dir}/client/"
  echo "- Host copied summary: ${host_run_dir}/browser_metrics.csv, ${host_run_dir}/run_summary.json, ${host_run_dir}/summary.md"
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

milestone "START" "Running Tor Browser 100-URL batch on wf-client."
run_vagrant ssh wf-client -c \
  "python3 /wfdef/vagrant-lab/scripts/client_tbb_batch_front_urls.py \
    --input '${remote_input}' \
    --result-dir '${remote_result_dir}' \
    --bridge-ip '${bridge_ip}' \
    --bridge-fingerprint '${bridge_fingerprint}' \
    --front-args-b64 '${front_args_b64}' \
    --target 100 \
    --page-load-timeout 70 \
    --browser-startup-timeout 180 \
    --selenium-read-timeout 240 \
    --post-load-wait 5 \
    --discard-runtime-copy" \
  2>&1 | tee "${host_run_dir}/client_tbb_batch.stdout"
milestone "DONE" "Tor Browser 100-URL batch finished on wf-client."

milestone "START" "Copying browser traces, metrics, screenshots, and bridge logs back to host."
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

printf '%s\n' "${host_run_dir}" > "${results_root}/LATEST_FRONT_TBB_URL_BATCH"
milestone "DONE" "Run complete: ${host_run_dir}."
{
  echo
  echo "## Actual Results"
  echo
  echo "- Finished UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "- Metrics CSV: ${host_run_dir}/browser_metrics.csv"
  echo "- Run summary JSON: ${host_run_dir}/run_summary.json"
  echo "- Human summary: ${host_run_dir}/summary.md"
  echo "- Per-visit pcap/trace artifacts: ${host_run_dir}/client/visits/"
} >> "$record_file"
echo "done: ${host_run_dir}"
