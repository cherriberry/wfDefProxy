#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wfdef_dir="$(cd "${lab_dir}/.." && pwd)"
repo_root="$(cd "${wfdef_dir}/.." && pwd)"

input_csv="${1:-${repo_root}/url_csv/clean_urls_350.csv}"
run_id="${WFDEF_NULL_TBB_RUN_ID:-null_tbb_url_success_$(date -u +%Y%m%d_%H%M%S)}"
target_urls="${WFDEF_NULL_TBB_TARGET_URLS:-250}"
visits_per_url="${WFDEF_NULL_TBB_VISITS_PER_URL:-5}"
top_limit="${WFDEF_NULL_TBB_TOP_LIMIT:-110}"
top_output="${WFDEF_NULL_TBB_TOP_OUTPUT:-${repo_root}/url_csv/clean_urls_250_wfdef_null_top110.csv}"
results_root="${repo_root}/results/wfdef/null_tbb_url_success"
host_run_dir="${results_root}/${run_id}"
milestone_file="${host_run_dir}/MILESTONES.md"
record_file="${host_run_dir}/EXPERIMENT_RECORD.md"

mkdir -p "${host_run_dir}" "$(dirname "${top_output}")"

milestone() {
  local status="$1"
  local message="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  if [ ! -f "$milestone_file" ]; then
    {
      echo "# WFDefProxy Null TBB URL Success Milestones"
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

current_milestone="initializing"
trap 'status=$?; milestone "FAIL" "${current_milestone} failed with exit status ${status}."; exit "$status"' ERR

if [ ! -f "$input_csv" ]; then
  echo "missing input CSV: ${input_csv}" >&2
  exit 2
fi

if ! id -nG | tr ' ' '\n' | grep -qx libvirt; then
  milestone "START" "Current shell lacks libvirt group; re-execing under sg libvirt."
  exec sg libvirt -c "cd '${lab_dir}' && WFDEF_NULL_TBB_RUN_ID='${run_id}' WFDEF_NULL_TBB_TARGET_URLS='${target_urls}' WFDEF_NULL_TBB_VISITS_PER_URL='${visits_per_url}' WFDEF_NULL_TBB_TOP_LIMIT='${top_limit}' WFDEF_NULL_TBB_TOP_OUTPUT='${top_output}' bash './run_null_tbb_url_success.sh' '${input_csv}'"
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
remote_result_dir="/home/vagrant/wfdef-lab/results/null-tbb-url-success/${run_id}"
remote_smoke_dir="/home/vagrant/wfdef-lab/results/null-tbb-url-success/${run_id}_smoke"
remote_top_output="${remote_result_dir}/top_${top_limit}_urls.csv"

{
  echo "run_id=${run_id}"
  echo "input_csv=${input_csv}"
  echo "target_urls=${target_urls}"
  echo "visits_per_url=${visits_per_url}"
  echo "top_limit=${top_limit}"
  echo "top_output=${top_output}"
  echo "host_run_dir=${host_run_dir}"
  echo "remote_input=${remote_input}"
  echo "remote_result_dir=${remote_result_dir}"
  echo "remote_top_output=${remote_top_output}"
  echo "standard=WFDefProxy_null_TorBrowser_fresh_copy_per_visit_70s_load_5s_wait_no_pcap_no_defense"
} | tee "${host_run_dir}/run.env"

{
  echo "# WFDefProxy Null TBB URL Success Record"
  echo
  echo "Run directory: ${host_run_dir}"
  echo "Run ID: ${run_id}"
  echo "Created UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo
  echo "## Plan"
  echo
  echo "- Use wf-bridge as WFDefProxy null bridge and wf-client as Tor Browser client."
  echo "- No defense transport is enabled beyond WFDefProxy null."
  echo "- No pcap, nstat, tcpdump, or traffic trace capture is started."
  echo "- Visit the first ${target_urls} URLs from ${input_csv}, ${visits_per_url} browser visits per URL."
  echo "- Each visit uses a fresh copy of the Tor Browser directory, max 70s page load and 5s post-load wait."
  echo "- Python/Selenium records success/failure, title, and screenshot probe results; final ranking uses only per-URL success rate."
  echo
  echo "## Milestones"
  echo
} > "$record_file"

milestone "START" "Milestone 1 complete before runner: input/Vagrant/scripts audited and null-only flow selected."
current_milestone="Milestone 3: start wf-bridge VM"
milestone "START" "Milestone 3: ensuring wf-bridge VM is running."
run_vagrant up --provider=libvirt wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_up_bridge.log"
milestone "DONE" "wf-bridge VM is running."

current_milestone="Milestone 3: start wf-client VM"
milestone "START" "Ensuring wf-client VM is running."
run_vagrant up --provider=libvirt wf-client 2>&1 | tee "${host_run_dir}/vagrant_up_client.log"
milestone "DONE" "wf-client VM is running."

current_milestone="Milestone 3: sync scripts and URL list"
milestone "START" "Syncing updated scripts and URL list into both VMs."
run_vagrant rsync wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_rsync_bridge.log"
run_vagrant rsync wf-client 2>&1 | tee "${host_run_dir}/vagrant_rsync_client.log"
milestone "DONE" "Scripts and URL list synced."

current_milestone="Milestone 3: provision Tor Browser on wf-client"
milestone "START" "Provisioning Tor Browser Bundle and Selenium dependencies on wf-client."
run_vagrant ssh wf-client -c "sudo bash /wfdef/vagrant-lab/scripts/provision_tor_browser_bundle.sh" \
  2>&1 | tee "${host_run_dir}/provision_tbb_client.log"
milestone "DONE" "Tor Browser Bundle and geckodriver are ready on wf-client."

current_milestone="Milestone 4: start WFDefProxy null bridge"
milestone "START" "Starting WFDefProxy null bridge on wf-bridge."
run_vagrant ssh wf-bridge -c "bash /wfdef/vagrant-lab/scripts/bridge_start.sh null" \
  2>&1 | tee "${host_run_dir}/bridge_start.stdout"
run_vagrant ssh wf-bridge -c "cat /home/vagrant/wfdef-lab/bridge-info-null.env" \
  | tr -d '\r' > "${host_run_dir}/bridge-info.env"
milestone "DONE" "Null bridge generated bridge info."

bridge_ip="$(read_bridge_info_value BRIDGE_IP "${host_run_dir}/bridge-info.env")"
bridge_fingerprint="$(read_bridge_info_value BRIDGE_FINGERPRINT "${host_run_dir}/bridge-info.env")"
bridge_data_dir="$(read_bridge_info_value DATA_DIR "${host_run_dir}/bridge-info.env")"

if [ -z "$bridge_ip" ] || [ -z "$bridge_fingerprint" ]; then
  milestone "FAIL" "Bridge info is missing IP or fingerprint."
  exit 1
fi

current_milestone="Milestone 4: smoke-check wf-client through WFDefProxy null"
milestone "START" "Milestone 4: smoke-checking wf-client Tor through WFDefProxy null bridge."
run_vagrant ssh wf-client -c \
  "python3 /wfdef/vagrant-lab/scripts/client_tbb_null_url_success.py \
    --input '${remote_input}' \
    --result-dir '${remote_smoke_dir}' \
    --bridge-ip '${bridge_ip}' \
    --bridge-fingerprint '${bridge_fingerprint}' \
    --target 1 \
    --check-only" \
  2>&1 | tee "${host_run_dir}/client_null_smoke.stdout"
milestone "DONE" "wf-client can bootstrap Tor through WFDefProxy null."

current_milestone="Milestone 5: visit URLs"
milestone "START" "Milestone 5: visiting first ${target_urls} URLs, ${visits_per_url} fresh-browser visits per URL."
client_status=0
set +e
run_vagrant ssh wf-client -c \
  "python3 /wfdef/vagrant-lab/scripts/client_tbb_null_url_success.py \
    --input '${remote_input}' \
    --result-dir '${remote_result_dir}' \
    --bridge-ip '${bridge_ip}' \
    --bridge-fingerprint '${bridge_fingerprint}' \
    --target '${target_urls}' \
    --visits-per-url '${visits_per_url}' \
    --top-limit '${top_limit}' \
    --top-output '${remote_top_output}' \
    --early-stop-full-success '${top_limit}' \
    --page-load-timeout 70 \
    --browser-startup-timeout 60 \
    --selenium-read-timeout 90 \
    --browser-visit-hard-timeout 140 \
    --post-load-wait 5 \
    --max-system-retries 2 \
    --discard-runtime-copy" \
  2>&1 | tee "${host_run_dir}/client_null_tbb_url_success.stdout"
client_status="${PIPESTATUS[0]}"
set -e
if [ "$client_status" -eq 0 ]; then
  milestone "DONE" "URL visit run finished on wf-client."
else
  milestone "FAIL" "URL visit run exited with status ${client_status}; copying available artifacts."
fi

current_milestone="Milestone 6: copy artifacts and export top URL CSV"
milestone "START" "Copying success-rate CSVs, titles, screenshots, and Tor logs back to host."
copy_from_vm wf-client "${remote_result_dir}" "${host_run_dir}/client" || true
copy_from_vm wf-client "${remote_smoke_dir}" "${host_run_dir}/client_smoke" || true
copy_from_vm wf-bridge "${bridge_data_dir}/tor.log" "${host_run_dir}/bridge_tor.log" || true
milestone "DONE" "Artifacts copied to ${host_run_dir}."

if [ -f "${host_run_dir}/client/attempt_results.csv" ]; then
  cp "${host_run_dir}/client/attempt_results.csv" "${host_run_dir}/attempt_results.csv"
fi
if [ -f "${host_run_dir}/client/per_url_success.csv" ]; then
  cp "${host_run_dir}/client/per_url_success.csv" "${host_run_dir}/per_url_success.csv"
fi
if [ -f "${host_run_dir}/client/run_summary.json" ]; then
  cp "${host_run_dir}/client/run_summary.json" "${host_run_dir}/run_summary.json"
fi
if [ -f "${host_run_dir}/client/summary.md" ]; then
  cp "${host_run_dir}/client/summary.md" "${host_run_dir}/summary.md"
fi
if [ -f "${host_run_dir}/client/top_${top_limit}_urls.csv" ]; then
  cp "${host_run_dir}/client/top_${top_limit}_urls.csv" "${host_run_dir}/top_${top_limit}_urls.csv"
  cp "${host_run_dir}/client/top_${top_limit}_urls.csv" "${top_output}"
  milestone "DONE" "Milestone 6: top ${top_limit} success-rate URLs written to ${top_output}."
else
  milestone "FAIL" "Milestone 6: top URL CSV was not produced."
fi

printf '%s\n' "${host_run_dir}" > "${results_root}/LATEST_NULL_TBB_URL_SUCCESS"
{
  echo
  echo "## Actual Results"
  echo
  echo "- Finished UTC: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  echo "- Attempt CSV: ${host_run_dir}/attempt_results.csv"
  echo "- Per-URL success CSV: ${host_run_dir}/per_url_success.csv"
  echo "- Top URL CSV: ${host_run_dir}/top_${top_limit}_urls.csv"
  echo "- Requested top URL CSV copy: ${top_output}"
  echo "- Summary: ${host_run_dir}/summary.md"
} >> "$record_file"

if [ "$client_status" -ne 0 ]; then
  exit "$client_status"
fi

echo "done: ${host_run_dir}"
echo "top: ${top_output}"
