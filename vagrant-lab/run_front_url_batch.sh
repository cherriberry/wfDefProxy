#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wfdef_dir="$(cd "${lab_dir}/.." && pwd)"
repo_root="$(cd "${wfdef_dir}/.." && pwd)"

input_csv="${1:-${repo_root}/clean_urls_100_tor_accessible.csv}"
run_id="${WFDEF_URL_RUN_ID:-front_url_batch_$(date -u +%Y%m%d_%H%M%S)}"
results_root="${repo_root}/results/wfdef/front_url_batch"
host_run_dir="${results_root}/${run_id}"
milestone_file="${host_run_dir}/MILESTONES.md"

mkdir -p "${host_run_dir}"

milestone() {
  local status="$1"
  local message="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  if [ ! -f "$milestone_file" ]; then
    {
      echo "# WFDefProxy FRONT URL Batch Milestones"
      echo
      echo "Run directory: ${host_run_dir}"
      echo
    } > "$milestone_file"
  fi
  printf -- '- `%s` **%s** %s\n' "$ts" "$status" "$message" | tee -a "$milestone_file"
}

if [ ! -f "$input_csv" ]; then
  echo "missing input CSV: ${input_csv}" >&2
  exit 2
fi

if ! id -nG | tr ' ' '\n' | grep -qx libvirt; then
  milestone "START" "Current shell lacks libvirt group; re-execing under sg libvirt."
  exec sg libvirt -c "cd '${lab_dir}' && WFDEF_URL_RUN_ID='${run_id}' bash './run_front_url_batch.sh' '${input_csv}'"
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
  awk -v key="$key" 'index($0, key "=") == 1 {print substr($0, length(key) + 2); exit}' "$file"
}

url_list_dir="${lab_dir}/url_lists"
mkdir -p "$url_list_dir"
url_list_name="${run_id}_urls.csv"
url_list_host="${url_list_dir}/${url_list_name}"
cp "$input_csv" "$url_list_host"

remote_input="/wfdef/vagrant-lab/url_lists/${url_list_name}"
remote_result_dir="/home/vagrant/wfdef-lab/results/front-url-batch/${run_id}"

{
  echo "run_id=${run_id}"
  echo "input_csv=${input_csv}"
  echo "host_run_dir=${host_run_dir}"
  echo "remote_input=${remote_input}"
  echo "remote_result_dir=${remote_result_dir}"
} | tee "${host_run_dir}/run.env"

milestone "START" "Ensuring wf-bridge VM is running."
run_vagrant up --provider=libvirt wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_up_bridge.log"
milestone "DONE" "wf-bridge VM is running."

milestone "START" "Ensuring wf-client browser VM is running."
run_vagrant up --provider=libvirt wf-client 2>&1 | tee "${host_run_dir}/vagrant_up_client.log"
milestone "DONE" "wf-client browser VM is running."

milestone "START" "Syncing updated WFDefProxy lab scripts and URL list into VMs."
run_vagrant rsync wf-bridge 2>&1 | tee "${host_run_dir}/vagrant_rsync_bridge.log"
run_vagrant rsync wf-client 2>&1 | tee "${host_run_dir}/vagrant_rsync_client.log"
milestone "DONE" "Scripts and URL list synced."

milestone "START" "Starting FRONT bridge on wf-bridge."
run_vagrant ssh wf-bridge -c "bash /wfdef/vagrant-lab/scripts/bridge_start.sh front" \
  2>&1 | tee "${host_run_dir}/bridge_start.stdout"
run_vagrant ssh wf-bridge -c "cat /home/vagrant/wfdef-lab/bridge-info-front.env" \
  > "${host_run_dir}/bridge-info.env"
milestone "DONE" "FRONT bridge generated bridge info."

bridge_ip="$(read_bridge_info_value BRIDGE_IP "${host_run_dir}/bridge-info.env")"
bridge_fingerprint="$(read_bridge_info_value BRIDGE_FINGERPRINT "${host_run_dir}/bridge-info.env")"
front_args="$(read_bridge_info_value FRONT_ARGS "${host_run_dir}/bridge-info.env")"
bridge_data_dir="$(read_bridge_info_value DATA_DIR "${host_run_dir}/bridge-info.env")"
front_args_b64="$(printf '%s' "${front_args}" | base64 -w0)"

milestone "START" "Running 100-URL FRONT visit batch on wf-client browser VM."
run_vagrant ssh wf-client -c \
  "python3 /wfdef/vagrant-lab/scripts/client_batch_front_urls.py \
    --input '${remote_input}' \
    --result-dir '${remote_result_dir}' \
    --bridge-ip '${bridge_ip}' \
    --bridge-fingerprint '${bridge_fingerprint}' \
    --front-args-b64 '${front_args_b64}' \
    --target 100" \
  2>&1 | tee "${host_run_dir}/client_batch.stdout"
milestone "DONE" "100-URL FRONT visit batch finished on wf-client."

milestone "START" "Copying client traces, metrics, and bridge logs back to host."
copy_from_vm wf-client "${remote_result_dir}" "${host_run_dir}/client"
copy_from_vm wf-bridge "${bridge_data_dir}/tor.log" "${host_run_dir}/bridge_tor.log" || true
copy_from_vm wf-bridge "${bridge_data_dir}/pt_state" "${host_run_dir}/bridge_pt_state" || true
milestone "DONE" "Artifacts copied to ${host_run_dir}."

if [ -f "${host_run_dir}/client/visit_metrics.csv" ]; then
  cp "${host_run_dir}/client/visit_metrics.csv" "${host_run_dir}/visit_metrics.csv"
fi
if [ -f "${host_run_dir}/client/run_summary.json" ]; then
  cp "${host_run_dir}/client/run_summary.json" "${host_run_dir}/run_summary.json"
fi
if [ -f "${host_run_dir}/client/summary.md" ]; then
  cp "${host_run_dir}/client/summary.md" "${host_run_dir}/summary.md"
fi

printf '%s\n' "${host_run_dir}" > "${results_root}/LATEST_FRONT_URL_BATCH"
milestone "DONE" "Run complete: ${host_run_dir}."
echo "done: ${host_run_dir}"
