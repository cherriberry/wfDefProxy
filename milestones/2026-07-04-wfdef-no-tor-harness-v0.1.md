# Milestone: WFDefProxy No-Tor Harness v0.1

Date: 2026-07-04

## Goal

Complete a no-Tor WFDefProxy benchmark harness that directly runs the `null`
and `front` transports, replays converted CW traces, and emits defended trace
and overhead metrics for later FEC-as-FRONT comparison.

This milestone intentionally avoids starting `tor` or the existing managed
`obfs4proxy` PT binary. The harness calls WFDefProxy transport factories
directly from Go.

## Scope

- Added `cmd/wfdef-bench`.
- Added `recv` and `send` subcommands.
- Supported `--transport null|front`.
- Added FRONT parameter flags:
  - `--w-min`
  - `--w-max`
  - `--n-client`
  - `--n-server`
- Added server-side `client_args.json` export for FRONT client setup.
- Added `tools/export_cw_npz.py` for converting CW `.npz` data to JSONL or CSV.
- Added run outputs:
  - `app_events.csv`
  - `wire_events.csv`
  - `summary.json`
  - `wfdef.log`
- Added `.gitignore` entries for generated harness output, Python cache, and the local build binary.

## Outputs

Default harness output is written under:

```bash
run-harness/results/<run_id>/
```

Transport state is written under:

```bash
run-harness/state/<transport>/<role>/
```

For `front`, the receiver writes:

```bash
run-harness/results/<run_id>/client_args.json
```

The sender uses that file with:

```bash
--client-args run-harness/results/<run_id>/client_args.json
```

## Example Usage

B side:

```bash
./wfdef-bench recv \
  --transport front \
  --listen :34000 \
  --out run-harness/results/front_recv
```

A side:

```bash
./wfdef-bench send \
  --transport front \
  --addr <B_IP>:34000 \
  --trace exported_trace.jsonl \
  --client-args run-harness/results/front_recv/client_args.json \
  --out run-harness/results/front_send
```

Export a small CW trace sample:

```bash
python3 tools/export_cw_npz.py \
  /data/fuyuhan/fec-tunnel/experiment/design/2026-06-18_fec-as-front/data/exploratory/m1_trace_pipeline_002/raw/CW.npz \
  --limit-traces 1 \
  --max-events 20 \
  -o exported_trace.jsonl
```

## Verification

The following checks passed:

```bash
go build ./cmd/wfdef-bench
go test ./transports/null ./transports/front ./transports/defconn ./common/...
python3 -m py_compile tools/export_cw_npz.py
```

Local smoke tests were also run with a synthetic CW-like trace.

### Null Smoke

- Sender app bytes: `1072`
- Sender wire bytes: `1072`
- Receiver app bytes: `1072`
- Receiver wire bytes: `1072`
- Wire/app overhead: `1`
- Connection success: `true`

### FRONT Smoke

- Sender app bytes: `1072`
- Sender wire bytes: `8811`
- Receiver app bytes: `1072`
- Receiver wire bytes: `8811`
- Wire/app overhead: about `8.22`
- Connection success: `true`
- `wfdef.log` contains `[TRACE_LOG]` entries.

This confirms that the FRONT padding/defense path is active and produces
substantially more wire bytes than `null`.

## Current Limitations

- The first version only replays `c2s` events.
- `s2c` events can be exported but are not replayed by the A-side sender.
- Payload bodies are not dumped.
- Receiver-side app events are byte-stream read chunks after transport decoding,
  not original trace event boundaries.
- FRONT dummy bytes and real padding bytes are not yet separately exported as
  structured metrics.
- Attack accuracy evaluation is out of scope for this milestone.

## Acceptance Criteria Status

- No dependency on `tor`: done.
- No managed `obfs4proxy` PT process: done.
- Small CW `.npz` sample export path: done.
- `null` local smoke: done.
- `front` local smoke: done.
- Result files generated per run: done.
- FRONT wire/app overhead higher than null: done.

## Next Milestones

- Add bidirectional `c2s`/`s2c` replay.
- Export structured FRONT packet classes from `PacketInfo` or parsed `[TRACE_LOG]`.
- Add a batch analysis script for `summary.json` and `wire_events.csv`.
- Run A/B dual-machine smoke tests on port `34000`.
- Add experiment templates for repeatable FEC-as-FRONT comparison runs.
