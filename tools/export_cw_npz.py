#!/usr/bin/env python3
"""Export CW.npz website-fingerprinting traces into lightweight events.

The expected input schema is:
  X: shape (N, 10000), signed timestamps in seconds
  y: shape (N,), labels

Positive X values are exported as c2s events and negative values as s2c events.
"""

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Iterable, List

import numpy as np


DEFAULT_INPUT = (
    "/data/fuyuhan/fec-tunnel/experiment/design/2026-06-18_fec-as-front/"
    "data/exploratory/m1_trace_pipeline_002/raw/CW.npz"
)

FIELDS = ["trace_id", "label", "event_index", "time_ms", "direction", "size"]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export signed CW.npz traces to JSONL or CSV events."
    )
    parser.add_argument("input", nargs="?", default=DEFAULT_INPUT, help="input CW.npz")
    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="output path; use .jsonl or .csv, or '-' for stdout",
    )
    parser.add_argument(
        "--format",
        choices=("jsonl", "csv"),
        default=None,
        help="output format; inferred from --output when omitted",
    )
    parser.add_argument("--limit-traces", type=int, default=None)
    parser.add_argument(
        "--trace-ids",
        default="",
        help="comma-separated trace ids and inclusive ranges, e.g. 0,4,10-12",
    )
    parser.add_argument("--max-events", type=int, default=None, help="max events per trace")
    parser.add_argument("--size", type=int, default=536, help="event payload size in bytes")
    parser.add_argument(
        "--flip-direction",
        action="store_true",
        help="treat positive timestamps as s2c and negative timestamps as c2s",
    )
    return parser.parse_args()


def parse_trace_ids(spec: str) -> List[int]:
    ids = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start = int(start_s)
            end = int(end_s)
            if end < start:
                raise ValueError(f"bad trace id range {part!r}")
            ids.extend(range(start, end + 1))
        else:
            ids.append(int(part))
    return ids


def infer_format(output: str, explicit: str) -> str:
    if explicit:
        return explicit
    if output == "-":
        return "jsonl"
    suffix = Path(output).suffix.lower()
    if suffix == ".csv":
        return "csv"
    return "jsonl"


def selected_indices(total: int, trace_ids: List[int], limit: int) -> Iterable[int]:
    if trace_ids:
        seen = set()
        ordered = []
        for idx in trace_ids:
            if idx < 0 or idx >= total:
                raise ValueError(f"trace id {idx} outside valid range 0..{total - 1}")
            if idx not in seen:
                ordered.append(idx)
                seen.add(idx)
        indices = ordered
    else:
        indices = list(range(total))
    if limit is not None:
        indices = indices[:limit]
    return indices


def direction_for(value: float, flip: bool) -> str:
    positive_direction = "s2c" if flip else "c2s"
    negative_direction = "c2s" if flip else "s2c"
    return positive_direction if value > 0 else negative_direction


def iter_events(npz_path: str, args: argparse.Namespace):
    data = np.load(npz_path, allow_pickle=False)
    try:
        if "X" not in data or "y" not in data:
            raise ValueError("input NPZ must contain arrays named X and y")
        x = data["X"]
        y = data["y"]
        if x.ndim != 2:
            raise ValueError(f"X must be 2-D, got shape {x.shape}")
        if y.ndim != 1:
            raise ValueError(f"y must be 1-D, got shape {y.shape}")
        if x.shape[0] != y.shape[0]:
            raise ValueError(f"X/y length mismatch: {x.shape[0]} vs {y.shape[0]}")

        trace_ids = parse_trace_ids(args.trace_ids)
        for trace_id in selected_indices(x.shape[0], trace_ids, args.limit_traces):
            row = np.asarray(x[trace_id])
            nonzero = row[row != 0]
            if args.max_events is not None:
                nonzero = nonzero[: args.max_events]
            label = y[trace_id]
            try:
                label_value = int(label)
            except (TypeError, ValueError):
                label_value = str(label)

            for event_index, value in enumerate(nonzero):
                value = float(value)
                yield {
                    "trace_id": int(trace_id),
                    "label": label_value,
                    "event_index": event_index,
                    "time_ms": int(round(abs(value) * 1000.0)),
                    "direction": direction_for(value, args.flip_direction),
                    "size": int(args.size),
                }
    finally:
        data.close()


def open_output(path: str):
    if path == "-":
        return sys.stdout, False
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    return output.open("w", newline=""), True


def main() -> int:
    args = parse_args()
    if args.size <= 0:
        raise SystemExit("--size must be positive")
    if args.limit_traces is not None and args.limit_traces < 0:
        raise SystemExit("--limit-traces must be non-negative")
    if args.max_events is not None and args.max_events < 0:
        raise SystemExit("--max-events must be non-negative")

    fmt = infer_format(args.output, args.format)
    out, should_close = open_output(args.output)
    count = 0
    try:
        if fmt == "csv":
            writer = csv.DictWriter(out, fieldnames=FIELDS)
            writer.writeheader()
            for event in iter_events(args.input, args):
                writer.writerow(event)
                count += 1
        else:
            for event in iter_events(args.input, args):
                out.write(json.dumps(event, separators=(",", ":")) + "\n")
                count += 1
    finally:
        if should_close:
            out.close()
    print(f"exported_events={count}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
