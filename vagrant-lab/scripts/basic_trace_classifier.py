#!/usr/bin/env python3
import json
import math
import sys
from pathlib import Path


FEATURE_KEYS = (
    "duration_ms",
    "event_count",
    "out_events",
    "in_events",
    "out_real_bytes",
    "in_real_bytes",
    "out_dummy_bytes",
    "in_dummy_bytes",
    "dummy_abs_bytes",
    "real_abs_bytes",
    "dummy_to_real_ratio",
)


def load_features(path):
    data = json.loads(path.read_text())
    return {key: data.get(key) for key in FEATURE_KEYS}


def as_vector(features):
    vec = []
    for key in FEATURE_KEYS:
        value = features.get(key)
        if value is None:
            value = 0.0
        vec.append(float(value))
    return vec


def distance(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def main():
    if len(sys.argv) != 2:
        print("usage: basic_trace_classifier.py RUN_DIR", file=sys.stderr)
        return 2
    run_dir = Path(sys.argv[1])
    samples = {
        "null": run_dir / "step2_wfdefproxy_null_vm" / "client" / "trace_features.json",
        "front": run_dir / "step3_wfdefproxy_front_vm" / "client" / "trace_features.json",
    }
    loaded = {}
    missing = []
    for label, path in samples.items():
        if path.exists():
            loaded[label] = load_features(path)
        else:
            missing.append(str(path))

    result = {
        "method": "toy nearest-centroid / resubstitution over one Google trace per class",
        "warning": "This is not a statistically meaningful WF attack accuracy estimate; n=1 per class.",
        "samples_loaded": sorted(loaded),
        "missing": missing,
        "accuracy": None,
        "predictions": [],
        "null_front_distance": None,
    }
    if len(loaded) == 2:
        vectors = {label: as_vector(features) for label, features in loaded.items()}
        result["null_front_distance"] = distance(vectors["null"], vectors["front"])
        correct = 0
        for label, vec in vectors.items():
            distances = {candidate: distance(vec, cvec) for candidate, cvec in vectors.items()}
            pred = min(distances, key=distances.get)
            correct += int(pred == label)
            result["predictions"].append({"label": label, "prediction": pred, "distances": distances})
        result["accuracy"] = correct / len(vectors)

    out = run_dir / "classification_sanity_google.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
