#!/usr/bin/env python3
import sys
from pathlib import Path

base = Path(sys.argv[1])
label = sys.argv[2]

check_path = base / "check_tor.json"
metrics_path = base / "curl_metrics.txt"
html_path = base / "google_home.html"

check = check_path.read_text(errors="replace").strip() if check_path.exists() else ""
metrics = metrics_path.read_text(errors="replace").strip() if metrics_path.exists() else ""
html = html_path.read_text(errors="replace") if html_path.exists() else ""

print(f"label={label}")
print(f"check_tor={check}")
print(metrics)
print(f"html_bytes={html_path.stat().st_size if html_path.exists() else 0}")
print(f"has_html={'<html' in html[:3000].lower()}")
print(f"has_google={'Google' in html[:10000]}")
