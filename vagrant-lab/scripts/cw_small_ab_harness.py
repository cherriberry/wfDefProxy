#!/usr/bin/env python3
import ast
import json
import math
import os
import random
import re
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path


RUN_BYTES_PER_TRACE = 536
DEFAULT_SAMPLE_COUNT = 6
WFDEF_ROOT = Path(__file__).resolve().parents[2]


class CWReader:
    def __init__(self, npz_path):
        self.npz_path = Path(npz_path)
        self.zf = zipfile.ZipFile(self.npz_path)
        self.x_info = self.zf.getinfo("X.npy")
        self.y_info = self.zf.getinfo("y.npy")
        self.x_meta = self._read_npy_header(self.x_info)
        self.y_meta = self._read_npy_header(self.y_info)
        self.x_offset = self._data_offset(self.x_info) + self.x_meta.pop("_npy_header_bytes")
        self.y_offset = self._data_offset(self.y_info) + self.y_meta.pop("_npy_header_bytes")
        self.rows, self.cols = self.x_meta["shape"]
        self.x_itemsize = 8
        self.y_itemsize = 8
        if self.x_meta["descr"] != "<f8" or self.y_meta["descr"] != "<i8":
            raise RuntimeError(f"unexpected CW dtype: {self.x_meta['descr']} {self.y_meta['descr']}")

    def _read_npy_header(self, info):
        with self.zf.open(info) as f:
            magic = f.read(6)
            if magic != b"\x93NUMPY":
                raise RuntimeError(f"{info.filename} is not npy")
            ver = tuple(f.read(2))
            if ver == (1, 0):
                hlen = struct.unpack("<H", f.read(2))[0]
                prefix_len = 10
            else:
                hlen = struct.unpack("<I", f.read(4))[0]
                prefix_len = 12
            meta = ast.literal_eval(f.read(hlen).decode("latin1"))
            meta["_npy_header_bytes"] = prefix_len + hlen
            return meta

    def _data_offset(self, info):
        with self.npz_path.open("rb") as f:
            f.seek(info.header_offset)
            local = f.read(30)
            sig, _, _, _, _, _, _, _, _, name_len, extra_len = struct.unpack("<IHHHHHIIIHH", local)
            if sig != 0x04034B50:
                raise RuntimeError(f"bad zip local header for {info.filename}")
            return info.header_offset + 30 + name_len + extra_len

    def read_label(self, row):
        with self.npz_path.open("rb") as f:
            f.seek(self.y_offset + row * self.y_itemsize)
            return struct.unpack("<q", f.read(8))[0]

    def read_row_prefix(self, row, cols=512):
        cols = min(cols, self.cols)
        with self.npz_path.open("rb") as f:
            f.seek(self.x_offset + row * self.cols * self.x_itemsize)
            data = f.read(cols * self.x_itemsize)
        return struct.unpack("<" + "d" * cols, data)

    def sample_rows(self, count):
        labels = {}
        rows = []
        stride = max(1, self.rows // 2000)
        for row in range(0, self.rows, stride):
            label = self.read_label(row)
            if label not in labels:
                labels[label] = row
                rows.append(row)
            if len(rows) >= count:
                break
        while len(rows) < count:
            row = random.randrange(self.rows)
            if row not in rows:
                rows.append(row)
        return rows


def encode_trace_payload(values, row, label):
    # Compact deterministic payload derived from the trace values.
    quantized = []
    for value in values:
        if not math.isfinite(value):
            q = 0
        else:
            q = max(-32768, min(32767, int(round(value * 1000))))
        quantized.append(q)
    body = struct.pack("<" + "h" * len(quantized), *quantized)
    header = f"CWTRACE row={row} label={label} values={len(values)} bytes={len(body)}\n".encode()
    payload = (header + body)
    if len(payload) < RUN_BYTES_PER_TRACE:
        payload += bytes((i % 251 for i in range(RUN_BYTES_PER_TRACE - len(payload))))
    return payload[:RUN_BYTES_PER_TRACE]


class Receiver(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, address):
        super().__init__(address, ReceiverHandler)
        self.records = []
        self.lock = threading.Lock()


class ReceiverHandler(socketserver.BaseRequestHandler):
    def handle(self):
        start = time.time()
        chunks = []
        remaining = RUN_BYTES_PER_TRACE
        while remaining > 0:
            data = self.request.recv(65536)
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        payload = b"".join(chunks)
        end = time.time()
        with self.server.lock:
            self.server.records.append({
                "peer": self.client_address[0] + ":" + str(self.client_address[1]),
                "bytes": len(payload),
                "sha256_prefix": __import__("hashlib").sha256(payload).hexdigest()[:16],
                "duration_ms": (end - start) * 1000,
                "header": payload[:120].decode("latin1", errors="replace"),
            })


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_receiver(port):
    server = Receiver(("127.0.0.1", port))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def start_pt(mode, transport, state_dir, bind_port=None, or_port=None):
    env = os.environ.copy()
    env["TOR_PT_MANAGED_TRANSPORT_VER"] = "1"
    env["TOR_PT_STATE_LOCATION"] = str(state_dir)
    env["TOR_PT_EXIT_ON_STDIN_CLOSE"] = "0"
    if mode == "server":
        env["TOR_PT_SERVER_TRANSPORTS"] = transport
        env["TOR_PT_SERVER_BINDADDR"] = f"{transport}-127.0.0.1:{bind_port}"
        env["TOR_PT_ORPORT"] = f"127.0.0.1:{or_port}"
        if transport == "front":
            env["TOR_PT_SERVER_TRANSPORT_OPTIONS"] = (
                "front:w-min=1;front:w-max=13;front:n-client=3000;front:n-server=3000"
            )
    else:
        env["TOR_PT_CLIENT_TRANSPORTS"] = transport
    state_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(WFDEF_ROOT / "obfs4proxy" / "obfs4proxy"), "-enableLogging=true", "-logLevel=DEBUG", "-unsafeLogging=true"],
        cwd=WFDEF_ROOT,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    return proc


def read_until(proc, patterns, timeout=20):
    deadline = time.time() + timeout
    lines = []
    compiled = [re.compile(p) for p in patterns]
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line:
            lines.append(line.rstrip())
            for regex in compiled:
                match = regex.search(line)
                if match:
                    return match, lines
        elif proc.poll() is not None:
            break
        else:
            time.sleep(0.05)
    raise RuntimeError("timeout waiting for " + " / ".join(patterns) + "\n" + "\n".join(lines[-20:]))


def stop_proc(proc):
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


def socks5_send(socks_addr, target_addr, username, payload):
    host, port = socks_addr
    target_host, target_port = target_addr
    start = time.time()
    with socket.create_connection((host, port), timeout=10) as s:
        s.settimeout(20)
        s.sendall(b"\x05\x01\x02")
        resp = s.recv(2)
        if resp != b"\x05\x02":
            raise RuntimeError(f"unexpected socks auth method response: {resp!r}")
        uname = username.encode()
        passwd = b"\x00"
        s.sendall(b"\x01" + bytes([len(uname)]) + uname + bytes([len(passwd)]) + passwd)
        auth = s.recv(2)
        if auth != b"\x01\x00":
            raise RuntimeError(f"socks auth failed: {auth!r}")
        host_b = target_host.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
        s.sendall(req)
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            raise RuntimeError(f"socks connect failed: {rep!r}")
        s.sendall(payload)
        time.sleep(1.0)
        s.shutdown(socket.SHUT_WR)
        try:
            while s.recv(4096):
                pass
        except socket.timeout:
            pass
    return (time.time() - start) * 1000


TRACE_RE = re.compile(r"\[TRACE_LOG\]\s+(\d+)\s+(-?\d+)\s+(-?\d+)")


def parse_trace_features(log_path):
    events = []
    if not log_path.exists():
        return {"event_count": 0, "real_abs_bytes": 0, "dummy_abs_bytes": 0, "dummy_to_real_ratio": None}
    for match in TRACE_RE.finditer(log_path.read_text(errors="replace")):
        events.append((int(match.group(1)), int(match.group(2)), int(match.group(3))))
    real_abs = sum(abs(real) for _, real, _ in events)
    dummy_abs = sum(abs(dummy) for _, _, dummy in events)
    return {
        "event_count": len(events),
        "real_abs_bytes": real_abs,
        "dummy_abs_bytes": dummy_abs,
        "dummy_to_real_ratio": dummy_abs / real_abs if real_abs else None,
        "out_events": sum(1 for _, real, dummy in events if real > 0 or dummy > 0),
        "in_events": sum(1 for _, real, dummy in events if real < 0 or dummy < 0),
        "duration_ms": (events[-1][0] - events[0][0]) / 1_000_000 if len(events) > 1 else None,
    }


def parse_bridge_args(state_dir, transport):
    if transport == "null":
        return ""
    matches = sorted(state_dir.glob("**/defconn_bridgeline.txt"))
    if not matches:
        raise RuntimeError(f"front bridgeline not found under {state_dir}")
    text = matches[0].read_text(errors="replace")
    marker = " cert="
    if marker not in text:
        raise RuntimeError("front bridge cert not found")
    return "cert=" + text.split(marker, 1)[1].strip()


def run_transport(out_dir, transport, samples):
    work = out_dir / transport
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    server_state = work / "server_state"
    client_state = work / "client_state"
    receiver_port = free_port()
    bridge_port = free_port()
    receiver = start_receiver(receiver_port)
    server_proc = client_proc = None
    send_results = []
    try:
        server_proc = start_pt("server", transport, server_state, bridge_port, receiver_port)
        read_until(server_proc, [rf"SMETHOD {transport} 127\.0\.0\.1:{bridge_port}"], timeout=20)
        bridge_args = parse_bridge_args(server_state, transport)
        client_proc = start_pt("client", transport, client_state)
        match, _ = read_until(client_proc, [rf"CMETHOD {transport} socks5 127\.0\.0\.1:(\d+)"], timeout=20)
        socks_port = int(match.group(1))
        username = ""
        if bridge_args:
            username = bridge_args.replace(" ", ";")
        else:
            username = "dummy=1"
        for sample in samples:
            fct_ms = socks5_send(("127.0.0.1", socks_port), ("127.0.0.1", bridge_port), username, sample["payload"])
            send_results.append({
                "row": sample["row"],
                "label": sample["label"],
                "payload_bytes": len(sample["payload"]),
                "send_fct_ms": fct_ms,
            })
            time.sleep(0.2)
        time.sleep(2)
    finally:
        receiver.shutdown()
        receiver.server_close()
        stop_proc(client_proc) if client_proc else None
        stop_proc(server_proc) if server_proc else None

    client_log = client_state / "obfs4proxy.log"
    server_log = server_state / "obfs4proxy.log"
    result = {
        "transport": transport,
        "receiver_port": receiver_port,
        "bridge_port": bridge_port,
        "sent": send_results,
        "received": receiver.records,
        "all_received": len(receiver.records) == len(samples) and all(r["bytes"] == RUN_BYTES_PER_TRACE for r in receiver.records),
        "client_trace_features": parse_trace_features(client_log),
        "server_trace_features": parse_trace_features(server_log),
        "client_log": str(client_log),
        "server_log": str(server_log),
    }
    (work / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def classify(results):
    labels = ["null", "front"]
    if not all(label in results for label in labels):
        return {"accuracy": None, "warning": "missing transport result"}
    features = {}
    for label in labels:
        f = results[label]["client_trace_features"]
        features[label] = [
            float(f.get("event_count") or 0),
            float(f.get("real_abs_bytes") or 0),
            float(f.get("dummy_abs_bytes") or 0),
            float(f.get("dummy_to_real_ratio") or 0),
            float(f.get("duration_ms") or 0),
        ]
    def dist(a, b):
        return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))
    predictions = []
    correct = 0
    for label in labels:
        distances = {candidate: dist(features[label], features[candidate]) for candidate in labels}
        pred = min(distances, key=distances.get)
        correct += int(pred == label)
        predictions.append({"label": label, "prediction": pred, "distances": distances})
    return {
        "method": "toy nearest-centroid / resubstitution over aggregate CW small-sample transport features",
        "warning": "This is a small smoke test, not a statistically meaningful WF attack.",
        "accuracy": correct / len(labels),
        "predictions": predictions,
        "features": features,
    }


def main():
    if len(sys.argv) != 3:
        print("usage: cw_small_ab_harness.py /data/CW.npz OUT_DIR", file=sys.stderr)
        return 2
    cw = CWReader(sys.argv[1])
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = cw.sample_rows(DEFAULT_SAMPLE_COUNT)
    samples = []
    for row in rows:
        label = cw.read_label(row)
        values = cw.read_row_prefix(row, 512)
        payload = encode_trace_payload(values, row, label)
        samples.append({"row": row, "label": int(label), "payload": payload})
    sample_meta = [{"row": s["row"], "label": s["label"], "payload_bytes": len(s["payload"])} for s in samples]
    (out_dir / "sample_meta.json").write_text(json.dumps(sample_meta, indent=2, sort_keys=True) + "\n")
    results = {}
    for transport in ("null", "front"):
        results[transport] = run_transport(out_dir, transport, samples)
    summary = {
        "cw_path": str(cw.npz_path),
        "cw_shape": [cw.rows, cw.cols],
        "samples": sample_meta,
        "results": results,
        "classification": classify(results),
    }
    (out_dir / "cw_small_ab_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
