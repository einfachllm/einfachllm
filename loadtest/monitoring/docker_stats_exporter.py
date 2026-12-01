#!/usr/bin/env python3
"""Prometheus exporter for the load-test stack's container resources.

Reads the Docker Engine API over the mounted socket on every scrape (no
background polling, stdlib only) and exports, per compose service of the
`einfachllm-loadtest` project:

    loadtest_container_cpu_seconds_total            CPU time used
    loadtest_container_cpu_throttled_seconds_total  time throttled by the CPU quota
    loadtest_container_memory_working_set_bytes     memory minus inactive page cache
    loadtest_container_memory_limit_bytes           the memory cap
    loadtest_container_pids                         processes/threads

It replaces cAdvisor, which cannot identify containers under Docker's
containerd image store (the default on new installs).
"""

import http.client
import json
import os
import socket
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
PROJECT = os.environ.get("COMPOSE_PROJECT", "einfachllm-loadtest")
PORT = int(os.environ.get("PORT", "9417"))


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(self._path)
        self.sock = s


def docker_get(path):
    conn = UnixHTTPConnection(SOCKET)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"GET {path}: {resp.status} {body[:200]!r}")
        return json.loads(body)
    finally:
        conn.close()


def containers():
    filters = urllib.parse.quote(json.dumps({"label": [f"com.docker.compose.project={PROJECT}"]}))
    return docker_get(f"/containers/json?filters={filters}")


def stats(c):
    s = docker_get(f"/containers/{c['Id']}/stats?stream=false&one-shot=true")
    service = c.get("Labels", {}).get("com.docker.compose.service", c["Id"][:12])
    mem = s.get("memory_stats", {}) or {}
    mstats = mem.get("stats", {}) or {}
    # cgroup v2: inactive_file; v1: total_inactive_file.
    inactive = mstats.get("inactive_file", mstats.get("total_inactive_file", 0))
    cpu = s.get("cpu_stats", {}) or {}
    return {
        "service": service,
        "cpu_seconds": (cpu.get("cpu_usage", {}) or {}).get("total_usage", 0) / 1e9,
        "throttled_seconds": (cpu.get("throttling_data", {}) or {}).get("throttled_time", 0) / 1e9,
        "working_set": max(0, mem.get("usage", 0) - inactive),
        "limit": mem.get("limit", 0),
        "pids": (s.get("pids_stats", {}) or {}).get("current", 0),
    }


METRICS = [
    ("loadtest_container_cpu_seconds_total", "counter", "CPU time used by the container.", "cpu_seconds"),
    ("loadtest_container_cpu_throttled_seconds_total", "counter", "Time the container was throttled by its CPU quota.", "throttled_seconds"),
    ("loadtest_container_memory_working_set_bytes", "gauge", "Memory usage minus inactive page cache.", "working_set"),
    ("loadtest_container_memory_limit_bytes", "gauge", "Memory limit of the container.", "limit"),
    ("loadtest_container_pids", "gauge", "Processes and threads in the container.", "pids"),
]


def render():
    cs = containers()
    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(stats, cs))
    out = []
    for name, kind, help_, key in METRICS:
        out.append(f"# HELP {name} {help_}")
        out.append(f"# TYPE {name} {kind}")
        for r in rows:
            out.append(f'{name}{{service="{r["service"]}"}} {r[key]}')
    return "\n".join(out) + "\n"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        try:
            body = render().encode()
            self.send_response(200)
        except Exception as e:  # report, do not crash the exporter
            body = f"# error: {e}\n".encode()
            self.send_response(500)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--once":
        sys.stdout.write(render())
        return
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
