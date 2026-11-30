"""Forward MCP framing unchanged and log only safe, correlated wire fields."""

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading


TOOLS = {
    "get_capabilities", "list_projects", "analyze_project", "get_analysis",
    "list_findings", "get_finding", "cancel_analysis", "compare_analyses",
}
METHODS = {"initialize", "server/discover", "tools/list", "tools/call", "notifications/cancelled"}
MAX_FRAME = 1024 * 1024


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def process_start(pid):
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]


class Trace:
    def __init__(self, log):
        self.log = log
        self.lock = threading.Lock()
        self.pending = {}

    def record(self, direction, frame):
        msg = json.loads(frame)
        assert msg.get("jsonrpc") == "2.0"
        with self.lock:
            row = (self.request(msg) if direction == "request" else self.response(msg))
            if row is not None:
                self.log.write(json.dumps({"direction": direction, **row}) + "\n")
                self.log.flush()

    def request(self, msg):
        method = msg["method"]
        params = msg.get("params", {})
        request_id = msg.get("id")
        if request_id is not None:
            assert request_id not in self.pending
            self.pending[request_id] = (method, params.get("name"))
        if method not in METHODS:
            return None
        row = {"method": method, "id": request_id}
        if method in ("initialize", "server/discover"):
            if method == "initialize":
                client, offered = params["clientInfo"], params["protocolVersion"]
            else:
                meta = params["_meta"]
                client = meta["io.modelcontextprotocol/clientInfo"]
                offered = meta["io.modelcontextprotocol/protocolVersion"]
            row.update(client=client["name"], version=client["version"], offered=offered)
        if method == "tools/call":
            row["tool"] = params.get("name") if params.get("name") in TOOLS else None
            row["arguments_sha256"] = digest(params.get("arguments", {}))
        if method == "notifications/cancelled":
            row["id"] = params.get("requestId")
        return row

    def response(self, msg):
        request_id = msg["id"]
        method, tool = self.pending.pop(request_id)
        if method not in METHODS:
            return None
        result = msg.get("result", {})
        row = {"method": method, "id": request_id, "error_code": msg.get("error", {}).get("code")}
        if method == "initialize":
            row["negotiated"] = result.get("protocolVersion")
            row["server"] = result.get("serverInfo", {}).get("name")
            row["server_version"] = result.get("serverInfo", {}).get("version")
        if method == "server/discover":
            row["revisions"] = result.get("supportedVersions", [])
        if method == "tools/list":
            row["tools"] = [item["name"] for item in result.get("tools", []) if item["name"] in TOOLS]
        if method == "tools/call":
            row["tool"] = tool if tool in TOOLS else None
            body = result.get("structuredContent") or {}
            row["tool_error"] = bool(result.get("isError"))
            row["result_sha256"] = digest(body)
            for key in ("run_id", "state", "gate", "code", "snapshot_digest", "finding_count"):
                if key in body:
                    row[key] = body[key]
        return row


def relay(log_path, channel, command):
    descriptor = None
    environment = os.environ.copy()
    forbidden = tuple(item.encode() for item in json.loads(environment.pop("QTK_RELAY_FORBIDDEN", "[]")))
    if channel != "-":
        descriptor = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        descriptor.connect(channel)
        environment["QTK_PHASE02_FIXTURE_FD"] = str(descriptor.fileno())
    with open(log_path, "x", encoding="utf-8") as log:
        trace = Trace(log)
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=environment, pass_fds=(descriptor.fileno(),) if descriptor else ()) as process:
            Path(log_path).with_suffix(".child.json").write_text(json.dumps([process.pid, process_start(process.pid)]))
            if descriptor:
                descriptor.close()
            failures = []

            def forward(source, sink, direction):
                try:
                    while frame := source.readline(MAX_FRAME + 1):
                        if len(frame) > MAX_FRAME:
                            raise ValueError("MCP frame exceeded the fixture limit")
                        if any(marker in frame for marker in forbidden):
                            raise ValueError("MCP frame contained a fixture marker or host path")
                        trace.record(direction, frame)
                        sink.write(frame)
                        sink.flush()
                except (OSError, ValueError, AssertionError, KeyError) as error:
                    failures.append(type(error).__name__)
                    process.terminate()

            def upload():
                try:
                    forward(sys.stdin.buffer, process.stdin, "request")
                finally:
                    process.stdin.close()

            upstream = threading.Thread(target=upload, daemon=True)
            upstream.start()
            forward(process.stdout, sys.stdout.buffer, "response")
            status = process.wait(timeout=20)
            if failures:
                raise ValueError(f"MCP relay error ({failures[0]})")
            return status


if __name__ == "__main__":
    sys.exit(relay(sys.argv[1], sys.argv[2], sys.argv[3:]))
