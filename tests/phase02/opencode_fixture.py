"""Drive pinned OpenCode's real stdio MCP client with synthetic loopback SSE."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import queue
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import env
from smoke import Workspace, check_f401, coverage_environment
from stdio_relay import TOOLS, Trace, digest, process_start


PROTOCOL = env.protocol
SCRIPT = Path(__file__).resolve()
REQUIRED = ("get_capabilities", "analyze_project", "get_analysis", "list_findings", "get_finding")


def read_trace(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def verify_wire(events, tools, *, client="opencode", version=PROTOCOL.OPENCODE_VERSION, revision=PROTOCOL.LEGACY):
    replies = {}
    requests = []
    pending = set()
    for row in events:
        key = row["method"], row["id"]
        if row["direction"] == "request":
            requests.append(row)
            if row["method"] != "notifications/cancelled":
                assert key not in pending and key not in replies, "duplicate request ID"
                pending.add(key)
        else:
            assert key in pending, "uncorrelated or duplicate response"
            pending.remove(key)
            replies[key] = row
    (initialize,) = [row for row in requests if row["method"] == "initialize"]
    assert (initialize["client"], initialize["version"]) == (client, version), "unexpected clientInfo"
    assert initialize["offered"] == revision, "unexpected offered MCP version"
    assert replies[("initialize", initialize["id"])]["negotiated"] == revision, "unexpected negotiated MCP version"
    assert not pending, "wire transcript ends with unanswered requests"
    assert set(TOOLS) <= set(next(replies[("tools/list", row["id"])]["tools"]
                             for row in requests if row["method"] == "tools/list")), "tool discovery missing"
    called = set()
    for row in requests:
        if row["method"] != "tools/call":
            continue
        reply = replies.get((row["method"], row["id"]))
        assert reply is not None and reply["tool"] == row["tool"], "uncorrelated tool result"
        assert reply.get("error_code") is None and not reply["tool_error"], "tool result failed"
        called.add(row["tool"])
    assert set(tools) <= called, "required tools were not called"
    return {"client": client, "version": version, "offered": initialize["offered"], "negotiated": revision}


def application_result(content):
    if isinstance(content, list) and len(content) == 1:
        content = content[0]
    if isinstance(content, str):
        content = json.loads(content)
    if isinstance(content, dict) and content.get("type") == "text":
        content = json.loads(content["text"])
    if isinstance(content, dict) and isinstance(content.get("content"), list):
        content = application_result(content["content"])
    assert isinstance(content, dict) and content.get("schema_version") == 1, "invalid application result"
    return content


class Provider:
    def __init__(self, steps):
        self.steps = steps
        self.calls = []
        self.arguments = []
        self.replies = []
        self.failure = None
        self.done = False

    def choose(self, request):
        names = {item["function"]["name"] for item in request.get("tools", [])}
        if not names.intersection({f"qtk_{name}" for name in TOOLS}):
            return {"content": "Offline KnotFox fixture"}, "stop"
        try:
            if not self.calls:
                choice = next(self.steps)
            else:
                call_id = f"qtk_fixture_{len(self.calls)}"
                result = next(item for item in reversed(request["messages"])
                              if item["role"] == "tool" and item.get("tool_call_id") == call_id)
                reply = application_result(result["content"])
                self.replies.append(reply)
                choice = self.steps.send(reply)
        except StopIteration:
            self.done = True
            return {"content": "KnotFox MCP fixture finished"}, "stop"
        name, args = choice
        assert name in TOOLS and f"qtk_{name}" in names, "fixture tool missing"
        assert len(self.calls) < 120, "fixture exceeded maximum tool calls"
        self.calls.append(name)
        self.arguments.append(args)
        return {"tool_calls": [{"index": 0, "id": f"qtk_fixture_{len(self.calls)}", "type": "function",
                                "function": {"name": f"qtk_{name}", "arguments": json.dumps(args)}}]}, "tool_calls"


@contextmanager
def loopback(provider):
    class ModelHandler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                size = int(self.headers["Content-Length"])
                assert self.path == "/v1/chat/completions" and 0 < size < 2**20
                request = json.loads(self.rfile.read(size))
                assert request["model"] == "probe"
                delta, finish = provider.choose(request)
            except (AssertionError, KeyError, ValueError, StopIteration, TypeError, OSError) as error:
                provider.failure = f"{type(error).__name__}: {error}"
                self.send_error(400)
                return

            def chunk(data, reason):
                return {"id": "chatcmpl-qtk-fixture", "object": "chat.completion.chunk", "created": 1,
                        "model": "probe", "choices": [{"index": 0, "delta": data, "finish_reason": reason}]}

            chunks = (chunk({"role": "assistant"}, None), chunk(delta, None), chunk({}, finish))
            data = ("".join(f"data: {json.dumps(value)}\n\n" for value in chunks) + "data: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), ModelHandler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1"
        finally:
            server.shutdown()
            worker.join()


def mcp_command(binary, config, workspace):
    return [binary, "--config", config, "mcp", "serve", "--workspace", workspace]


def run_opencode(binary, config, workspace, work, steps, *, control=None, opencode=None, forbidden=(), timeout=50):
    assert [name for _, name in socket.if_nameindex()] == ["lo"], "OpenCode requires an isolated loopback namespace"
    opencode = PROTOCOL.structural.verified(
        opencode or PROTOCOL.CACHE / "opencode/opencode", PROTOCOL.OPENCODE["binary_sha256"],
    )
    work.mkdir(mode=0o700)
    (work / "empty-config").mkdir()
    settings = work / "opencode.json"
    trace = work / "wire.jsonl"
    opencode_env = PROTOCOL.opencode_env(work) | {
        "OPENCODE_CONFIG": str(settings), "OPENCODE_CONFIG_DIR": str(work / "empty-config"),
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true", "OPENCODE_DISABLE_NOTIFIER": "true",
        "QTK_RELAY_FORBIDDEN": json.dumps(forbidden),
    }
    version = subprocess.check_output([opencode, "--version"], env=opencode_env, cwd=work, text=True, timeout=15)
    assert version.strip() == PROTOCOL.OPENCODE_VERSION, "OpenCode version mismatch"
    provider = Provider(steps)
    with loopback(provider) as base_url:
        settings.write_text(json.dumps({
            "provider": {"fixture": {"npm": "@ai-sdk/openai-compatible", "name": "Local fixture",
                                     "options": {"baseURL": base_url, "apiKey": "local-fixture"},
                                     "models": {"probe": {"name": "Probe", "tool_call": True,
                                                          "limit": {"context": 32000, "output": 1000}}}}},
            "enabled_providers": ["fixture"], "model": "fixture/probe", "small_model": "fixture/probe",
            "share": "disabled", "autoupdate": False,
            "permission": {"*": "deny", **{f"qtk_{name}": "allow" for name in TOOLS}},
            "mcp": {"qtk": {"type": "local", "enabled": True, "timeout": 5000, "command": list(map(str, [
                sys.executable, "-B", SCRIPT.with_name("stdio_relay.py"), trace, control or "-",
                *mcp_command(binary, config, workspace),
            ]))}},
        }))
        try:
            process = PROTOCOL.command([opencode, "run", "--model", "fixture/probe", "--format", "json",
                                        "Run the offline KnotFox MCP fixture"], work, env=opencode_env, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AssertionError(("OpenCode timeout", provider.failure, provider.calls)) from None
    assert process.returncode == 0 and provider.done and provider.failure is None, (
        process.returncode, provider.failure, provider.calls,
    )
    events = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
    executed = [row["part"]["tool"] for row in events if row.get("type") == "tool_use"
                and row["part"]["state"]["status"] == "completed"]
    assert executed == [f"qtk_{name}" for name in provider.calls], "OpenCode tool completion events differ"
    wire = read_trace(trace)
    identity = verify_wire(wire, provider.calls)
    calls = list(zip(provider.calls, provider.arguments, provider.replies, strict=True))
    verify_transcript(wire, calls)
    return {**identity, "exit": process.returncode, "wire": wire, "replies": provider.replies, "calls": calls}


def verify_transcript(wire, calls):
    requests = [row for row in wire if row["method"] == "tools/call" and row["direction"] == "request"]
    replies = {row["id"]: row for row in wire if row["method"] == "tools/call" and row["direction"] == "response"}
    assert len(requests) == len(calls) == len(replies), "unexpected number of actual tools/call exchanges"
    for request, (tool, args, reply) in zip(requests, calls, strict=True):
        response = replies[request["id"]]
        assert request["tool"] == response["tool"] == tool
        assert request["arguments_sha256"] == digest(args), "tool arguments differ from actual wire request"
        assert response["result_sha256"] == digest(reply), "tool result differs from actual wire response"


class Peer:
    """Direct protocol control distinguished from OpenCode in every handshake."""

    def __init__(self, binary, config, workspace, *, descriptor=None, modern=True, wire=None):
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", **coverage_environment()}
        if descriptor is not None:
            environment["QTK_PHASE02_FIXTURE_FD"] = str(descriptor.fileno())
        self.process = subprocess.Popen(mcp_command(binary, config, workspace), stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=environment,
                                        pass_fds=(descriptor.fileno(),) if descriptor else ())
        self.request_id = 0
        self.modern = modern
        self.client = {"name": "qtk-phase02-fixture", "version": "0.1.0"}
        self.trace = Trace(wire) if wire is not None else None

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.close()

    def close(self):
        if self.process.stdin.closed:
            return
        self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise
        finally:
            self.process.stdout.close()
            self.process.stderr.close()

    def send(self, method, params, request_id=None):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if request_id is not None:
            msg["id"] = request_id
        frame = json.dumps(msg).encode() + b"\n"
        if self.trace:
            self.trace.record("request", frame)
        self.process.stdin.write(frame)

    def request(self, method, params):
        if self.modern:
            params = params | {"_meta": {"io.modelcontextprotocol/clientInfo": self.client,
                                        "io.modelcontextprotocol/clientCapabilities": {},
                                        "io.modelcontextprotocol/protocolVersion": PROTOCOL.MODERN}}
        self.request_id += 1
        self.send(method, params, self.request_id)
        assert select.select([self.process.stdout], [], [], 10)[0], "MCP reply timed out"
        line = self.process.stdout.readline(2**20)
        assert line, "MCP server closed the pipe before replying"
        if self.trace:
            self.trace.record("response", line)
        msg = json.loads(line)
        assert msg["id"] == self.request_id and "result" in msg, (method, msg)
        return msg["result"]

    def initialize(self):
        if self.modern:
            result = self.request("server/discover", {})
            assert PROTOCOL.MODERN in result["supportedVersions"], "modern version missing in discover result"
            revision = PROTOCOL.MODERN
        else:
            result = self.request("initialize", {"clientInfo": self.client, "capabilities": {},
                                                 "protocolVersion": PROTOCOL.LEGACY})
            revision = result["protocolVersion"]
            assert revision == PROTOCOL.LEGACY
            self.send("notifications/initialized", {})
        assert {tool["name"] for tool in self.request("tools/list", {})["tools"]} == TOOLS
        return revision

    def call(self, tool, **args):
        result = self.request("tools/call", {"name": tool, "arguments": args})
        body = result["structuredContent"]
        assert application_result(result["content"]) == body
        return body


def ruff_steps(compare, *, on_ack=None, on_active=None):
    capabilities = yield "get_capabilities", {}
    assert capabilities["mode"] == "local"
    accepted = yield "analyze_project", {}
    assert accepted["state"] == "accepted"
    run = {"run_id": accepted["run_id"]}
    if on_ack:
        on_ack(run["run_id"])
    for attempt in range(40):
        status = yield "get_analysis", run
        if not attempt and on_active:
            assert status["state"] in ("accepted", "running"), "run finished before fixture release"
            on_active()
        if status["state"] == "completed":
            break
        assert status["state"] in ("accepted", "running"), status["state"]
        time.sleep(0.05)
    else:
        raise AssertionError("run did not complete")
    assert status["snapshot_digest"] == compare["snapshot_digest"] and status["gate"] == compare["gate"]
    page = yield "list_findings", run
    (finding,) = page["findings"]
    detail = yield "get_finding", run | {"finding_id": finding["id"]}
    assert detail["finding"] == finding
    (from_cli,) = compare["findings"]
    assert set(finding) == set(from_cli) and all(finding[key] == from_cli[key] for key in from_cli if key != "id")
    assert finding["rule"] == "F401" and finding["path"] == "ruff_case.py"


def setup(work):
    (work / "first").mkdir()
    (work / "second").mkdir()
    first = Workspace.create(work / "first")
    second = Workspace.create(work / "second")
    config = work / "owner.json"
    config.write_text(json.dumps({"workspaces": {"A": str(first.repo), "B": str(second.repo)},
                                  "state_dir": str(work / "qtk-state"), "tool_dir": str(first.tools)}))
    return first, second, config


def case_ruff(binary, work, opencode):
    _, second, config = setup(work)
    assert binary.is_file(), "qtk binary missing"
    completed = subprocess.run(mcp_command(binary, config, "B"), cwd=work, input=b"", capture_output=True, timeout=10)
    assert completed.returncode == 0, "product mcp serve entry point unavailable"
    baseline = check_f401(subprocess.run([binary, "--config", config, "check", "--workspace", "B", "--json"],
                                         cwd=second.repo, capture_output=True, timeout=30))
    observed = run_opencode(binary, config, "B", work / "opencode-b", ruff_steps(baseline), opencode=opencode)
    verify_wire(observed["wire"], REQUIRED)
    run_id = next(reply["run_id"] for reply in observed["replies"] if reply.get("state") == "accepted")
    with Peer(binary, config, "A") as client:
        modern = client.initialize()
        unknown_id = "0" * 32
        for method in ("get_analysis", "cancel_analysis"):
            foreign = client.call(method, run_id=run_id)
            assert foreign == client.call(method, run_id=unknown_id) == {"schema_version": 1, "code": "run_not_found"}
        own = client.call("analyze_project")["run_id"]
        assert client.call("get_analysis", run_id=own)["run_id"] == own
        assert client.call("cancel_analysis", run_id=own)["run_id"] == own
    with Peer(binary, config, "B") as client:
        client.initialize()
        stored = client.call("get_analysis", run_id=run_id)
        original = next(reply for reply in observed["replies"] if reply.get("state") == "completed")
        assert stored == original and stored["snapshot_digest"] == baseline["snapshot_digest"]
    print(json.dumps({"case": "ruff", "open_code": {key: observed[key] for key in ("client", "version", "offered", "negotiated", "exit")},
                      "direct_client": {"name": "qtk-phase02-fixture", "version": "0.1.0", "negotiated": modern},
                      "snapshot_digest": baseline["snapshot_digest"], "finding": {"rule": "F401", "path": "ruff_case.py",
                      "start": [1, 8], "end": [1, 10]}, "workspace_isolation": True}))


def wait_for(predicate, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(0.02)
    return None


def accepted_then_late(events, run_id):
    ack_index, ack = next((index, row) for index, row in enumerate(events)
                          if row["direction"] == "response" and row["method"] == "tools/call"
                          and row["tool"] == "analyze_project" and row.get("run_id") == run_id)
    return next((row for row in events[ack_index + 1:]
                 if row["method"] == "notifications/cancelled" and row["id"] == ack["id"]), None)


def await_status(client, run_id, terminal, *, seconds=8):
    def terminal_record():
        status = client.call("get_analysis", run_id=run_id)
        return status if status["state"] in terminal else None

    record = wait_for(terminal_record, seconds=seconds)
    assert record, "run did not reach a terminal state"
    return record


def case_direct(binary, work):
    first, _, config = setup(work)
    with Peer(binary, config, "A") as client:
        revision = client.initialize()
        assert client.call("list_projects")["projects"] == [{"id": "A"}]
        busy = subprocess.run([binary, "--config", config, "check", "--workspace", "B", "--json"],
                              cwd=work, capture_output=True, timeout=10)
        assert busy.returncode == 2 and busy.stderr == b"qtk: executor_busy\n"
        accepted = client.call("analyze_project")
        assert accepted["state"] == "accepted"
        run_id = accepted["run_id"]
        complete = await_status(client, run_id, ("completed",))
        assert complete["gate"] == "incomplete" and complete["reason"] == "baseline_unavailable"
        assert complete["completeness"] == "complete" and complete["finding_count"] == 1
        assert client.call("cancel_analysis", run_id=run_id) == complete
        assert client.call("cancel_analysis", run_id="..")["code"] == "run_not_found"
        assert client.call("list_findings", run_id=run_id, limit=0)["code"] == "invalid_limit"
    cli = check_f401(subprocess.run([binary, "--config", config, "check", "--workspace", "A", "--json"],
                                    cwd=first.repo, capture_output=True, timeout=30))
    assert cli["snapshot_digest"] == complete["snapshot_digest"]
    print(json.dumps({"case": "direct", "client": "qtk-phase02-fixture", "revision": revision, "terminal_preserved": True}))


@contextmanager
def relay_control(path, point):
    connections = queue.Queue(maxsize=1)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(8)

        def accept():
            try:
                connection, _ = listener.accept()
                connection.settimeout(8)
                connection.sendall(point + b"\n")
                connections.put(connection)
            except OSError as error:
                connections.put(error)

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        try:
            yield connections
        finally:
            thread.join(9)
            if not connections.empty():
                connection = connections.get_nowait()
                if isinstance(connection, socket.socket):
                    connection.close()


def test_opencode_late(binary, config, work, compare, opencode):
    session = work / "late-opencode"
    wire = session / "wire.jsonl"
    channel = work / "control.sock"
    late = None
    ready = None
    with relay_control(channel, b"run_accepted") as connections:
        def on_ack(run_id):
            nonlocal late, ready
            ready = connections.get(timeout=8)
            assert isinstance(ready, socket.socket) and ready.recv(32) == b"ready\n", "worker barrier unavailable"
            late = wait_for(lambda: accepted_then_late(read_trace(wire), run_id), seconds=0.8)

        try:
            observed = run_opencode(binary, config, "A", session,
                                    ruff_steps(compare, on_ack=on_ack, on_active=lambda: ready.sendall(b"release\n")),
                                    control=channel, opencode=opencode)
            verify_wire(observed["wire"], REQUIRED)
        finally:
            if isinstance(ready, socket.socket):
                ready.close()
    return observed, late


@contextmanager
def fixture_peer(binary, config, point, *, wire=None):
    parent, child = socket.socketpair()
    with parent, child:
        parent.settimeout(8)
        parent.sendall(point + b"\n")
        with Peer(binary, config, "A", descriptor=child, modern=False, wire=wire) as client:
            child.close()
            assert client.initialize() == PROTOCOL.LEGACY
            accepted = client.call("analyze_project")
            assert accepted["state"] == "accepted" and parent.recv(32) == b"ready\n", "worker barrier unavailable"
            yield client, parent, accepted["run_id"]


def replay_late(binary, config):
    wire = io.StringIO()
    with fixture_peer(binary, config, b"run_accepted", wire=wire) as (client, parent, run_id):
        ack = client.request_id
        assert client.call("analyze_project")["code"] == "analysis_busy"
        client.send("notifications/cancelled", {"requestId": ack, "reason": "fixture after ACK"})
        assert client.call("get_analysis", run_id=run_id)["state"] == "accepted"
        parent.sendall(b"release\n")
        done = await_status(client, run_id, ("completed",))
        assert done["gate"] == "incomplete" and done["reason"] == "baseline_unavailable"
        assert done["completeness"] == "complete" and done["finding_count"] == 1
        page = client.call("list_findings", run_id=run_id)
        assert [finding["rule"] for finding in page["findings"]] == ["F401"]
        assert client.call("cancel_analysis", run_id=run_id) == done
    events = [json.loads(line) for line in wire.getvalue().splitlines()]
    late = accepted_then_late(events, run_id)
    assert late and late["id"] == ack
    return {"client": "qtk-phase02-fixture", "version": "0.1.0", "negotiated": PROTOCOL.LEGACY, "ack_id": ack}


def descendants(pid):
    result = set()
    for children in Path(f"/proc/{pid}/task").glob("*/children"):
        try:
            result.update(map(int, children.read_text().split()))
        except FileNotFoundError:
            pass
    return result | {child for pid in result for child in descendants(pid)}


def test_cleanup(binary, config, state, *, way):
    with fixture_peer(binary, config, b"tool_spawned") as (client, _, run_id):
        children = descendants(client.process.pid)
        assert children and list(state.glob("scratch-*")), "tool and scratch were never observed"
        handles = {}
        for pid in children:
            try:
                handles[pid] = process_start(pid)
            except FileNotFoundError:
                continue
        assert handles, "tool processes disappeared before cancellation"
        if way == "cancel":
            assert client.call("cancel_analysis", run_id=run_id)["state"] in ("cancelling", "cancelled")
            record = await_status(client, run_id, ("cancelled",))
            assert client.call("cancel_analysis", run_id=run_id) == record
        elif way == "eof":
            client.close()
            assert client.process.returncode == 0
        else:
            client.process.send_signal(signal.SIGINT)
            assert client.process.wait(timeout=10) == 130
        assert not list(state.glob("scratch-*")), "cancelled job left scratch storage"
        for pid, start in handles.items():
            try:
                now = process_start(pid)
            except FileNotFoundError:
                continue
            assert now != start, "cancelled job left a child alive"
    with Peer(binary, config, "A") as resumed:
        resumed.initialize()
        assert resumed.call("get_analysis", run_id=run_id)["state"] == "cancelled"


def terminal_race(binary, config):
    with fixture_peer(binary, config, b"run_accepted") as (client, parent, run_id):
        parent.sendall(b"release\n")
        response = client.call("cancel_analysis", run_id=run_id)
        terminal = await_status(client, run_id, ("completed", "cancelled"))
        if response["state"] == "completed":
            assert terminal == response
        else:
            assert response["state"] in ("cancelling", "cancelled") and terminal["state"] == "cancelled"
        assert client.call("cancel_analysis", run_id=run_id) == terminal
        return terminal["state"]


def case_late_cancel(binary, work, opencode):
    first, _, config = setup(work)
    compare = check_f401(subprocess.run([binary, "--config", config, "check", "--workspace", "A", "--json"],
                                       cwd=first.repo, capture_output=True, timeout=30))
    fixture = env.fixture_build(work / "fixture-target")
    observed, late = test_opencode_late(fixture, config, work, compare, opencode)
    explicit = replay_late(fixture, config)
    for way in ("cancel", "eof", "sigint"):
        test_cleanup(fixture, config, work / "qtk-state", way=way)
    race = terminal_race(fixture, config)
    print(json.dumps({"case": "late-cancel", "opencode": {key: observed[key] for key in ("client", "version", "offered", "negotiated", "exit")},
                      "opencode_late_ack_id": late["id"] if late else None, "direct_post_ack": explicit,
                      "cleaned": ["cancel", "eof", "sigint"], "terminal_race": race}))


def selftest():
    def req(method, request_id, **fields):
        return {"direction": "request", "method": method, "id": request_id, **fields}

    def reply(method, request_id, **fields):
        return {"direction": "response", "method": method, "id": request_id, **fields}

    discovery = [req("initialize", 0, client="opencode", version=PROTOCOL.OPENCODE_VERSION, offered=PROTOCOL.LEGACY),
                 reply("initialize", 0, negotiated=PROTOCOL.LEGACY), req("tools/list", 1),
                 reply("tools/list", 1, tools=sorted(TOOLS))]
    call = req("tools/call", 2, tool="get_capabilities")
    success = reply("tools/call", 2, tool="get_capabilities", tool_error=False)
    verify_wire([*discovery, call, success], ("get_capabilities",))
    for invalid in (discovery, [*discovery, call, success | {"id": 3}],
                    [discovery[0] | {"client": "qtk-phase02-fixture"}, *discovery[1:], call, success],
                    [*discovery, call, success | {"tool_error": True}]):
        try:
            verify_wire(invalid, ("get_capabilities",))
        except (AssertionError, KeyError):
            continue
        raise AssertionError("invalid MCP evidence accepted")
    print("OpenCode fixture rejects list-only, wrong correlation, wrong clientInfo and tool errors")


def isolated(args, work):
    mounts = ["--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
              "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--ro-bind", env.ROOT, env.ROOT,
              "--bind", env.TARGET, env.TARGET, "--ro-bind", env.toolchain_cache(), env.toolchain_cache(),
              "--bind", work, work]
    for path in (args.qtk.resolve(), args.opencode.resolve() if args.opencode else None):
        if path and not any(path.is_relative_to(root) for root in (env.ROOT, env.toolchain_cache(), work)):
            mounts.extend(("--ro-bind", path, path))
    return subprocess.call(["/usr/bin/bwrap", "--unshare-user", "--unshare-pid", "--unshare-net", "--die-with-parent",
                            *mounts, "--chdir", env.ROOT, sys.executable, "-B", SCRIPT, *sys.argv[1:], "--work", work],
                           env=PROTOCOL.clean_env(work) | {"KNOTFOX_PHASE01_CACHE": str(env.toolchain_cache())})


def main():
    settings = argparse.ArgumentParser(description=__doc__)
    settings.add_argument("--selftest", action="store_true")
    settings.add_argument("--case", choices=("ruff", "direct", "late-cancel"), default="ruff")
    settings.add_argument("--qtk", type=Path, default=env.TARGET / "debug/qtk")
    settings.add_argument("--opencode", type=Path)
    settings.add_argument("--work", type=Path, help=argparse.SUPPRESS)
    args = settings.parse_args()
    if args.selftest:
        selftest()
        return 0
    if args.work is None:
        with tempfile.TemporaryDirectory(prefix="knotfox-oc-") as scratch:
            return isolated(args, Path(scratch))
    assert [name for _, name in socket.if_nameindex()] == ["lo"], "fixture requires isolation"
    if args.case == "direct":
        case_direct(args.qtk.resolve(), args.work)
    elif args.case == "late-cancel":
        case_late_cancel(args.qtk.resolve(), args.work, args.opencode)
    else:
        case_ruff(args.qtk.resolve(), args.work, args.opencode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
