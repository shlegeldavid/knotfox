"""Exercise the real qtk stdio server with local synthetic Python workspaces."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import env
from opencode_fixture import Peer, application_result, await_status, setup
from smoke import RUFF_MODULE_TAIL, report


SOURCE_CANARY = "private-source-marker-89f0a7"
UNKNOWN_ID = "f" * 32
BODY_LIMIT = 64 * 1024


def call(client, name, **args):
    wire = client.request("tools/call", {"name": name, "arguments": args})
    text = json.dumps(wire, ensure_ascii=False, separators=(",", ":"))
    assert len(text.encode()) <= BODY_LIMIT, f"{name} exceeded the response budget"
    for marker in (SOURCE_CANARY, str(client.test_root), '"fix"', '"prompt"', "/snapshot/"):
        assert marker not in text, f"{name} leaked disallowed data"
    body = wire["structuredContent"]
    assert application_result(wire["content"]) == body
    assert wire.get("isError", False) == ("code" in body)
    return body


def open_peer(binary, config, name):
    peer = Peer(binary, config, name)
    peer.test_root = config.parent
    return peer


def completed(client, **arguments):
    run_id = call(client, "analyze_project", **arguments)["run_id"]
    return await_status(client, run_id, ("completed", "failed"))


def populate(workspace, count, *, long_path=False):
    file = workspace.repo / "many.py"
    if long_path:
        directory = workspace.repo.joinpath(*(["界" * 65] * 9))
        directory.mkdir(parents=True)
        file = directory / "many.py"
    file.write_text("".join(f"import harmless_fixture_{index:03d}\n" for index in range(count))
                    + f'marker = "{SOURCE_CANARY}"\n')
    fixtures = json.loads((env.SPIKE / "fixtures/structure.json").read_text())
    duplicate = fixtures["clones"]["sources"]["py"]
    (workspace.repo / "first_pair.py").write_text(duplicate)
    (workspace.repo / "second_pair.py").write_text(duplicate)


def list_page(client, run_id, **options):
    return call(client, "list_findings", run_id=run_id, **options)


def all_pages(client, run_id, limit, expected_total):
    rows = []
    options = {} if limit is None else {"limit": limit}
    while True:
        page = list_page(client, run_id, **options)
        assert page["finding_count"] == expected_total, page
        assert page == list_page(client, run_id, **options), "the same page changed"
        rows.extend(page["findings"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
        assert page["findings"] and len(rows) < expected_total, "paging failed to advance"
        options["cursor"] = cursor
    ids = [row["id"] for row in rows]
    assert len(ids) == len(set(ids)) == expected_total
    return rows


def assert_scope(client, own_run, foreign_run, foreign_finding, foreign_cursor):
    for name, arguments in (
        ("get_analysis", {}),
        ("list_findings", {"cursor": foreign_cursor, "limit": -1}),
        ("get_finding", {"finding_id": foreign_finding}),
    ):
        expected = {"schema_version": 1, "code": "run_not_found"}
        assert call(client, name, run_id=foreign_run, **arguments) == expected
        assert call(client, name, run_id=UNKNOWN_ID, **arguments) == expected
    known = call(client, "get_finding", run_id=own_run, finding_id=foreign_finding)
    unknown = call(client, "get_finding", run_id=own_run, finding_id=UNKNOWN_ID)
    assert known == unknown == {"schema_version": 1, "code": "finding_not_found"}
    known = list_page(client, own_run, limit=1, cursor=foreign_cursor)
    unknown = list_page(client, own_run, limit=1, cursor=UNKNOWN_ID)
    assert known == unknown == {"schema_version": 1, "code": "invalid_cursor"}


def pagination(binary, work):
    first, second, config = setup(work)
    populate(first, 24)
    populate(second, 24)
    with open_peer(binary, config, "B") as peer:
        peer.initialize()
        beta_status = completed(peer)
        beta = beta_status["run_id"]
        beta_page = list_page(peer, beta, limit=1)
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        status = completed(peer)
        alpha = status["run_id"]
        assert status["gate"] == "incomplete" and status["reason"] == "baseline_unavailable", status
        assert status["completeness"] == "complete" and status["finding_count"] == 26, status
        default = list_page(peer, alpha)
        assert len(default["findings"]) == 20 and default["next_cursor"], default
        rows = all_pages(peer, alpha, None, 26)
        assert all_pages(peer, alpha, 1, 26) == all_pages(peer, alpha, 2, 26) == rows
        keys = [(item["path"], item["start"], item["tool"], item["rule"], item["id"]) for item in rows]
        assert keys == sorted(keys)
        for row in rows:
            detail = call(peer, "get_finding", run_id=alpha, finding_id=row["id"])
            assert detail["finding"] == row and detail["scope"]["language"] == "mixed"
            assert detail["config_digest"] == status["config_digest"]
            assert row["provenance"]["version"] and row["provenance"]["parser_version"]
        clone, = [row for row in rows if row["rule"] == "exact_clone"]
        assert {clone["path"], clone["related"][0]["path"]} == {"first_pair.py", "second_pair.py"}
        assert clone["start"][0] == clone["related"][0]["start"][0] == 1
        assert call(peer, "get_finding", run_id=alpha, finding_id=clone["id"])["evidence_unit"]
        for invalid in (-1, 0, 101, "many"):
            assert list_page(peer, alpha, limit=invalid)["code"] == "invalid_limit"
        assert_scope(peer, alpha, beta, beta_page["findings"][0]["id"], beta_page["next_cursor"])
        own_cursor = list_page(peer, alpha, limit=1)["next_cursor"]
        assert list_page(peer, alpha, limit=2, cursor=own_cursor)["code"] == "invalid_cursor"
        altered = own_cursor[:-1] + ("1" if own_cursor.endswith("0") else "0")
        assert list_page(peer, alpha, limit=1, cursor=altered)["code"] == "invalid_cursor"
        other = completed(peer)["run_id"]
        assert list_page(peer, other, limit=1, cursor=own_cursor)["code"] == "invalid_cursor"
        assert call(peer, "get_finding", run_id=other, finding_id=rows[0]["id"])["code"] == "finding_not_found"
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        assert call(peer, "get_analysis", run_id=alpha) == status
        assert all_pages(peer, alpha, 2, 26) == rows
        assert call(peer, "get_finding", run_id=alpha, finding_id=rows[0]["id"])["finding"] == rows[0]
        assert list_page(peer, alpha, limit=1, cursor=own_cursor)["code"] == "invalid_cursor"

    populate(first, 48, long_path=True)
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        status = completed(peer)
        run_id, count = status["run_id"], status["finding_count"]
        assert count >= 48, status
        page = list_page(peer, run_id, limit=100)
        assert len(page["findings"]) < count and page["next_cursor"], "UTF-8 page limit did not shorten the page"
        rows = all_pages(peer, run_id, 100, count)
        longest = max(rows, key=lambda row: len(row["path"].encode()))
        assert "界" in longest["path"]
        assert call(peer, "get_finding", run_id=run_id, finding_id=longest["id"])["finding"] == longest

    # Populate one unusually large record through the disposable private store so the ordinary
    # server's refusal is checked without adding a synthetic control to the product API.
    record_path, = (work / "qtk-state/runs").glob(f"*/v1/{run_id}")
    stored = json.loads(record_path.read_text())
    target = next(row for row in stored["record"]["report"]["findings"] if row["id"] == longest["id"])
    target["reason"] = "界" * 12_000
    record_path.write_text(json.dumps(stored))
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        result = call(peer, "get_finding", run_id=run_id, finding_id=longest["id"])
        assert result == {"schema_version": 1, "code": "run_store_failed"}

    # An old private record had no assessment seal. Its normalized detail
    # remains subject to the separate response budget.
    stored.pop("assessment_integrity")
    stored["record"]["report"].pop("assessment")
    record_path.write_text(json.dumps(stored))
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        result = call(peer, "get_finding", run_id=run_id, finding_id=longest["id"])
        assert result == {"schema_version": 1, "code": "finding_response_too_large"}


def coverage(body):
    return {name: body[name] for name in (
        "observed_count", "retained_count", "total_count", "result_loss", "result_loss_reason",
    )}


def expected_coverage(observed, retained, total, reason=None):
    return {"observed_count": observed, "retained_count": retained, "total_count": total,
            "result_loss": reason is not None, "result_loss_reason": reason}


def candidate_ids(run_id, fingerprint, observed):
    for ordinal in range(1, observed + 1):
        parts = (run_id.encode(), fingerprint.encode(), ordinal.to_bytes(8, "little"))
        encoded = b"".join(len(part).to_bytes(8, "little") + part for part in parts)
        yield hashlib.sha256(encoded).hexdigest()


def result_loss(binary, work):
    first, _, config = setup(work)
    populate(first, 24)
    owner = json.loads(config.read_text())
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        full = completed(peer)
        full_id = full["run_id"]
        expected = expected_coverage(26, 26, 26)
        assert full["gate"] == "incomplete" and full["reason"] == "baseline_unavailable"
        assert full["completeness"] == "complete" and coverage(full) == expected
        for limit in (1, 20):
            page = list_page(peer, full_id, limit=limit)
            assert page["gate"] == "incomplete" and page["completeness"] == "complete"
            assert coverage(page) == expected
        rows = all_pages(peer, full_id, 1, 26)

    def checked_history(run_id, exit_code):
        return report(subprocess.run([binary, "--config", config, "result", run_id, "--workspace", "A", "--json"],
                                     capture_output=True, timeout=10), exit_code)

    def by_position(rows):
        return [(row["path"], row["start"], row["rule"], row["fingerprint"]) for row in rows]

    one_finding_bytes = len(json.dumps(rows[0], ensure_ascii=False, separators=(",", ":")).encode()) + 1
    for budget, retained in (({"max_count": 2}, 2), ({"max_bytes": one_finding_bytes}, 1)):
        config.write_text(json.dumps(owner | {"finding_retention": budget}))
        expected = expected_coverage(26, retained, 26, "finding_retention_limit")
        with open_peer(binary, config, "A") as peer:
            peer.initialize()
            terminal = completed(peer, finding_retention={"max_count": 26, "max_bytes": BODY_LIMIT})
            run_id = terminal["run_id"]
            assert terminal["gate"] == "incomplete" and terminal["completeness"] == "incomplete"
            assert terminal["reason"] == "finding_retention_limit" and coverage(terminal) == expected
            kept = all_pages(peer, run_id, 1, retained)
            assert by_position(kept) == by_position(rows[:retained]), "retention did not keep the ordered prefix"
            page = list_page(peer, run_id)
            assert page["gate"] == "incomplete" and page["completeness"] == "incomplete"
            assert coverage(page) == expected
            assert terminal["config_digest"] != full["config_digest"]
            assert kept[0]["id"] in candidate_ids(run_id, kept[0]["fingerprint"], 26)
            for discarded in candidate_ids(run_id, rows[retained]["fingerprint"], 26):
                missing = call(peer, "get_finding", run_id=run_id, finding_id=discarded)
                assert missing == {"schema_version": 1, "code": "finding_not_found"}

        saved = checked_history(run_id, 2)
        assert saved["findings"] == kept and coverage(saved) == expected
        plain = subprocess.run([binary, "--config", config, "result", run_id, "--workspace", "A"],
                               capture_output=True, timeout=10)
        noun = "finding" if retained == 1 else "findings"
        assert plain.returncode == 2 and plain.stdout.decode() == (
            f"incomplete ({retained} {noun} retained, 26 observed): finding_retention_limit\n"
        )
        with open_peer(binary, config, "A") as peer:
            peer.initialize()
            assert call(peer, "get_analysis", run_id=run_id) == terminal
            assert all_pages(peer, run_id, 1, retained) == kept
            for item in kept:
                detail = call(peer, "get_finding", run_id=run_id, finding_id=item["id"])
                assert detail["finding"] == item and coverage(detail) == expected
                assert detail["gate"] == "incomplete" and detail["completeness"] == "incomplete"

    # Simulate a Phase 02-05 reader upgrade on a trusted synthetic report.
    old_path, = (work / "qtk-state/runs").glob(f"*/v1/{full_id}")
    old = json.loads(old_path.read_text())
    old.pop("assessment_integrity")
    old["record"]["report"].pop("assessment")
    old["record"]["report"]["gate"] = "fail"
    old["record"]["report"]["reason"] = None
    old["record"]["reason"] = None
    for key in coverage(old["record"]["report"]):
        del old["record"]["report"][key]
    old_path.write_text(json.dumps(old))
    assert coverage(checked_history(full_id, 1)) == expected_coverage(26, 26, 26)
    old["record"]["report"]["observed_count"] = 26
    old_path.write_text(json.dumps(old))
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        assert call(peer, "get_analysis", run_id=full_id)["code"] == "run_store_failed"

    config.write_text(json.dumps(owner))
    ruff = first.tools / "ruff"
    held = ruff.with_name("held-ruff")
    ruff.rename(held)
    try:
        with open_peer(binary, config, "A") as peer:
            peer.initialize()
            unknown = completed(peer)
            unknown_id = unknown["run_id"]
            expected = expected_coverage(1, 1, None, "tool_unavailable")
            assert coverage(unknown) == coverage(list_page(peer, unknown_id)) == expected
            assert unknown["gate"] == "incomplete"
        assert coverage(checked_history(unknown_id, 2)) == expected
    finally:
        held.rename(ruff)

    for name in ("many.py", "first_pair.py", "second_pair.py"):
        (first.repo / name).unlink()
    (first.repo / "ruff_case.py").write_text("used = 791\n" + RUFF_MODULE_TAIL)
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        empty = completed(peer)
        expected = expected_coverage(0, 0, 0)
        assert empty["gate"] == "incomplete" and empty["reason"] == "baseline_unavailable", empty
        assert empty["completeness"] == "complete" and coverage(empty) == expected, empty
        assert not all_pages(peer, empty["run_id"], 1, 0)


def invalid_syntax(binary, work):
    first, _, config = setup(work)
    (first.repo / "unfinished.py").write_text("x = (\n")

    def check_ruff(result):
        ruff, = (tool for tool in result["tools"] if tool["tool"] == "ruff")
        assert result["gate"] == "incomplete", result
        assert ruff["status"] == "incomplete" and ruff["reason"] == "invalid_syntax", ruff

    def check_finding(rows):
        finding, = (row for row in rows if row["tool"] == "ruff")
        assert (finding["rule"], finding["path"]) == ("F401", "ruff_case.py"), finding
        assert finding["start"] == [1, 8] and finding["end"] == [1, 10], finding
        return finding

    cli = report(first.run(binary, "--json"), 2)
    check_ruff(cli)
    cli_finding = check_finding(cli["findings"])
    with open_peer(binary, config, "A") as peer:
        peer.initialize()
        status = completed(peer)
        check_ruff(status)
        run_id = status["run_id"]
        finding = check_finding(list_page(peer, run_id)["findings"])
        assert finding["fingerprint"] == cli_finding["fingerprint"]
        assert call(peer, "get_finding", run_id=run_id, finding_id=finding["id"])["finding"] == finding


if __name__ == "__main__":
    case, executable = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="knotfox-findings-") as temporary:
        cases = {"pagination": pagination, "result_loss": result_loss, "invalid_syntax": invalid_syntax}
        cases[case](Path(executable), Path(temporary))
