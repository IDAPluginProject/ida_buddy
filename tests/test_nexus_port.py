import os
from pathlib import Path

import pytest

from idb import nexus, protocol
from idb.errors import AMBIGUOUS, NO_SESSION, IdbError


def test_execute_code_uses_official_runtime_db_and_encoded_arguments():
    code = nexus.execute_code("names", {"pattern": "x'\nraise Nope"})

    assert "_idb_execute(db, **_idb_request)" in code
    assert "raise Nope" not in code
    assert "from idb.worker.remote import execute" in code


def test_preamble_rejects_stale_remote_modules():
    # sys.modules pins the first-imported idb package for the IDA process's
    # lifetime; the preamble must detect the skew and demand a restart.
    code = nexus.execute_code("names", {})
    assert "__version__" in code
    assert "restart IDA" in code


def test_explicit_idb_resolves_to_validated_path(tmp_path: Path):
    target = tmp_path / "sample.exe"
    target.write_bytes(b"binary")

    resolved = nexus.resolve_target(session=None, idb=str(target))
    assert os.path.samefile(resolved, target)


def test_explicit_idb_missing_file_is_bad_args(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(nexus, "list_databases", lambda: [])
    with pytest.raises(IdbError) as error:
        nexus.resolve_target(session=None, idb=str(tmp_path / "nope.exe"))

    assert error.value.code == protocol.BAD_ARGS


@pytest.mark.parametrize("bad", ["", "   "])
def test_empty_idb_or_session_is_bad_args_not_auto(monkeypatch, bad):
    # Must never fall through to auto-selecting a registered database when a
    # shell variable expanded to empty (`idb --idb "" ...`).
    monkeypatch.setattr(nexus, "list_databases", lambda: [_row("one", "ready")])

    with pytest.raises(IdbError) as err_idb:
        nexus.resolve_target(session=None, idb=bad)
    assert err_idb.value.code == protocol.BAD_ARGS

    with pytest.raises(IdbError) as err_sess:
        nexus.resolve_target(session=bad, idb=None)
    assert err_sess.value.code == protocol.BAD_ARGS


def test_explicit_idb_matches_live_unsaved_i64(monkeypatch, tmp_path: Path):
    entry = object()
    unsaved_i64 = tmp_path / "sample.dll.i64"
    row = {
        "id": "123-abc",
        "status": "ready",
        "input_path": str(tmp_path / "sample.dll"),
        "idb_path": str(unsaved_i64),
        "error": None,
        "_entry": entry,
    }
    monkeypatch.setattr(nexus, "list_databases", lambda: [row])

    # File does not exist on disk yet, but a live worker owns its idb_path.
    assert not unsaved_i64.exists()
    assert nexus.resolve_target(session=None, idb=str(unsaved_i64)) is entry


def test_find_registered_falls_back_to_live_unsaved_i64(monkeypatch, tmp_path: Path):
    import sys
    import types

    entry = object()
    unsaved_i64 = tmp_path / "sample.dll.i64"
    row = {
        "id": "123-abc",
        "status": "ready",
        "input_path": str(tmp_path / "sample.dll"),
        "idb_path": str(unsaved_i64),
        "error": None,
        "_entry": entry,
    }
    monkeypatch.setitem(
        sys.modules,
        "ida_nexus",
        types.SimpleNamespace(find_database_owner=lambda path: None),
    )
    monkeypatch.setattr(nexus, "list_databases", lambda: [row])

    assert nexus.find_registered(str(unsaved_i64)) is entry


def _row(record_id, status, entry=None, error=None):
    return {"id": record_id, "status": status, "input_path": f"/tmp/{record_id}",
            "error": error, "_entry": entry if entry is not None else object()}


def test_single_registered_database_is_selected(monkeypatch):
    entry = object()
    monkeypatch.setattr(
        nexus, "list_databases", lambda: [_row("one", "ready", entry)]
    )

    assert nexus.resolve_target(session=None, idb=None) is entry
    assert nexus.resolve_target(session="one", idb=None) is entry


def test_no_registered_database_requires_explicit_target(monkeypatch):
    monkeypatch.setattr(nexus, "list_databases", lambda: [])

    with pytest.raises(IdbError) as error:
        nexus.resolve_target(session=None, idb=None)

    assert error.value.code == NO_SESSION
    assert "idb open" in error.value.message


def test_blocked_instances_report_not_ready_with_probe_detail(monkeypatch):
    rows = [_row("one", "blocked", error="health probe timed out")]
    monkeypatch.setattr(nexus, "list_databases", lambda: rows)

    for kwargs in ({"session": None, "idb": None}, {"session": "one", "idb": None}):
        with pytest.raises(IdbError) as error:
            nexus.resolve_target(**kwargs)
        assert error.value.code == protocol.NOT_READY
        assert "health probe timed out" in error.value.message


def test_multiple_registered_databases_are_ambiguous(monkeypatch):
    rows = [_row("one", "ready"), _row("two", "ready")]
    monkeypatch.setattr(nexus, "list_databases", lambda: rows)

    with pytest.raises(IdbError) as error:
        nexus.resolve_target(session=None, idb=None)

    assert error.value.code == AMBIGUOUS
    assert error.value.data == rows


def test_execution_result_must_contain_idb_envelope():
    envelope = protocol.build_ok({"value": 7})
    assert nexus.envelope_from_execution({"result": envelope}) == envelope

    with pytest.raises(IdbError) as error:
        nexus.envelope_from_execution({"result": None})
    assert error.value.code == protocol.INTERNAL


def test_execution_result_bytes_round_trip():
    envelope = protocol.build_ok(
        {"bytes": b"\x00\x90MZ", "rows": [{"raw": b"\xff"}]}
    )
    wire = protocol.encode_bytes(envelope)
    assert wire != envelope  # bytes were replaced by JSON-safe tags

    decoded = nexus.envelope_from_execution({"result": wire})
    assert decoded["result"]["bytes"] == b"\x00\x90MZ"
    assert decoded["result"]["rows"][0]["raw"] == b"\xff"


def test_open_handle_unleased_path_uses_spawn_false_then_falls_back(monkeypatch):
    import sys
    import types

    calls = []

    class FakeNoInstance(Exception):
        pass

    class FakeConnError(Exception):
        pass

    class FakeOptions:
        def __init__(self, **kw):
            self.kw = kw

    class FakeHandle:
        @staticmethod
        def open(path, *, options):
            calls.append(("open", path, options.kw))
            if options.kw.get("spawn") is False and path == "/cold.exe":
                raise FakeNoInstance(path)
            return ("opened", path, options.kw)

        @staticmethod
        def attach(entry, **kw):
            calls.append(("attach", entry, kw))
            return ("attached", entry, kw)

    monkeypatch.setitem(
        sys.modules,
        "ida_nexus",
        types.SimpleNamespace(
            DatabaseHandle=FakeHandle,
            DatabaseOpenOptions=FakeOptions,
            NexusConnectionError=FakeConnError,
            NoDatabaseInstanceError=FakeNoInstance,
        ),
    )

    # Already-live path hits spawn=False, lease=False in one call
    res = nexus.open_handle("/warm.exe", timeout=30.0, lease=False)
    assert res == ("opened", "/warm.exe", {"startup_timeout": 30.0, "spawn": False, "lease": False})

    # Cold path gets NoDatabaseInstanceError and falls back to leased spawn with linger
    calls.clear()
    res = nexus.open_handle("/cold.exe", timeout=30.0, linger=123.0, lease=False)
    assert len(calls) == 2
    assert calls[0] == ("open", "/cold.exe", {"startup_timeout": 30.0, "spawn": False, "lease": False})
    assert calls[1] == ("open", "/cold.exe", {"startup_timeout": 30.0, "new_database": False, "keepalive": 123.0})
    assert res == ("opened", "/cold.exe", {"startup_timeout": 30.0, "new_database": False, "keepalive": 123.0})

    # Live DatabaseInstance attaches directly with lease=False (no keepalive)
    entry = object()
    calls.clear()
    res = nexus.open_handle(entry, timeout=30.0, lease=False)
    assert res == ("attached", entry, {"lease": False})
