"""
Unit tests for scripts/stack.py that need no server: the VQL and parameters each command
sends are captured by replacing stack.query with a fake.

Each test pins a bug that reached a live run once.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import stack  # noqa: E402


class FakeServer:
    """Records every query; returns whatever the test queued."""
    def __init__(self, rows=None):
        self.calls, self.rows = [], rows or []

    def __call__(self, conn, vql, env=None, **kw):
        self.calls.append((vql, env or {}))
        return self.rows


def hunt_args(**kw):
    base = dict(artifacts=None, labels=None, exclude_labels=None, os=None, expires_hours=4,
                description="t", paused=False, json=False,
                cpu_limit=None, ops_per_sec=None, iops_limit=None, timeout=None)
    base.update(kw)
    return argparse.Namespace(**base)


SERVER_HUNT = [{"Hunt": {"HuntId": "H.TEST", "Request": {
    "hunt_id": "H.TEST", "state": "RUNNING", "artifacts": ["A"], "artifact_sources": ["A/x"],
    "condition": {"labels": {"label": ["canary"]}}}}}]


def test_labels_win_over_os(monkeypatch):
    # Velociraptor's include condition is labels OR os. Sending both made a canary
    # hunt go fleet-wide. With labels set, os must be sent empty.
    fake = FakeServer(SERVER_HUNT)
    monkeypatch.setattr(stack, "query", fake)
    stack.cmd_hunt(None, hunt_args(labels=["canary"], os="windows"))
    _, env = fake.calls[0]
    assert env["HuntOs"] == ""
    assert '"canary"' in env["HuntLabels"]


def test_os_used_when_no_labels(monkeypatch):
    fake = FakeServer(SERVER_HUNT)
    monkeypatch.setattr(stack, "query", fake)
    stack.cmd_hunt(None, hunt_args(os="windows"))
    assert fake.calls[0][1]["HuntOs"] == "windows"


def test_hunt_object_is_flattened(monkeypatch):
    # hunt() returns {"HuntId", "Request": {...}}; respond.py crashed reading hunt["hunt_id"].
    monkeypatch.setattr(stack, "query", FakeServer(SERVER_HUNT))
    h = stack.cmd_hunt(None, hunt_args(labels=["canary"]))
    assert h["hunt_id"] == "H.TEST"


def test_throttle_inlined_only_when_set(monkeypatch):
    fake = FakeServer(SERVER_HUNT)
    monkeypatch.setattr(stack, "query", fake)
    stack.cmd_hunt(None, hunt_args(cpu_limit=20.0, iops_limit=200.0))
    vql = fake.calls[0][0]
    assert "cpu_limit=20.0" in vql and "iops_limit=200.0" in vql
    assert "ops_per_sec" not in vql and "timeout=" not in vql


def test_env_names_are_prefixed(monkeypatch):
    # A plain "Desc" variable collided with the DESC keyword and broke the parse.
    fake = FakeServer(SERVER_HUNT)
    monkeypatch.setattr(stack, "query", fake)
    stack.cmd_hunt(None, hunt_args())
    assert all(k.startswith(("Hunt", "Stack")) for k in fake.calls[0][1])


def test_monitor_requires_label(monkeypatch):
    monkeypatch.setattr(stack, "query", FakeServer())
    try:
        stack.cmd_monitor(None, argparse.Namespace(show=False, label=None, artifacts=None, remove=False))
    except SystemExit:
        return
    raise AssertionError("monitor without --label must refuse")


def test_monitor_add_and_remove(monkeypatch):
    fake = FakeServer([{"Artifact": "Windows.Events.ProcessCreation", "Result": True}])
    monkeypatch.setattr(stack, "query", fake)
    stack.cmd_monitor(None, argparse.Namespace(show=False, label="canary", artifacts=None, remove=False))
    stack.cmd_monitor(None, argparse.Namespace(show=False, label="canary", artifacts=None, remove=True))
    assert "add_client_monitoring" in fake.calls[0][0]
    assert "rm_client_monitoring" in fake.calls[1][0]
    assert fake.calls[0][1]["StackLabel"] == "canary"


def test_wait_returns_when_all_finished(monkeypatch):
    # respond.py used to sleep a fixed time and pulled results before a slow client finished.
    fake = FakeServer([{"ClientId": "C.1", "State": "FINISHED"}, {"ClientId": "C.2", "State": "ERROR"}])
    monkeypatch.setattr(stack, "query", fake)
    st = stack.wait_for_hunt(None, "H.X", max_minutes=0.01, poll=0, quiet=True, settle=0)
    assert st == {"flows": 2, "running": 0, "errors": 1, "finished": 1, "timed_out": False}


def test_wait_times_out_while_running(monkeypatch):
    monkeypatch.setattr(stack, "query", FakeServer([{"ClientId": "C.1", "State": "RUNNING"}]))
    st = stack.wait_for_hunt(None, "H.X", max_minutes=0, poll=0, quiet=True, settle=0)
    assert st["timed_out"] and st["running"] == 1


def test_wait_treats_in_progress_as_running(monkeypatch):
    # A flow reported IN_PROGRESS; the first wait loop only knew RUNNING and returned early.
    monkeypatch.setattr(stack, "query", FakeServer([{"ClientId": "C.1", "State": "IN_PROGRESS"},
                                                    {"ClientId": "C.2", "State": "WAITING"}]))
    st = stack.wait_for_hunt(None, "H.X", max_minutes=0, poll=0, quiet=True, settle=0)
    assert st["timed_out"] and st["running"] == 2
