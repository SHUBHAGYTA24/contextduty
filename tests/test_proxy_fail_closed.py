"""Proxy failure modes: requests that can't be inspected, and a proxy that's gone.

The addon tests use a minimal stand-in for mitmproxy's HTTPFlow; the server
tests replace every OS-touching call (networksetup, mitmdump) with fakes, so
nothing here changes the real system proxy.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from contextduty.proxy import addon as addon_mod
from contextduty.proxy import server, system
from contextduty.proxy.addon import ContextDutyAddon

AWS = "AKIAIOSFODNN7EXAMPLE"


class FakeRequest:
    def __init__(self, host, path, body: bytes, content_type="application/json"):
        self.host = host
        self.path = path
        self.raw_content = body
        self.headers = {"content-type": content_type} if content_type else {}
        self.sent: str | None = None

    def get_text(self, strict=False):
        return self.raw_content.decode("utf-8", "replace")

    def set_text(self, text):
        self.sent = text


def flow(host="api.openai.com", path="/v1/chat/completions", body=b"", **kw):
    return SimpleNamespace(request=FakeRequest(host, path, body, **kw), response=None)


def chat(text: str) -> bytes:
    return json.dumps({"messages": [{"role": "user", "content": text}]}).encode()


@pytest.fixture
def events(monkeypatch):
    seen = []
    monkeypatch.setattr(
        addon_mod, "record_interception", lambda host, action, n, counts: seen.append(action)
    )
    return seen


def make_addon(fail_closed: bool) -> ContextDutyAddon:
    a = ContextDutyAddon()
    a.fail_closed = fail_closed
    return a


def blocked_code(f) -> str | None:
    if f.response is None:
        return None
    return json.loads(f.response.content)["error"]["code"]


# ── addon: uninspectable requests ───────────────────────────────────────────


@pytest.mark.parametrize(
    "make",
    [
        lambda: flow(body=b"\x08\x96\x01 protobuf", content_type="application/proto"),
        lambda: flow(body=b"{not json", content_type="application/json"),
        lambda: flow(body=b"plain text " + AWS.encode(), content_type=""),
    ],
    ids=["non-json", "malformed-json", "no-content-type"],
)
def test_fail_closed_blocks_what_it_cannot_inspect(make, events):
    f = make()
    make_addon(fail_closed=True).request(f)
    assert blocked_code(f) == "inspection_failed"
    assert events == ["blocked"]


@pytest.mark.parametrize(
    "make",
    [
        lambda: flow(body=b"\x08\x96\x01 protobuf", content_type="application/proto"),
        lambda: flow(body=b"{not json", content_type="application/json"),
    ],
    ids=["non-json", "malformed-json"],
)
def test_fail_open_forwards_but_reports(make, events):
    f = make()
    a = make_addon(fail_closed=False)
    a.request(f)
    assert f.response is None
    assert events == ["uninspected"]
    assert a._requests_uninspected == 1


def test_internal_error_is_contained(monkeypatch, events):
    """An exception inside the scanner must never escape to mitmproxy,
    which would forward the request unchecked."""

    def boom(text, policy):
        raise RuntimeError("scanner exploded")

    for fail_closed, expect in ((True, "inspection_failed"), (False, None)):
        a = make_addon(fail_closed)
        a._scan_text = boom
        f = flow(body=chat("hello"))
        a.request(f)  # must not raise
        assert blocked_code(f) == expect


def test_empty_body_passes_even_fail_closed(events):
    f = flow(body=b"", content_type="")
    make_addon(fail_closed=True).request(f)
    assert f.response is None
    assert events == []


def test_out_of_scope_traffic_untouched_even_fail_closed(events):
    f = flow(host="api.stripe.com", path="/v1/charges", body=b"\x00binary", content_type="")
    make_addon(fail_closed=True).request(f)
    assert f.response is None
    assert events == []


def test_inspectable_requests_unchanged_by_fail_closed(events):
    """fail-closed only changes what happens to uninspectable requests."""
    clean = flow(body=chat("what is a monad?"))
    make_addon(fail_closed=True).request(clean)
    assert clean.response is None and events == ["clean"]

    leaky = flow(body=chat(f"why does {AWS} fail?"))
    make_addon(fail_closed=True).request(leaky)
    assert leaky.response is None
    assert AWS not in leaky.request.sent  # redacted, not blocked (default policy)


def test_json_content_type_variants_are_inspected(events):
    f = flow(body=chat("hi"), content_type="application/json; charset=utf-8")
    make_addon(fail_closed=True).request(f)
    assert f.response is None and events == ["clean"]


def test_uninspected_requests_are_audited(tmp_path, events):
    log = tmp_path / "audit.jsonl"
    a = make_addon(fail_closed=False)
    a.audit_log = log
    a.request(flow(body=b"\x00", content_type="application/proto"))
    entry = json.loads(log.read_text().splitlines()[-1])
    assert entry["operation"] == "proxy_uninspected"
    assert entry["target"] == "api.openai.com"


# ── server: stop / status / start ───────────────────────────────────────────


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Point every piece of proxy state at tmp_path and fake the OS calls."""
    monkeypatch.setattr(system, "CERT_DIR", tmp_path)
    monkeypatch.setattr(system, "_CONFIG_FILE", tmp_path / "proxy.json")
    monkeypatch.setattr(server, "_PID_FILE", tmp_path / "proxy.pid")
    monkeypatch.setattr(server.ca, "is_cert_installed", lambda: True)
    calls = []

    def fake_configure(port, enable):
        calls.append(("system_proxy", enable, port))
        config = system.load_config()
        config.update(system_proxy_was_set=enable, port=port)
        system.save_config(config)

    monkeypatch.setattr(system, "configure", fake_configure)
    return SimpleNamespace(path=tmp_path, calls=calls)


def test_stop_restores_system_proxy_after_a_crash(sandbox):
    system.save_config({"system_proxy_was_set": True, "port": 8080})
    (sandbox.path / "proxy.pid").write_text("999999")  # no such process
    assert server.proxy_stop() == 0
    assert sandbox.calls == [("system_proxy", False, 8080)]
    assert system.load_config()["system_proxy_was_set"] is False


def test_stop_with_nothing_to_restore_is_a_noop(sandbox):
    assert server.proxy_stop() == 0
    assert sandbox.calls == []


def test_status_flags_dead_proxy_still_set_as_system_proxy(sandbox, capsys):
    system.save_config({"system_proxy_was_set": True, "port": 8080})
    assert server.proxy_status() == 1
    out = capsys.readouterr()
    assert "still points at 127.0.0.1:8080" in out.err
    assert "contextduty proxy stop" in out.out


def test_status_ok_when_simply_not_running(sandbox):
    assert server.proxy_status() == 0


def test_status_reports_failure_mode_and_routing(sandbox, monkeypatch, capsys):
    system.save_config({"fail_closed": True, "port": 8080})
    monkeypatch.setattr(server, "_is_running", lambda: True)
    monkeypatch.setattr(server, "_read_pid", lambda: 4242)
    assert server.proxy_status() == 0
    out = capsys.readouterr().out
    assert "fail-closed" in out
    assert "System proxy not set" in out


class FakeProc:
    pid = 4242
    returncode = 0

    def __init__(self, cmd, **kw):
        FakeProc.cmd = cmd

    def wait(self):
        return 0

    def poll(self):
        return None


@pytest.fixture
def fake_mitmdump(sandbox, monkeypatch):
    monkeypatch.setattr(server, "_mitmdump_path", lambda: "/usr/bin/mitmdump")
    monkeypatch.setattr(server, "_is_running", lambda: False)
    monkeypatch.setattr(server.subprocess, "Popen", FakeProc)
    return sandbox


def test_start_fail_closed_passes_option_and_is_remembered(fake_mitmdump):
    assert server.proxy_start(policy_path="p.json", fail_closed=True) == 0
    assert "contextduty_fail_closed=true" in FakeProc.cmd
    assert system.load_config()["fail_closed"] is True

    # Next start without the flag keeps the saved mode...
    server.proxy_start(policy_path="p.json")
    assert "contextduty_fail_closed=true" in FakeProc.cmd
    # ...and --no-fail-closed switches it off.
    server.proxy_start(policy_path="p.json", fail_closed=False)
    assert "contextduty_fail_closed=true" not in FakeProc.cmd
    assert system.load_config()["fail_closed"] is False


def test_foreground_restores_system_proxy_when_mitmdump_exits(fake_mitmdump):
    server.proxy_start(policy_path="p.json", set_system_proxy=True)
    assert fake_mitmdump.calls == [("system_proxy", True, 8080), ("system_proxy", False, 8080)]
    assert not (fake_mitmdump.path / "proxy.pid").exists()


def test_cli_flag_parses(monkeypatch):
    from contextduty import cli

    seen = {}
    monkeypatch.setattr("contextduty.proxy.proxy_start", lambda **kw: seen.update(kw) or 0)
    for argv, expect in (([], None), (["--fail-closed"], True), (["--no-fail-closed"], False)):
        monkeypatch.setattr("sys.argv", ["contextduty", "proxy", "start", *argv])
        with pytest.raises(SystemExit):
            cli.main()
        assert seen["fail_closed"] is expect
