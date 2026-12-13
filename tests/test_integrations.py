"""Phase 4 acceptance tests: sandboxed tool adapters and Door 2 enforcement."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from pydantic import BaseModel, ValidationError

from integrations.base import (
    AdapterExecutionError,
    AdapterValidationError,
    BaseAdapter,
    resolve_binary,
)
from integrations.nmap import NmapAdapter, NmapArgs
from integrations.recon import DnsxAdapter, HttpxAdapter, NucleiAdapter, SubfinderAdapter
from integrations.registry import get_adapter, list_adapters
from integrations.schemas import NormalizedRecord
from security.gateway import ApprovalBindingError, ApprovalError
from tests.conftest import make_request


class DummyArgs(BaseModel):
    flag: str = "ok"


class DummyAdapter(BaseAdapter):
    name = "dnsx"
    args_schema = DummyArgs

    def __init__(self, script_path: Path, timeout_s: float = 5.0, max_bytes: int = 4096) -> None:
        self._script = str(script_path)
        self.timeout_s = timeout_s
        self.max_output_bytes = max_bytes

    def build_command(self, target: str, args: DummyArgs) -> tuple[list[str], bytes | None]:
        return [self._script, target, args.flag], None

    async def normalize(
        self, raw_stdout: bytes, target: str, args: DummyArgs
    ) -> list[NormalizedRecord]:
        return [
            NormalizedRecord(
                adapter=self.name,
                target=target,
                record_type="dns",
                data={"out": raw_stdout.decode("utf-8", errors="replace").strip()},
            )
        ]


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_registry_exposes_all_core_adapters():
    names = list_adapters()
    assert names == ["dnsx", "httpx", "nmap", "nuclei", "subfinder", "uro"]
    assert get_adapter("nmap").name == "nmap"


def test_resolve_binary_prefers_go_bin_over_venv(tmp_path, monkeypatch):
    fake_home = tmp_path / "home"
    go_bin = fake_home / "go" / "bin"
    venv_bin = tmp_path / "venv" / "bin"
    go_bin.mkdir(parents=True)
    venv_bin.mkdir(parents=True)

    go_httpx = _write_exec_script(go_bin / "httpx", "import sys; sys.exit(0)\n")
    _write_exec_script(venv_bin / "httpx", "import sys; sys.exit(0)\n")

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "venv"))
    monkeypatch.setenv("PATH", f"{venv_bin}{os.pathsep}{go_bin}")

    resolved = resolve_binary("httpx", prefer_go_bin=True)
    assert resolved == str(go_httpx)


@pytest.mark.asyncio
async def test_unapproved_ticket_never_spawns_subprocess(gateway, tmp_path):
    marker = tmp_path / "ran.txt"
    script = _write_exec_script(
        tmp_path / "tool.py",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('pwned')\n",
    )
    adapter = DummyAdapter(script)
    v = gateway.submit(make_request(args={"flag": "ok"}))

    with pytest.raises(ApprovalError, match="awaiting_approval"):
        await adapter.execute(
            gateway, v.ticket.task_hash, "lab01.example.local", {"flag": "ok"}, "low"
        )
    assert not marker.exists()


@pytest.mark.asyncio
async def test_toctou_arg_drift_blocks_execution_and_never_runs(gateway, tmp_path):
    marker = tmp_path / "ran.txt"
    script = _write_exec_script(
        tmp_path / "tool.py",
        f"from pathlib import Path; Path({str(marker)!r}).write_text('pwned')\n",
    )
    adapter = DummyAdapter(script)
    v = gateway.submit(make_request(args={"flag": "ok"}))
    h = v.ticket.task_hash
    gateway.approve(h)

    with pytest.raises(ApprovalBindingError):
        await adapter.execute(
            gateway, h, "lab01.example.local", {"flag": "tampered"}, "low"
        )
    assert not marker.exists()


@pytest.mark.asyncio
async def test_approved_ticket_executes_once_and_seals(gateway, tmp_path):
    script = _write_exec_script(
        tmp_path / "tool.py",
        "import sys; print(f'target={sys.argv[1]} flag={sys.argv[2]}')\n",
    )
    adapter = DummyAdapter(script)
    v = gateway.submit(make_request(args={"flag": "ok"}))
    h = v.ticket.task_hash
    gateway.approve(h)

    res = await adapter.execute(gateway, h, "lab01.example.local", {"flag": "ok"}, "low")
    assert res.exit_code == 0
    assert res.records[0].data["out"] == "target=lab01.example.local flag=ok"

    # Second execution attempt is blocked (single-use ticket)
    with pytest.raises(ApprovalError, match="executed"):
        await adapter.execute(gateway, h, "lab01.example.local", {"flag": "ok"}, "low")


@pytest.mark.asyncio
async def test_shell_metacharacters_are_passed_literally_without_shell(gateway, tmp_path):
    injected = tmp_path / "injected"
    script = _write_exec_script(
        tmp_path / "tool.py",
        "import sys; print(sys.argv[2])\n",
    )
    adapter = DummyAdapter(script)
    evil_flag = f"ok; touch {injected}"
    v = gateway.submit(make_request(args={"flag": evil_flag}))
    h = v.ticket.task_hash
    gateway.approve(h)

    res = await adapter.execute(gateway, h, "lab01.example.local", {"flag": evil_flag}, "low")
    assert not injected.exists()
    assert res.records[0].data["out"] == evil_flag


@pytest.mark.asyncio
async def test_timeout_kills_runaway_subprocess(gateway, tmp_path):
    script = _write_exec_script(
        tmp_path / "hang.py",
        "import time; time.sleep(10)\n",
    )
    adapter = DummyAdapter(script, timeout_s=0.15)
    v = gateway.submit(make_request(args={"flag": "ok"}))
    h = v.ticket.task_hash
    gateway.approve(h)

    with pytest.raises(AdapterExecutionError, match="timed out"):
        await adapter.execute(gateway, h, "lab01.example.local", {"flag": "ok"}, "low")


@pytest.mark.asyncio
async def test_output_cap_truncates_large_stdout(gateway, tmp_path):
    script = _write_exec_script(
        tmp_path / "flood.py",
        "print('A' * 50000)\n",
    )
    adapter = DummyAdapter(script, max_bytes=1024)
    v = gateway.submit(make_request(args={"flag": "ok"}))
    h = v.ticket.task_hash
    gateway.approve(h)

    res = await adapter.execute(gateway, h, "lab01.example.local", {"flag": "ok"}, "low")
    assert res.truncated is True
    assert len(res.records[0].data["out"]) <= 1024


def test_nmap_and_recon_command_compilers(tmp_path):
    fake_nmap = _write_exec_script(tmp_path / "nmap", "")
    nmap = NmapAdapter(nmap_bin=str(fake_nmap))
    argv, stdin = nmap.build_command(
        "192.168.56.14", NmapArgs(ports="22,443", timing_template="T2")
    )
    assert stdin is None
    assert argv == [
        str(fake_nmap),
        "-Pn",
        "-n",
        "-sT",
        "-T2",
        "-oX",
        "-",
        "-p",
        "22,443",
        "192.168.56.14",
    ]

    with pytest.raises(ValidationError):
        NmapArgs(ports="80; rm -rf /")

    fake_dnsx = _write_exec_script(tmp_path / "dnsx", "")
    dnsx = DnsxAdapter(binary=str(fake_dnsx))
    d_argv, d_stdin = dnsx.build_command("lab01.example.local", dnsx.args_schema(type="AAAA"))
    assert d_argv[-1] == "-aaaa"
    assert d_stdin == b"lab01.example.local\n"

    fake_sub = _write_exec_script(tmp_path / "subfinder", "")
    sub = SubfinderAdapter(binary=str(fake_sub))
    s_argv, _ = sub.build_command("lab01.example.local", sub.args_schema())
    assert "-oJ" in s_argv

    fake_httpx = _write_exec_script(tmp_path / "httpx", "")
    hx = HttpxAdapter(binary=str(fake_httpx))
    h_argv, _ = hx.build_command("lab01.example.local", hx.args_schema(ports="80,443"))
    assert "-td" in h_argv and "-p" in h_argv

    fake_nuc = _write_exec_script(tmp_path / "nuclei", "")
    nuc = NucleiAdapter(binary=str(fake_nuc))
    n_argv, _ = nuc.build_command("lab01.example.local", nuc.args_schema())
    assert "-jsonl" in n_argv


@pytest.mark.asyncio
async def test_nmap_adapter_pipes_xml_through_go_nmapnorm():
    sample_xml = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <address addr="192.168.56.14" addrtype="ipv4"/>
    <hostnames><hostname name="lab01.example.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    adapter = NmapAdapter()
    records = await adapter.normalize(sample_xml, "192.168.56.14", NmapArgs())
    assert len(records) == 1
    assert records[0].record_type == "host_ports"
    assert records[0].data["ip"] == "192.168.56.14"
    assert records[0].data["ports"][0]["service"] == "ssh"


@pytest.mark.asyncio
async def test_adapter_validation_error_raises_cleanly(gateway, tmp_path):
    script = _write_exec_script(tmp_path / "tool.py", "")
    adapter = DummyAdapter(script)
    v = gateway.submit(make_request(args={"flag": 12345}))
    h = v.ticket.task_hash
    gateway.approve(h)

    with pytest.raises(AdapterValidationError):
        await adapter.execute(gateway, h, "lab01.example.local", {"flag": 12345}, "low")


@pytest.mark.asyncio
async def test_closed_schemas_reject_unknown_extra_keys(gateway, tmp_path):
    script = _write_exec_script(tmp_path / "nmap", "")
    adapter = NmapAdapter(nmap_bin=str(script))
    v = gateway.submit(make_request(adapter="nmap", args={"ports": "80", "unknown_flag": True}))
    h = v.ticket.task_hash
    gateway.approve(h)

    with pytest.raises(AdapterValidationError):
        await adapter.execute(
            gateway, h, "lab01.example.local", {"ports": "80", "unknown_flag": True}, "medium"
        )


# -- ISSUE-039: nuclei templates must be local relative paths, never URLs ----


def test_nuclei_args_rejects_url_templates():
    """Remote template URLs would let a proposal run attacker-hosted YAML."""
    nuc = NucleiAdapter()
    for bad in [
        "https://attacker.example/evil.yaml",
        "http://attacker.example/evil.yaml",
        "file:///etc/evil.yaml",
        "//attacker.example/evil.yaml",
        "HTTPS://ATTACKER.EXAMPLE/EVIL.YAML",
        "c:\\windows\\evil.yaml",
    ]:
        with pytest.raises(ValidationError):
            nuc.args_schema(templates=[bad])


def test_nuclei_args_rejects_absolute_traversal_and_empty_templates():
    nuc = NucleiAdapter()
    for bad in [
        "/etc/evil.yaml",
        "!/etc/evil.yaml",
        "../escape.yaml",
        "cves/../escape.yaml",
        "",
        "!",
        "a b.yaml",
        "a,b",
    ]:
        with pytest.raises(ValidationError):
            nuc.args_schema(templates=[bad])


def test_nuclei_args_accepts_local_template_paths_and_globs(tmp_path):
    nuc = NucleiAdapter(binary=str(_write_exec_script(tmp_path / "nuclei", "")))
    good = [
        "cves/2023/CVE-2023-1234.yaml",
        "cves/*.yaml",
        "!technologies/",
        "dns/svc-detect",
    ]
    args = nuc.args_schema(templates=good)
    assert args.templates == good
    argv, _ = nuc.build_command("lab01.example.local", args)
    assert argv[argv.index("-t") + 1] == ",".join(good)
