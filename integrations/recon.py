"""Typed adapters for ProjectDiscovery tools (subfinder, dnsx, httpx, nuclei) and URO."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from integrations.base import BaseAdapter, resolve_binary
from integrations.schemas import NormalizedRecord


def _parse_jsonl(
    raw_stdout: bytes, adapter: str, target: str, record_type: str
) -> list[NormalizedRecord]:
    records: list[NormalizedRecord] = []
    for raw_line in raw_stdout.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            obj = {"raw": line}
        if not isinstance(obj, dict):
            obj = {"value": obj}
        rec_target = str(obj.get("host") or obj.get("input") or obj.get("url") or target)
        records.append(
            NormalizedRecord(
                adapter=adapter,
                target=rec_target,
                record_type=record_type,
                data=obj,
            )
        )
    return records


# -- Subfinder -------------------------------------------------------------


class SubfinderArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    all_sources: bool = False
    threads: int = Field(default=10, ge=1, le=50)


class SubfinderAdapter(BaseAdapter):
    name = "subfinder"
    args_schema = SubfinderArgs
    timeout_s = 120.0

    def __init__(self, binary: str = "subfinder") -> None:
        self._binary = binary

    def build_command(
        self, target: str, args: SubfinderArgs
    ) -> tuple[list[str], bytes | None]:
        exe = resolve_binary(self._binary, prefer_go_bin=True)
        argv = [exe, "-d", target, "-oJ", "-silent", "-t", str(args.threads)]
        if args.all_sources:
            argv.append("-all")
        return argv, None

    async def normalize(
        self, raw_stdout: bytes, target: str, args: SubfinderArgs
    ) -> list[NormalizedRecord]:
        return _parse_jsonl(raw_stdout, self.name, target, "subdomain")


# -- Dnsx ------------------------------------------------------------------


class DnsxArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["A", "AAAA", "CNAME", "MX", "TXT", "NS"] = "A"
    threads: int = Field(default=25, ge=1, le=100)
    resolver: str | None = None

    @field_validator("resolver")
    @classmethod
    def _validate_resolver_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        ipaddress.ip_address(value)
        return value


class DnsxAdapter(BaseAdapter):
    name = "dnsx"
    args_schema = DnsxArgs
    timeout_s = 60.0

    def __init__(self, binary: str = "dnsx") -> None:
        self._binary = binary

    def build_command(
        self, target: str, args: DnsxArgs
    ) -> tuple[list[str], bytes | None]:
        exe = resolve_binary(self._binary, prefer_go_bin=True)
        flag = f"-{args.type.lower()}"
        argv = [exe, "-j", "-silent", "-t", str(args.threads), flag]
        if args.resolver:
            argv.extend(["-r", args.resolver])
        return argv, f"{target}\n".encode()

    async def normalize(
        self, raw_stdout: bytes, target: str, args: DnsxArgs
    ) -> list[NormalizedRecord]:
        return _parse_jsonl(raw_stdout, self.name, target, "dns")


# -- Httpx -----------------------------------------------------------------


class HttpxArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ports: str | None = Field(default=None, pattern=r"^[0-9,]+$")
    tech_detect: bool = True
    follow_redirects: bool = False


class HttpxAdapter(BaseAdapter):
    name = "httpx"
    args_schema = HttpxArgs
    timeout_s = 90.0

    def __init__(self, binary: str = "httpx") -> None:
        self._binary = binary

    def build_command(
        self, target: str, args: HttpxArgs
    ) -> tuple[list[str], bytes | None]:
        # Resolves ~/go/bin/httpx ahead of .venv/bin/httpx (ISSUE-019)
        exe = resolve_binary(self._binary, prefer_go_bin=True)
        argv = [exe, "-u", target, "-j", "-silent"]
        if args.ports:
            argv.extend(["-p", args.ports])
        if args.tech_detect:
            argv.append("-td")
        if args.follow_redirects:
            argv.append("-fr")
        return argv, None

    async def normalize(
        self, raw_stdout: bytes, target: str, args: HttpxArgs
    ) -> list[NormalizedRecord]:
        return _parse_jsonl(raw_stdout, self.name, target, "http_service")


# -- Nuclei ----------------------------------------------------------------

# Allow-list for nuclei template references (ISSUE-039): relative local paths
# and globs only. The charset deliberately excludes ':' (kills every URL
# scheme), '~', whitespace, quotes, commas and backslashes. Commas matter
# because build_command() joins the list into one '-t a,b,c' argv element, so
# a comma inside a value would silently split one approved template into two
# unapproved ones.
_NUCLEI_TEMPLATE_RE = re.compile(r"^[A-Za-z0-9_\-./\[\]!*]+$")


class NucleiArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    templates: list[str] = Field(default_factory=list)
    severity: list[Literal["info", "low", "medium", "high", "critical"]] = Field(
        default_factory=lambda: ["medium", "high", "critical"]
    )
    rate_limit: int = Field(default=50, ge=1, le=150)

    @field_validator("templates")
    @classmethod
    def _templates_local_paths_only(cls, value: list[str]) -> list[str]:
        """Reject remote/URL template references before the gateway ever sees them.

        nuclei's -t accepts https:// URLs, which lets a proposal fetch and run
        attacker-hosted template YAML (an indirect-prompt-injection path). This
        allow-list makes URL templates structurally impossible instead of
        relying on the operator reading the args string.
        """
        for tpl in value:
            if not tpl or not _NUCLEI_TEMPLATE_RE.fullmatch(tpl):
                raise ValueError(
                    f"template {tpl!r} is not a local template path: only "
                    "relative paths of [A-Za-z0-9_-./[]!*] are allowed; "
                    "remote (http/https/file) templates are forbidden"
                )
            bare = tpl.lstrip("!")
            if not bare or bare.startswith("/"):
                raise ValueError(
                    f"template {tpl!r} must be a relative path, not absolute"
                )
            if ".." in bare.split("/"):
                raise ValueError(
                    f"template {tpl!r} must not traverse directories ('..')"
                )
        return value


class NucleiAdapter(BaseAdapter):
    name = "nuclei"
    args_schema = NucleiArgs
    timeout_s = 300.0

    def __init__(self, binary: str = "nuclei") -> None:
        self._binary = binary

    def build_command(
        self, target: str, args: NucleiArgs
    ) -> tuple[list[str], bytes | None]:
        exe = resolve_binary(self._binary, prefer_go_bin=True)
        argv = [
            exe,
            "-u",
            target,
            "-jsonl",
            "-silent",
            "-rl",
            str(args.rate_limit),
            "-severity",
            ",".join(args.severity),
        ]
        if args.templates:
            argv.extend(["-t", ",".join(args.templates)])
        return argv, None

    async def normalize(
        self, raw_stdout: bytes, target: str, args: NucleiArgs
    ) -> list[NormalizedRecord]:
        return _parse_jsonl(raw_stdout, self.name, target, "finding")


# -- URO -------------------------------------------------------------------


class UroArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    urls: list[str] = Field(default_factory=list)
    whitelist: list[str] = Field(default_factory=list)
    blacklist: list[str] = Field(default_factory=list)


class UroAdapter(BaseAdapter):
    name = "uro"
    args_schema = UroArgs
    timeout_s = 30.0

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary or os.environ.get("URO_BIN", "uro")

    def build_command(
        self, target: str, args: UroArgs
    ) -> tuple[list[str], bytes | None]:
        exe = resolve_binary(self._binary, prefer_go_bin=False)
        argv = [exe]
        if args.whitelist:
            argv.extend(["-w", *args.whitelist])
        if args.blacklist:
            argv.extend(["-b", *args.blacklist])
        payload_urls = args.urls or [target]
        stdin_data = ("\n".join(payload_urls) + "\n").encode()
        return argv, stdin_data

    async def normalize(
        self, raw_stdout: bytes, target: str, args: UroArgs
    ) -> list[NormalizedRecord]:
        records: list[NormalizedRecord] = []
        for line in raw_stdout.decode("utf-8", errors="replace").splitlines():
            url = line.strip()
            if url:
                records.append(
                    NormalizedRecord(
                        adapter=self.name,
                        target=target,
                        record_type="url",
                        data={"url": url},
                    )
                )
        return records
