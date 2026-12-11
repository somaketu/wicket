"""Nmap adapter bridging XML stdout into the Go `nmapnorm` normalizer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from core.config import PROJECT_ROOT
from integrations.base import (
    AdapterBinaryNotFound,
    AdapterExecutionError,
    BaseAdapter,
    resolve_binary,
    run_bounded_subprocess,
)
from integrations.schemas import NormalizedRecord

DEFAULT_NMAPNORM_PATH = PROJECT_ROOT / "go" / "wicket-normalize" / "nmapnorm"


class NmapArgs(BaseModel):
    """Closed schema for Nmap invocations (no arbitrary flag injection)."""

    model_config = ConfigDict(extra="forbid")

    ports: str | None = Field(
        default=None,
        pattern=r"^[0-9,\-]+$",
        description="Comma/range port list, e.g. '22,80,443' or '1-1024'",
    )
    top_ports: int | None = Field(default=None, ge=1, le=1000)
    scan_type: Literal["connect", "syn"] = "connect"
    timing_template: Literal["T1", "T2", "T3"] = "T3"


class NmapAdapter(BaseAdapter):
    name = "nmap"
    args_schema = NmapArgs
    timeout_s = 180.0

    def __init__(
        self,
        nmap_bin: str = "nmap",
        nmapnorm_bin: str | Path = DEFAULT_NMAPNORM_PATH,
    ) -> None:
        self._nmap_bin = nmap_bin
        self._nmapnorm_bin = Path(nmapnorm_bin)

    def build_command(
        self, target: str, args: NmapArgs
    ) -> tuple[list[str], bytes | None]:
        binary = resolve_binary(self._nmap_bin, prefer_go_bin=False)
        scan_flag = "-sT" if args.scan_type == "connect" else "-sS"
        argv = [binary, "-Pn", "-n", scan_flag, f"-{args.timing_template}", "-oX", "-"]
        if args.ports:
            argv.extend(["-p", args.ports])
        elif args.top_ports is not None:
            argv.extend(["--top-ports", str(args.top_ports)])
        argv.append(target)
        return argv, None

    async def normalize(
        self, raw_stdout: bytes, target: str, args: NmapArgs
    ) -> list[NormalizedRecord]:
        if not raw_stdout.strip():
            return []
        if not self._nmapnorm_bin.is_file():
            raise AdapterBinaryNotFound(
                f"Go normalizer binary not found at {self._nmapnorm_bin}; "
                "build it with `go build -o nmapnorm ./cmd/nmapnorm`"
            )
        rc, norm_out, norm_err, _ = await run_bounded_subprocess(
            [str(self._nmapnorm_bin)],
            stdin_bytes=raw_stdout,
            timeout_s=15.0,
        )
        if rc != 0:
            raise AdapterExecutionError(
                f"nmapnorm failed (exit {rc}): {norm_err.decode('utf-8', errors='replace').strip()}"
            )
        try:
            host_records = json.loads(norm_out.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise AdapterExecutionError(f"nmapnorm emitted invalid JSON: {exc}") from exc

        return [
            NormalizedRecord(
                adapter=self.name,
                target=rec.get("hostname") or rec.get("ip") or target,
                record_type="host_ports",
                data=rec,
            )
            for rec in host_records
        ]
