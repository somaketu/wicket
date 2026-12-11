"""Sandboxed base adapter enforcing Door 2 verification and subprocess bounds."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import shutil
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from integrations.schemas import ExecutionResult, NormalizedRecord
from security.gateway import ApprovalGateway

DEFAULT_TIMEOUT_S = 120.0
DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024  # 512 KiB per stream
EXCERPT_LIMIT = 4096


class AdapterError(Exception):
    """Base error for tool adapter failures."""


class AdapterBinaryNotFound(AdapterError):
    """Required tool binary is not installed or not executable."""


class AdapterValidationError(AdapterError):
    """Adapter arguments failed strict Pydantic validation."""


class AdapterExecutionError(AdapterError):
    """Subprocess timed out or normalizer failed."""


def resolve_binary(name: str, *, prefer_go_bin: bool = True) -> str:
    """Resolve a tool executable safely without virtualenv CLI collisions.

    Python's `.venv/bin/httpx` shadows ProjectDiscovery's `~/go/bin/httpx` when
    the virtualenv is active (see docs/ISSUES.md ISSUE-019). When
    `prefer_go_bin=True`, `~/go/bin` and system paths are searched first.
    """
    explicit = Path(name)
    if explicit.is_file() and os.access(explicit, os.X_OK):
        return str(explicit)

    if prefer_go_bin:
        go_candidate = Path.home() / "go" / "bin" / name
        if go_candidate.is_file() and os.access(go_candidate, os.X_OK):
            return str(go_candidate)

        venv_bin = str(Path(os.environ.get("VIRTUAL_ENV", "")) / "bin")
        filtered_dirs = [
            d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != venv_bin
        ]
        found = shutil.which(name, path=os.pathsep.join(filtered_dirs))
        if found:
            return found

    found = shutil.which(name)
    if found:
        return found
    raise AdapterBinaryNotFound(f"required binary {name!r} not found on PATH")


async def run_bounded_subprocess(
    argv: list[str],
    *,
    stdin_bytes: bytes | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[int, bytes, bytes, bool]:
    """Execute `argv` with `shell=False`, hard timeout, and output byte cap.

    Returns `(exit_code, stdout_bytes, stderr_bytes, truncated)`.
    """
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    truncated = False

    async def _read_capped(stream: asyncio.StreamReader | None) -> bytes:
        nonlocal truncated
        if stream is None:
            return b""
        buf = bytearray()
        while True:
            chunk = await stream.read(8192)
            if not chunk:
                break
            remaining = max_output_bytes - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
            if len(chunk) > remaining:
                truncated = True
        return bytes(buf)

    async def _communicate() -> tuple[int, bytes, bytes]:
        if stdin_bytes is not None and proc.stdin is not None:
            proc.stdin.write(stdin_bytes)
            await proc.stdin.drain()
            proc.stdin.close()
        out_task = asyncio.create_task(_read_capped(proc.stdout))
        err_task = asyncio.create_task(_read_capped(proc.stderr))
        stdout_data, stderr_data = await asyncio.gather(out_task, err_task)
        rc = await proc.wait()
        return rc, stdout_data, stderr_data

    try:
        rc, stdout_data, stderr_data = await asyncio.wait_for(
            _communicate(), timeout=timeout_s
        )
    except TimeoutError as exc:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        raise AdapterExecutionError(
            f"command {argv[0]!r} timed out after {timeout_s:.1f}s"
        ) from exc

    return rc, stdout_data, stderr_data, truncated


class BaseAdapter(ABC):
    """Abstract sandboxed adapter. Subclasses only compile argv and normalize."""

    name: str
    args_schema: type[BaseModel]
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    @abstractmethod
    def build_command(
        self, target: str, args: BaseModel
    ) -> tuple[list[str], bytes | None]:
        """Compile validated args into `(argv, optional_stdin_bytes)`."""

    @abstractmethod
    async def normalize(
        self, raw_stdout: bytes, target: str, args: BaseModel
    ) -> list[NormalizedRecord]:
        """Parse raw stdout bytes into structured `NormalizedRecord` items."""

    async def execute(
        self,
        gateway: ApprovalGateway,
        task_hash: str,
        target: str,
        args: dict[str, Any],
        risk: str,
    ) -> ExecutionResult:
        """Verify Door 2 approval, run bounded subprocess, normalize, and seal."""
        # 1. Door 2 cryptographic binding check (raises before touching processes)
        gateway.verify_for_execution(
            task_hash,
            adapter=self.name,
            target=target,
            args=args,
            risk=risk,
        )

        # 2. Strict typed argument validation
        try:
            validated = self.args_schema.model_validate(args)
        except ValidationError as exc:
            raise AdapterValidationError(
                f"invalid arguments for {self.name}: {exc}"
            ) from exc

        # 3. Deterministic argv compilation (shell=False)
        argv, stdin_bytes = self.build_command(target, validated)

        # 4. Bounded execution
        t0 = time.monotonic()
        rc, raw_out, raw_err, truncated = await run_bounded_subprocess(
            argv,
            stdin_bytes=stdin_bytes,
            timeout_s=self.timeout_s,
            max_output_bytes=self.max_output_bytes,
        )
        duration = round(time.monotonic() - t0, 4)

        # 5. Structured normalization
        records = await self.normalize(raw_out, target, validated)

        # 6. Seal single-use ticket in audit chain
        gateway.mark_executed(task_hash)

        return ExecutionResult(
            task_hash=task_hash,
            adapter=self.name,
            target=target,
            argv=argv,
            exit_code=rc,
            duration_s=duration,
            raw_sha256=hashlib.sha256(raw_out).hexdigest(),
            truncated=truncated,
            records=records,
            raw_excerpt=raw_out[:EXCERPT_LIMIT].decode("utf-8", errors="replace"),
            stderr_excerpt=raw_err[:EXCERPT_LIMIT].decode("utf-8", errors="replace"),
        )
