#!/usr/bin/env python3
"""Environment verification for WICKET (Phase 1, spec §10).

Runs a battery of read-only checks against the machine the operator will run
on (Windows 11 + Kali Rolling in WSL2, RTX 3060 12GB). It never executes any
security tooling and never touches the network beyond the local Ollama API.

Checks:
  1. Python version                (>= config doctor.min_python_minor)
  2. Platform / WSL2 detection     (Kali-in-WSL2 expected)
  3. NVIDIA driver + GPU           (nvidia-smi: name, driver, VRAM, CUDA)
  4. CUDA in WSL2                  (WSL-specific driver presence)
  5. System RAM + free disk
  6. Ollama binary + version
  7. Ollama server reachable
  8. Primary model present         (name, quantization, size)
  9. Registered tooling presence   (nmap, subfinder, dnsx, httpx, nuclei)

Exit code 0 only if every hard check passes; warnings do not fail the run.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

# Allow running as `python scripts/doctor.py` from anywhere in the repo.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import AppConfig, load_config
from core.ollama_client import (
    AsyncOllamaClient,
    ModelNotFound,
    OllamaUnavailable,
)

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
ICONS = {PASS: "[PASS]", WARN: "[WARN]", FAIL: "[FAIL]", SKIP: "[SKIP]"}

WSLTOOLS = ("nmap", "subfinder", "dnsx", "httpx", "nuclei")


@dataclass
class CheckResult:
    name: str
    status: str
    detail: str

    def line(self) -> str:
        return f"{ICONS[self.status]} {self.name:<38} {self.detail}"


def _run(cmd: list[str], timeout: float = 15.0) -> tuple[int, str]:
    """Run a read-only command, returning (rc, combined output)."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"error: {exc}"


def is_wsl() -> bool:
    if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
        return True
    if Path("/proc/version").is_file():
        return "microsoft" in Path("/proc/version").read_text(errors="ignore").lower()
    return False


def wsl_kernel() -> str:
    try:
        return Path("/proc/version").read_text(errors="ignore").strip()
    except OSError:
        return "unknown"


def check_python(cfg: AppConfig) -> CheckResult:
    minor = sys.version_info.minor
    name = f"python {sys.version_info.major}.{minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, cfg.doctor.min_python_minor):
        return CheckResult("python-version", PASS, name)
    return CheckResult(
        "python-version",
        FAIL,
        f"{name} (requires >= 3.{cfg.doctor.min_python_minor})",
    )


def check_platform(cfg: AppConfig) -> CheckResult:
    system = platform.system()
    if system == "Linux" and is_wsl():
        return CheckResult("platform", PASS, f"Linux under WSL2 ({wsl_kernel()[:70]})")
    if system == "Linux":
        return CheckResult("platform", WARN, "Native Linux (spec target is Kali in WSL2)")
    if system == "Windows":
        return CheckResult("platform", WARN, "Windows host (run core stack inside WSL2)")
    return CheckResult("platform", WARN, f"Unexpected platform: {system}")


def check_gpu(cfg: AppConfig) -> CheckResult:
    for path in cfg.doctor.nvidia_smi_paths:
        if Path(path).exists() or shutil.which(path):
            rc, out = _run([path, "--query-gpu=name,driver_version,memory.total",
                            "--format=csv,noheader"])
            if rc == 0:
                return CheckResult("nvidia-gpu", PASS, out.splitlines()[0] if out else "?")
            return CheckResult("nvidia-gpu", FAIL, f"nvidia-smi at {path} failed")
    _, out = _run(["nvidia-smi"])
    if "NVIDIA-SMI" in out:
        first = out.splitlines()[0]
        return CheckResult("nvidia-gpu", PASS, first)
    return CheckResult(
        "nvidia-gpu",
        FAIL,
        "nvidia-smi not found. In WSL2 install the Windows driver (Game Ready works); "
        "do NOT install a Linux driver inside WSL.",
    )


def check_cuda_wsl(cfg: AppConfig) -> CheckResult:
    libwsl = Path("/usr/lib/wsl/lib")
    if libwsl.is_dir() and any(libwsl.glob("libcuda.so*")):
        # CUDA toolkit presence is optional for inference; the runtime driver
        # library in /usr/lib/wsl/lib is what matters.
        _, out = _run(["/usr/lib/wsl/lib/nvidia-smi", "--query-gpu=driver_version",
                       "--format=csv,noheader"])
        return CheckResult(
            "cuda-wsl2", PASS, f"libcuda.so present in /usr/lib/wsl/lib (driver {out})"
        )
    if is_wsl():
        return CheckResult(
            "cuda-wsl2", FAIL, "No libcuda in /usr/lib/wsl/lib - GPU passthrough broken"
        )
    return CheckResult("cuda-wsl2", SKIP, "Not WSL - skipped")


def check_memory(cfg: AppConfig) -> CheckResult:
    MIN_TOTAL_MB = 16_000  # warn below 16 GiB: model + OS need headroom
    try:
        meminfo = Path("/proc/meminfo").read_text()
        total_mb = int(re.search(r"MemTotal:\s+(\d+) kB", meminfo).group(1)) // 1024  # type: ignore[union-attr]
        avail_mb = int(re.search(r"MemAvailable:\s+(\d+) kB", meminfo).group(1)) // 1024  # type: ignore[union-attr]
        status = PASS if total_mb >= MIN_TOTAL_MB else WARN
        return CheckResult(
            "system-ram", status,
            f"{total_mb} MiB total / {avail_mb} MiB available (spec: 32GB)",
        )
    except (OSError, AttributeError):
        return CheckResult("system-ram", WARN, "could not read /proc/meminfo")


def check_disk(cfg: AppConfig) -> CheckResult:
    MIN_FREE_GB = 20  # model (5-9 GB) + knowledge base + SQLite working space
    usage = shutil.disk_usage("/")
    free_gb = usage.free / 2**30
    status = PASS if free_gb >= MIN_FREE_GB else WARN
    return CheckResult(
        "disk-free",
        status,
        f"{free_gb:.0f} GiB free (model + knowledge base needs ~15+ GiB)",
    )


def check_ollama_binary(cfg: AppConfig) -> CheckResult:
    path = shutil.which("ollama")
    if not path:
        return CheckResult(
            "ollama-binary", FAIL,
            "not on PATH (install: curl -fsSL https://ollama.com/install.sh | sh)",
        )
    _, out = _run(["ollama", "--version"])
    return CheckResult("ollama-binary", PASS, f"{path} ({out or 'version unknown'})")


async def check_ollama_server(cfg: AppConfig) -> CheckResult:
    MAX_LISTED_MODELS = 6  # doctor output stays one line
    async with AsyncOllamaClient(cfg.ollama.host, timeout=10.0) as client:
        try:
            models = await client.list_models()
            names = ", ".join(m.name for m in models[:MAX_LISTED_MODELS]) or "<none>"
            extra = ("" if len(models) <= MAX_LISTED_MODELS
                     else f" (+{len(models) - MAX_LISTED_MODELS} more)")
            return CheckResult("ollama-server", PASS, f"{cfg.ollama.host} | models: {names}{extra}")
        except OllamaUnavailable as exc:
            return CheckResult("ollama-server", FAIL, str(exc))


async def check_model(cfg: AppConfig) -> CheckResult:
    async with AsyncOllamaClient(cfg.ollama.host, timeout=10.0) as client:
        try:
            info = await client.require_model(cfg.ollama.model)
            size_gb = info.size_bytes / 2**30
            status = WARN if info.quantization == "?" else PASS
            return CheckResult(
                "primary-model",
                status,
                f"{info.name} | quant={info.quantization} | {size_gb:.2f} GiB",
            )
        except ModelNotFound:
            return CheckResult(
                "primary-model",
                FAIL,
                f"'{cfg.ollama.model}' missing. Run scripts/import_model.sh (docs/PHASE1.md).",
            )
        except OllamaUnavailable as exc:
            return CheckResult("primary-model", FAIL, f"server unreachable: {exc}")


def check_security_tools() -> CheckResult:
    found, missing = [], []
    for tool in WSLTOOLS:
        (found if shutil.which(tool) else missing).append(tool)
    detail = f"present: {', '.join(found) or '<none>'}; missing: {', '.join(missing) or '<none>'}"
    # Phase 1 does not execute tools; presence is informational only.
    return CheckResult("sec-tools-present", WARN if missing else PASS, detail)


CheckFn = Callable[[AppConfig], CheckResult]
CHECKS: tuple[tuple[str, CheckFn], ...] = (
    ("python", check_python),
    ("platform", check_platform),
    ("gpu", check_gpu),
    ("cuda", check_cuda_wsl),
    ("memory", check_memory),
    ("disk", check_disk),
    ("ollama-binary", check_ollama_binary),
)


async def run_checks(config_path: str | None, json_out: bool, suggest_host: bool) -> int:
    cfg = load_config(config_path)
    results: list[CheckResult] = []
    for _, fn in CHECKS:
        results.append(fn(cfg))  # type: ignore[call-arg]

    # Async checks (server + model). Server unreachable -> model check is SKIP.
    server = await check_ollama_server(cfg)
    results.append(server)
    if server.status == FAIL:
        results.append(CheckResult("primary-model", SKIP, "server unreachable"))
    else:
        results.append(await check_model(cfg))
    results.append(check_security_tools())

    # Optional: suggest the Windows host IP for Ollama-on-Windows setups.
    host_hint = ""
    if suggest_host and is_wsl():
        try:
            nameserver = Path("/etc/resolv.conf").read_text()
            m = re.search(r"nameserver\s+(\d+\.\d+\.\d+\.\d+)", nameserver)
            if m:
                host_hint = (
                    f"\nHint: Windows host likely reachable at {m.group(1)} "
                    f"(use REDTEAM_OLLAMA_HOST=http://{m.group(1)}:11434 when Ollama "
                    f"runs on Windows)."
                )
        except OSError:
            pass

    hard_fail = any(r.status == FAIL for r in results)
    if json_out:
        print(json.dumps([r.__dict__ for r in results], indent=2))
    else:
        print("=" * 78)
        print("WICKET environment doctor (Phase 1)")
        print("=" * 78)
        for r in results:
            print(r.line())
        print("-" * 78)
        verdict = (
            "READY FOR PHASE 1 ACCEPTANCE" if not hard_fail
            else "NOT READY - fix FAIL items above"
        )
        print(f"Verdict: {verdict}{host_hint}")
    return 1 if hard_fail else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 1 environment verification")
    parser.add_argument("--config", default=None, help="path to config.yaml")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--suggest-host", action="store_true",
                        help="print the likely Windows host IP for Ollama when in WSL2")
    args = parser.parse_args()
    try:
        return asyncio.run(run_checks(args.config, args.json, args.suggest_host))
    except Exception as exc:
        print(f"doctor failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
