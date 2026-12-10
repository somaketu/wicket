#!/usr/bin/env python3
"""Local inference benchmark (Phase 1, spec §10 Phase 1).

Measures, over N runs against the configured model:
  - time-to-first-token (TTFT)          via streaming
  - output generation rate (tok/s)      from Ollama eval_count/eval_duration
  - prompt evaluation rate (tok/s)
  - VRAM usage during inference         via nvidia-smi (best effort)

Writes a JSON report and checks results against the acceptance thresholds in
config.yaml. Deterministic, no network beyond the local Ollama endpoint.

Exit codes: 0 = all thresholds met, 1 = thresholds missed, 2 = setup error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import AppConfig, load_config
from core.model_interface import ModelInterface
from core.ollama_client import AsyncOllamaClient, ModelNotFound, OllamaError


@dataclass
class RunSample:
    run: int
    ttft_s: float
    output_tokens: int
    output_tok_per_s: float
    prompt_tokens: int
    prompt_tok_per_s: float
    total_s: float
    vram_used_mb: float | None = None


@dataclass
class BenchmarkReport:
    model: str
    host: str
    runs: int
    samples: list[RunSample] = field(default_factory=list)
    ttft_s_median: float = 0.0
    output_tok_per_s_median: float = 0.0
    prompt_tok_per_s_median: float = 0.0
    peak_vram_mb: float | None = None
    thresholds_met: bool = False
    notes: list[str] = field(default_factory=list)


def nvidia_smi_vram() -> float | None:
    """Return currently used VRAM (MiB) for GPU 0, or None if unavailable."""
    for path in ("/usr/lib/wsl/lib/nvidia-smi", "/usr/bin/nvidia-smi"):
        if Path(path).exists() or shutil.which(path):
            try:
                proc = subprocess.run(
                    [path, "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                    capture_output=True, text=True, timeout=10,
                )
                if proc.returncode == 0:
                    return float(proc.stdout.strip().splitlines()[0])
            except (OSError, subprocess.TimeoutExpired, ValueError):
                return None
    return None


async def one_run(iface: ModelInterface, client: AsyncOllamaClient, cfg: AppConfig,
                  run_idx: int) -> RunSample:
    """Single timed benchmark run (streaming to capture TTFT)."""
    prompt = cfg.benchmark.prompt
    opts = iface.default_options(num_predict=cfg.benchmark.max_tokens)

    ttft: float | None = None  # first content chunk sets it
    wall_start = time.perf_counter()
    async for ev in client.generate_stream(cfg.ollama.model, prompt, options=opts):
        if not ev.done and ttft is None:
            ttft = time.perf_counter() - wall_start
        if ev.done and ev.stats is not None:
            stats = ev.stats
    total_s = time.perf_counter() - wall_start

    vram = nvidia_smi_vram()
    sample = RunSample(
        run=run_idx,
        ttft_s=round(ttft if ttft is not None else total_s, 3),
        output_tokens=stats.eval_count,
        output_tok_per_s=round(stats.output_tokens_per_s, 2),
        prompt_tokens=stats.prompt_eval_count,
        prompt_tok_per_s=round(stats.prompt_tokens_per_s, 1),
        total_s=round(total_s, 2),
        vram_used_mb=vram,
    )
    return sample


def median(values: list[float]) -> float:
    return round(statistics.median(values), 3) if values else 0.0


async def run_benchmark(
    config_path: str | None, out_path: str | None
) -> tuple[int, BenchmarkReport]:
    cfg = load_config(config_path)
    report = BenchmarkReport(model=cfg.ollama.model, host=cfg.ollama.host,
                             runs=cfg.benchmark.runs)

    async with AsyncOllamaClient(
        cfg.ollama.host, timeout=cfg.ollama.request_timeout_s,
        keep_alive=cfg.ollama.keep_alive,
    ) as client:
        iface = ModelInterface(client, cfg.ollama)

        # Verify model first; benchmarking a missing model is a setup error.
        verified = await iface.verify_model()
        print(f"[bench] model verified: {verified.summary()}")
        if verified.context_length and cfg.ollama.num_ctx > verified.context_length:
            report.notes.append(
                f"num_ctx {cfg.ollama.num_ctx} exceeds model context {verified.context_length}"
            )

        # Warm-up run (model load + KV cache init are excluded from medians).
        print("[bench] warm-up run ...")
        await one_run(iface, client, cfg, 0)

        for i in range(1, cfg.benchmark.runs + 1):
            print(f"[bench] run {i}/{cfg.benchmark.runs} ...")
            report.samples.append(await one_run(iface, client, cfg, i))

    report.ttft_s_median = median([s.ttft_s for s in report.samples])
    report.output_tok_per_s_median = median([s.output_tok_per_s for s in report.samples])
    report.prompt_tok_per_s_median = median([s.prompt_tok_per_s for s in report.samples])
    vrams = [s.vram_used_mb for s in report.samples if s.vram_used_mb is not None]
    report.peak_vram_mb = max(vrams) if vrams else None

    th = cfg.benchmark.thresholds
    checks = {
        f"output_tok_per_s >= {th.min_output_tokens_per_s}":
            report.output_tok_per_s_median >= th.min_output_tokens_per_s,
        f"ttft_s <= {th.max_ttft_s}": report.ttft_s_median <= th.max_ttft_s,
    }
    if report.peak_vram_mb is not None:
        checks[f"peak_vram <= {th.max_vram_mb} MB"] = report.peak_vram_mb <= th.max_vram_mb
    else:
        report.notes.append("VRAM sampling unavailable (no nvidia-smi) - VRAM gate skipped")
    report.thresholds_met = all(checks.values())

    if out_path:
        Path(out_path).write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    print("\n" + "=" * 66)
    print(f"Benchmark results: {report.model}  ({report.runs} measured runs)")
    print("=" * 66)
    for s in report.samples:
        vram = f"{s.vram_used_mb:.0f} MB" if s.vram_used_mb is not None else "n/a"
        print(
            f"  run {s.run}: ttft={s.ttft_s:>6.2f}s  gen={s.output_tok_per_s:>7.2f} tok/s"
            f"  prompt={s.prompt_tok_per_s:>7.1f} tok/s  out={s.output_tokens:>4d} tok  vram={vram}"
        )
    print("-" * 66)
    print(f"  median TTFT            : {report.ttft_s_median:.2f} s")
    print(f"  median generation rate : {report.output_tok_per_s_median:.2f} tok/s")
    print(f"  median prompt eval rate: {report.prompt_tok_per_s_median:.1f} tok/s")
    if report.peak_vram_mb is not None:
        print(f"  peak VRAM during runs  : {report.peak_vram_mb:.0f} MB")
    print("-" * 66)
    for desc, ok in checks.items():
        print(f"  {'PASS' if ok else 'MISS'} {desc}")
    for n in report.notes:
        print(f"  note: {n}")
    print(f"\nVerdict: {'ACCEPTANCE MET' if report.thresholds_met else 'THRESHOLDS MISSED'}")
    return (0 if report.thresholds_met else 1), report


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 1 local inference benchmark")
    parser.add_argument("--config", default=None, help="path to config.yaml")
    parser.add_argument("--out", default=None,
                        help="write JSON report (default: logs/benchmark_report.json)")
    args = parser.parse_args()
    out = args.out or str(Path(__file__).resolve().parent.parent / "logs" / "benchmark_report.json")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    try:
        code, _ = asyncio.run(run_benchmark(args.config, out))
        print(f"\nJSON report written to {out}")
        return code
    except (ModelNotFound, OllamaError) as exc:
        print(f"benchmark setup error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
