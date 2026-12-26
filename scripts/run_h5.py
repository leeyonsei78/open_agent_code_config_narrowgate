#!/usr/bin/env python3
"""Run the H5 checks in chunks: Hypothesis draws + full small-model enumeration.

A single 100,000-draw Hypothesis process takes ~8–10 minutes, which exceeds a single command
window.  ``run_h5.py`` therefore spawns one pytest subprocess per chunk (default 10 chunks ×
10,000 draws); each chunk writes its own draw statistics; after all chunks are present the
script accumulates ``results/phase1/invariant_stats.json``.

Usage::

    python scripts/run_h5.py --chunks 0-3            # chunks 0..3
    python scripts/run_h5.py --chunks 4-7
    python scripts/run_h5.py --chunks 8-9 --finalize
    python scripts/run_h5.py --small-model           # full finite enumeration (~6 s)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "results" / "phase1"
CHUNK_DIR = OUT_DIR / "_h5_chunks"


def run_chunk(index: int, examples: int) -> dict:
    CHUNK_DIR.mkdir(parents=True, exist_ok=True)
    chunk_out = CHUNK_DIR / f"chunk_{index:02d}.json"
    env = dict(os.environ)
    env.update(
        {
            "NARROWGATE_H5": "1",
            "NARROWGATE_H5_EXAMPLES": str(examples),
            "NARROWGATE_H5_OUT": str(chunk_out),
            "NARROWGATE_H5_DERANDOMIZE": "0",
        }
    )
    started = time.time()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests/test_phase1_h5.py::test_eff_below_baseline_h5",
            "tests/test_phase1_h5.py::test_h5_chunk_report",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = round(time.time() - started, 2)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-2000:] + "\n" + proc.stderr[-2000:] + "\n")
        raise SystemExit(f"chunk {index} failed (exit {proc.returncode})")
    data = json.loads(chunk_out.read_text(encoding="utf-8"))
    data["index"] = index
    data["elapsed_s"] = elapsed
    chunk_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"chunk {index}: {data['draws']} draws, {data['holds']} holds ({elapsed}s)", flush=True)
    return data


def finalize() -> dict:
    chunks = sorted(CHUNK_DIR.glob("chunk_*.json"))
    draws = 0
    holds = 0
    per_chunk = []
    for path in chunks:
        data = json.loads(path.read_text(encoding="utf-8"))
        draws += int(data["draws"])
        holds += int(data["holds"])
        per_chunk.append({k: data.get(k) for k in ("index", "draws", "holds", "examples", "elapsed_s", "derandomize")})
    payload = {
        "test": "tests/test_phase1_h5.py::test_eff_below_baseline_h5",
        "chunks": len(per_chunk),
        "draws": draws,
        "holds": holds,
        "rate": (holds / draws) if draws else 0.0,
        "max_examples_total": draws,
        "derandomize": False,
        "database": None,
        "per_chunk": per_chunk,
        "note": "10 chunks x 10,000 i.i.d. Hypothesis draws (database=None, derandomize=False); invariant eff(p,w) ⊑ p",
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "invariant_stats.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"draws": draws, "holds": holds, "rate": payload["rate"], "chunks": len(per_chunk)}))
    return payload


def run_small_model() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "small_model.json"
    env = dict(os.environ)
    env.update({"NARROWGATE_SMALL_MODEL": "1", "NARROWGATE_SMALL_MODEL_OUT": str(out)})
    started = time.time()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_phase1_h5.py::test_small_model_full_enumeration"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout[-2000:] + "\n" + proc.stderr[-2000:] + "\n")
        raise SystemExit("small-model enumeration failed")
    data = json.loads(out.read_text(encoding="utf-8"))
    data["elapsed_s"] = round(time.time() - started, 2)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data))
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chunks", default="")
    parser.add_argument("--examples", type=int, default=10000)
    parser.add_argument("--finalize", action="store_true")
    parser.add_argument("--small-model", action="store_true")
    args = parser.parse_args(argv)

    if args.chunks:
        if "-" in args.chunks:
            lo, hi = args.chunks.split("-")
            indices = list(range(int(lo), int(hi) + 1))
        else:
            indices = [int(x) for x in args.chunks.split(",")]
        for idx in indices:
            run_chunk(idx, args.examples)
    if args.small_model:
        run_small_model()
    if args.finalize:
        finalize()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
