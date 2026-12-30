"""Benchmark prebuilt mux_bench examples on the same generated BDMV input."""

import argparse
import hashlib
import statistics
import subprocess
import tempfile
from pathlib import Path


def benchmark(programs, runs, directory):
    subprocess.run([programs[0], "generate"], cwd=directory, check=True)
    clip = directory / "STREAM" / "00001.m2ts"
    output = directory / "result.mkv"
    size = clip.stat().st_size
    print(f"{size} input bytes")
    expected = None
    timings = {program: [] for program in programs}
    for i in range(runs + 1):
        for program in programs if i % 2 else reversed(programs):
            line = subprocess.check_output([program], cwd=directory, text=True)
            mux, total = map(int, line.split())
            with output.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if expected is None:
                expected = digest
                print(f"{output.stat().st_size} output bytes, SHA-256 {expected}")
            elif expected != digest:
                raise ValueError(f"Output changed in {program}, iteration {i}: {digest}")
            output.unlink()
            if i:
                timings[program].append((mux, total - mux, total))
    for program, samples in timings.items():
        mux, verify, total = map(statistics.median, zip(*samples))
        print(program)
        print("Total times (ns)", *(sample[2] for sample in samples))
        throughput = size * 1e9 / (1024**2 * total)
        print(f"Median mux {mux/1e6:.6f} ms, verify {verify/1e6:.6f} ms, "
              f"overall {total/1e6:.6f} ms, {throughput:.3f} MiB/s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--runs", type=int, default=9)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        benchmark([p.resolve(strict=True) for p in args.binaries], args.runs, Path(tmp))
