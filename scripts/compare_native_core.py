"""Local M7R0 comparison. Supply trusted release builds of mosaic-msc7-lab."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import secrets
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

MIB = 1024 * 1024


def workloads(root: Path) -> dict[str, bytes]:
    generator = Path(__file__).resolve().parents[1] / "src/mosaic_archive/corpus.py"
    subprocess.run([sys.executable, str(generator), str(root)], check=True, stdout=subprocess.PIPE)
    paths = sorted(p for p in root.rglob("*") if p.is_file())
    rng = random.Random(20261216)
    noise = rng.randbytes(8 * MIB)
    samples = bytearray(rng.randbytes(4 * MIB))
    for i in range(4, len(samples)):
        samples[i] = (samples[i - 4] + (samples[i] & 7) - 3) & 255
    return {
        "corpus_v2_sorted_payloads": b"".join(p.read_bytes() for p in paths),
        "random": noise,
        "repeated_random": noise[:MIB] * 12,
        "four_channel_walk": bytes(samples),
        "integer_ramp": b"".join(i.to_bytes(4, "little") for i in range(MIB)),
    }


def invoke(binary: Path, *args: object) -> str:
    result = subprocess.run(
        [str(binary), *map(str, args)], check=True, stderr=subprocess.PIPE, text=True, timeout=120
    )
    return result.stderr


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): (
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "directory"
        )
        for p in root.rglob("*")
    }


def compare_tree(directory: Path, source: Path, binaries: list[Path]) -> dict[str, int]:
    # Only the public generated corpus is archived. Do not record the random password.
    variable = "MOSAIC_BENCHMARK_PASSWORD"
    env = {**os.environ, variable: secrets.token_hex(32)}
    expected = tree_hashes(source)
    sizes = {}
    for i, label in enumerate(("baseline", "candidate")):
        archive = directory / f"{source.name}-{label}.m7a"
        destination = directory / f"{source.name}-{label}"
        commands: list[tuple[Path, str, list[str | Path]]] = [
            (binaries[i], "encode-tree-auth", ["--kdf-log-n", "14", source, archive]),
            (binaries[1 - i], "decode-tree-auth", [archive, destination]),
        ]
        for binary, command, args in commands:
            subprocess.run(
                [binary, command, "--password-env", variable, *args],
                check=True,
                env=env,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        if tree_hashes(destination) != expected:
            raise ValueError(f"cross-revision tree mismatch for {source.name}")
        sizes[label] = archive.stat().st_size
    return sizes


def measure(binary: Path, source: Path, threads: int, expected: int) -> list[float]:
    lines = invoke(binary, "benchmark", "--threads", threads, source).splitlines()
    rows = [dict(item.split("=") for item in line.split()[1:]) for line in lines]
    if len(rows) != 2 or int(rows[0]["output"]) != expected or int(rows[1]["input"]) != expected:
        raise ValueError("unexpected archive length in timed run")
    return [float(row["seconds"]) for row in rows]


def compare(
    directory: Path, data: bytes, binaries: list[Path], threads: int, runs: int
) -> dict[str, dict[str, object]]:
    source = directory / "source.bin"
    source.write_bytes(data)
    archives = []
    for i, encoder in enumerate(binaries):
        archive = directory / f"{i}-{threads}.m7r"
        invoke(encoder, "encode", "--threads", threads, source, archive)
        if threads != 1 and archive.read_bytes() != (directory / f"{i}-1.m7r").read_bytes():
            raise ValueError("worker count changed the encoded stream")
        restored = directory / f"restored-{i}-{threads}.bin"
        invoke(binaries[1 - i], "decode", archive, restored)
        if restored.read_bytes() != data:
            raise ValueError("cross-revision decode mismatch")
        archives.append(archive.read_bytes())
    sizes = list(map(len, archives))
    if sizes[1] > sizes[0]:
        raise ValueError(f"archive grew from {sizes[0]} to {sizes[1]} bytes")
    samples: list[list[list[float]]] = [[], []]
    for run in range(runs):
        for i in (run % 2, 1 - run % 2):
            samples[i].append(measure(binaries[i], source, threads, sizes[i]))
    return {
        label: {
            "bytes": sizes[i],
            "sha256": hashlib.sha256(archives[i]).hexdigest(),
            "seconds_encode_decode": samples[i],
            "median_mib_s_encode_decode": [
                round(len(data) / MIB / statistics.median(column), 3)
                for column in zip(*samples[i], strict=True)
            ],
        }
        for i, label in enumerate(("baseline", "candidate"))
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("at least one timing run is required")
    binaries = [args.baseline.resolve(strict=True), args.candidate.resolve(strict=True)]
    cases: dict[str, object] = {}
    report: dict[str, object] = {
        "scope": "M7R0 in-memory timings and separate authenticated M7T0 archive sizes (log_n=14).",
        "checks": "Cross-revision restores both ways. Identical 1/8-worker bytes for M7R0 only.",
        "host": [platform.system(), platform.architecture()[0], os.cpu_count()],
        "python": platform.python_version(),
        "executables_sha256": [hashlib.sha256(p.read_bytes()).hexdigest() for p in binaries],
        "cases": cases,
    }
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        corpus = directory / "corpus"
        inputs = workloads(corpus)
        trees = [corpus, *sorted(p for p in corpus.iterdir() if p.is_dir())]
        report["tree_archive_bytes"] = {
            tree.name: compare_tree(directory, tree, binaries) for tree in trees
        }
        print(report["tree_archive_bytes"], flush=True)
        for name, data in inputs.items():
            case_dir = directory / name
            case_dir.mkdir()
            case: dict[str, object] = {
                "input_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            cases[name] = case
            for threads in (1, 8):
                result = compare(case_dir, data, binaries, threads, args.runs)
                case[f"threads_{threads}"] = result
                print(
                    name,
                    threads,
                    *[(row["bytes"], row["median_mib_s_encode_decode"]) for row in result.values()],
                    flush=True,
                )
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
