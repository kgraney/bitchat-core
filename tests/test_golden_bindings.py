#!/usr/bin/env python3
"""
Golden-snapshot test for UniFFI-generated Swift and Kotlin bindings.

Generated files under `bindings/` are produced on the fly by
`scripts/generate-bindings.sh` and excluded from git via `.gitignore`.
Checked-in golden snapshots live under `tests/golden_bindings/` so every FFI
surface change is intentional, reviewable, and caught automatically in CI.

Usage:
    python3 tests/test_golden_bindings.py              # generate + verify exact match
    python3 tests/test_golden_bindings.py --no-generate # verify existing bindings/ only
    python3 tests/test_golden_bindings.py --update      # regenerate + update golden copies
"""

import argparse
import difflib
import hashlib
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOLDEN_ROOT = ROOT / "tests" / "golden_bindings"
GENERATE_SCRIPT = ROOT / "scripts" / "generate-bindings.sh"

# (generated path under bindings/, checked-in golden path under tests/golden_bindings/)
BINDING_PAIRS = [
    (
        ROOT / "bindings" / "android" / "src" / "main" / "kotlin" / "com" / "bitchat" / "core" / "bitchat_core.kt",
        GOLDEN_ROOT / "android" / "bitchat_core.kt",
    ),
    (
        ROOT / "bindings" / "swift" / "Sources" / "BitChatCore" / "BitChatCore.swift",
        GOLDEN_ROOT / "swift" / "BitChatCore.swift",
    ),
    (
        ROOT / "bindings" / "swift" / "Headers" / "BitChatCoreFFI.h",
        GOLDEN_ROOT / "swift" / "BitChatCoreFFI.h",
    ),
    (
        ROOT / "bindings" / "swift" / "Headers" / "module.modulemap",
        GOLDEN_ROOT / "swift" / "module.modulemap",
    ),
]


def rel(path: pathlib.Path) -> str:
    return path.relative_to(ROOT).as_posix()


def sha256_prefix(data: bytes, length: int = 12) -> str:
    return hashlib.sha256(data).hexdigest()[:length]


def run_generator() -> None:
    subprocess.run([str(GENERATE_SCRIPT)], cwd=ROOT, check=True)


def update_goldens() -> int:
    updated = 0
    unchanged = 0
    for generated, golden in BINDING_PAIRS:
        if not generated.is_file():
            print(f"ERROR: expected generated binding not found: {rel(generated)}", file=sys.stderr)
            return 1
        gen_bytes = generated.read_bytes()
        golden.parent.mkdir(parents=True, exist_ok=True)
        if golden.is_file() and golden.read_bytes() == gen_bytes:
            unchanged += 1
            print(f"  UNCHANGED {rel(golden)} ({len(gen_bytes)} bytes, sha256:{sha256_prefix(gen_bytes)})")
        else:
            shutil.copyfile(generated, golden)
            updated += 1
            print(f"  UPDATED   {rel(golden)} ({len(gen_bytes)} bytes, sha256:{sha256_prefix(gen_bytes)})")
    print(f"OK: golden bindings updated ({updated} changed, {unchanged} unchanged).")
    return 0


def verify_goldens(max_diff_lines: int) -> int:
    failures: list[str] = []

    # Guard against stale/untracked extra files lingering in tests/golden_bindings/
    expected_goldens = {golden.resolve() for _, golden in BINDING_PAIRS}
    if GOLDEN_ROOT.is_dir():
        actual_goldens = {p.resolve() for p in GOLDEN_ROOT.rglob("*") if p.is_file()}
        unexpected = sorted(actual_goldens - expected_goldens)
        for extra in unexpected:
            msg = f"Unexpected file in golden directory (not in BINDING_PAIRS): {rel(extra)}"
            print(f"FAIL: {msg}", file=sys.stderr)
            failures.append(msg)

    for generated, golden in BINDING_PAIRS:
        if not generated.is_file():
            msg = f"Missing generated file: {rel(generated)}"
            print(f"FAIL: {msg}", file=sys.stderr)
            failures.append(msg)
            continue
        if not golden.is_file():
            msg = f"Missing golden snapshot: {rel(golden)}"
            print(f"FAIL: {msg}", file=sys.stderr)
            failures.append(msg)
            continue

        gen_bytes = generated.read_bytes()
        golden_bytes = golden.read_bytes()

        if gen_bytes == golden_bytes:
            print(f"  MATCH {rel(generated)} == {rel(golden)} ({len(gen_bytes)} bytes, sha256:{sha256_prefix(gen_bytes)})")
            continue

        failures.append(f"{rel(generated)} != {rel(golden)}")
        print(f"FAIL: generated binding differs from golden snapshot:", file=sys.stderr)
        print(f"  golden:    {rel(golden)} ({len(golden_bytes)} bytes, sha256:{sha256_prefix(golden_bytes)})", file=sys.stderr)
        print(f"  generated: {rel(generated)} ({len(gen_bytes)} bytes, sha256:{sha256_prefix(gen_bytes)})", file=sys.stderr)

        diff_lines = list(
            difflib.unified_diff(
                golden_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                gen_bytes.decode("utf-8", errors="replace").splitlines(keepends=True),
                fromfile=f"a/{rel(golden)}",
                tofile=f"b/{rel(generated)}",
            )
        )
        if diff_lines:
            limit = len(diff_lines) if max_diff_lines <= 0 else min(len(diff_lines), max_diff_lines)
            sys.stderr.writelines(diff_lines[:limit])
            if limit < len(diff_lines):
                remaining = len(diff_lines) - limit
                print(
                    f"... ({remaining} more diff lines omitted; pass --max-diff-lines 0 for full diff)",
                    file=sys.stderr,
                )
        else:
            print("  (files differ in raw bytes / encoding)", file=sys.stderr)

    if failures:
        print("", file=sys.stderr)
        print(
            f"ERROR: {len(failures)} golden binding check(s) failed.",
            file=sys.stderr,
        )
        print(
            "If this FFI change is intentional, review the diff and refresh the golden snapshots:",
            file=sys.stderr,
        )
        print("  python3 tests/test_golden_bindings.py --update", file=sys.stderr)
        return 1

    print(
        f"OK: all {len(BINDING_PAIRS)} generated binding files in bindings/ match tests/golden_bindings/ byte-for-byte."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate UniFFI bindings into bindings/ and verify against tests/golden_bindings/."
    )
    parser.add_argument(
        "--no-generate",
        action="store_true",
        help="Skip running scripts/generate-bindings.sh and compare existing files in bindings/.",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Overwrite tests/golden_bindings/ with freshly generated bindings.",
    )
    parser.add_argument(
        "--max-diff-lines",
        type=int,
        default=80,
        help="Maximum unified diff lines printed per mismatched file (0 = unlimited, default: 80).",
    )
    args = parser.parse_args()

    if not args.no_generate:
        run_generator()

    if args.update:
        return update_goldens()
    return verify_goldens(args.max_diff_lines)


if __name__ == "__main__":
    raise SystemExit(main())
