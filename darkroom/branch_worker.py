"""Isolated single-branch subprocess worker invoked by darkroom.runner."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from darkroom.models import PdfInspectionResult, PolicyConfig, load_optional_box_id_map
from darkroom.reconcile import execute_branch


def _apply_posix_rlimits() -> None:
    """Apply CPU and file-size limits on POSIX systems inside isolated branch workers."""
    if os.name != "posix":
        return
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (128 * 1024 * 1024, 128 * 1024 * 1024))
    except (ImportError, OSError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Forkline isolated branch worker")
    parser.add_argument("--inputs", required=True, help="Read-only inputs directory")
    parser.add_argument("--policy", required=True, help="Policy JSON file")
    parser.add_argument("--local-vault", action="store_true")
    parser.add_argument("--result-file", required=True, help="Output JSON result path")
    parser.add_argument("--redacted-dir", default=None, help="Optional redacted PDF directory")
    parser.add_argument("--out-dir-root", default=None, help="Root output dir for relative paths")
    parser.add_argument(
        "--parsed-snapshot",
        default=None,
        help="Optional read-only JSON snapshot of pre-parsed PDF inspection results",
    )
    parser.add_argument(
        "--wait-stdin-ready",
        action="store_true",
        help="Wait for a single GO signal on stdin after warming imports before reading snapshot",
    )
    parser.add_argument(
        "--skip-xray",
        action="store_true",
        help="Skip xray_pages projection when another branch already emits it",
    )
    args = parser.parse_args(argv)

    _apply_posix_rlimits()

    warm_con = None
    if args.wait_stdin_ready:
        # Warm DuckDB engine and reportlab while parent finishes single-pass PDF parsing in parallel
        import duckdb

        warm_con = duckdb.connect(":memory:")
        warm_con.execute("SET memory_limit='256MB'")
        warm_con.execute("SET threads=1")
        if args.redacted_dir:
            import importlib

            importlib.import_module("reportlab.pdfgen.canvas")

        ready_signal = sys.stdin.readline().strip()
        if ready_signal != "GO":
            warm_con.close()
            return 1

    inputs_dir = Path(args.inputs).resolve()
    policy = PolicyConfig.from_file(args.policy)
    box_id_map = load_optional_box_id_map(inputs_dir)

    preparsed_pdfs: dict[str, PdfInspectionResult] | None = None
    if args.parsed_snapshot:
        snap_raw = json.loads(Path(args.parsed_snapshot).read_text(encoding="utf-8"))
        raw_pdfs = snap_raw.get("pdfs") if isinstance(snap_raw, dict) else None
        if isinstance(raw_pdfs, dict):
            preparsed_pdfs = {
                fname: PdfInspectionResult.from_snapshot_dict(entry)
                for fname, entry in raw_pdfs.items()
                if isinstance(entry, dict)
            }

    redacted_dir = Path(args.redacted_dir).resolve() if args.redacted_dir else None
    out_dir_root = Path(args.out_dir_root).resolve() if args.out_dir_root else None

    result = execute_branch(
        inputs_dir=inputs_dir,
        policy=policy,
        box_id_map=box_id_map,
        redacted_dir=redacted_dir,
        out_dir_root=out_dir_root,
        preparsed_pdfs=preparsed_pdfs,
        include_xray=not bool(args.skip_xray),
        local_vault=args.local_vault,
        duckdb_con=warm_con,
    )

    result_path = Path(args.result_file)
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
