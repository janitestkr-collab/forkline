"""Isolated single-branch subprocess worker invoked by darkroom.runner."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from darkroom.models import PolicyConfig, load_optional_box_id_map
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
    parser.add_argument("--result-file", required=True, help="Output JSON result path")
    parser.add_argument("--redacted-dir", default=None, help="Optional redacted PDF directory")
    parser.add_argument("--out-dir-root", default=None, help="Root output dir for relative paths")
    args = parser.parse_args(argv)

    _apply_posix_rlimits()

    inputs_dir = Path(args.inputs).resolve()
    policy = PolicyConfig.from_file(args.policy)
    box_id_map = load_optional_box_id_map(inputs_dir)

    redacted_dir = Path(args.redacted_dir).resolve() if args.redacted_dir else None
    out_dir_root = Path(args.out_dir_root).resolve() if args.out_dir_root else None

    result = execute_branch(
        inputs_dir=inputs_dir,
        policy=policy,
        box_id_map=box_id_map,
        redacted_dir=redacted_dir,
        out_dir_root=out_dir_root,
    )

    result_path = Path(args.result_file)
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
