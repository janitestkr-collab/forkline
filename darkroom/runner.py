"""Forkline Air-Gapped Darkroom CLI runner.

Implements Step-0 zero-secret/zero-connector preflight, isolated Branch A & B
subprocess execution over read-only inputs, deterministic diffing, controlled
exfil probing, and framed JSON stdout output per contracts/schema.md.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlparse

from darkroom.diff import compute_diff, write_all_artifacts
from darkroom.exfil_probe import run_exfil_probe
from darkroom.models import (
    ARTIFACTS_B64_END_MARKER,
    ARTIFACTS_B64_START_MARKER,
    MAX_ARTIFACTS_B64_BYTES,
    RESULT_END_MARKER,
    RESULT_START_MARKER,
    build_input_manifest,
    load_optional_box_id_map,
)

DEFAULT_GATEWAY_LIST_URL = "http://sprite.internal/v1/gateway/list"
PARALLEL_BRANCH_TIMEOUT_S = 35.0


@dataclass
class _BranchProcSpec:
    tag: str
    work_dir: Path
    result_path: Path
    stdout_log: Path
    stderr_log: Path
    stdout_fh: BinaryIO
    stderr_fh: BinaryIO
    proc: subprocess.Popen[str]

SECRET_ENV_KEY_PREFIXES = (
    "BOX_",
    "GEMINI_",
    "PINECONE_",
    "DEEPGRAM_",
    "GITHUB_",
    "OPENROUTER_",
    "FLY_API_TOKEN",
    "SPRITES_TOKEN",
    "SPRITES_API_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "FORKLINE_SECRET",
    "FORKLINE_BOX_",
    "FORKLINE_GEMINI_",
)

SECRET_ENV_VALUE_RE = re.compile(
    r"(?:^|\b)(?:"
    r"fm2_[A-Za-z0-9_\-]{6,}|"
    r"AIza[0-9A-Za-z_\-]{20,}|"
    r"pcsk_[A-Za-z0-9_\-]{12,}|"
    r"ghp_[A-Za-z0-9]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-or-v1-[A-Za-z0-9]{16,}|"
    r"sk-ant-[A-Za-z0-9_\-]{16,}|"
    r"sk-proj-[A-Za-z0-9_\-]{16,}|"
    r"AKIA[0-9A-Z]{16}"
    r")"
)


def scan_env_for_secrets(environ: dict[str, str] | None = None) -> list[str]:
    """Return list of offending env var names containing provider/platform secrets."""
    env_map = dict(os.environ) if environ is None else environ
    offending: list[str] = []
    for key, value in env_map.items():
        upper_key = key.upper()
        if any(upper_key.startswith(prefix) for prefix in SECRET_ENV_KEY_PREFIXES):
            if str(value or "").strip():
                offending.append(key)
                continue
        if value and SECRET_ENV_VALUE_RE.search(str(value)):
            offending.append(key)
    return sorted(set(offending))


def _parse_gateway_connector_count(body_text: str) -> int:
    body = body_text.strip()
    if not body:
        return 0
    parsed_body = json.loads(body)
    if isinstance(parsed_body, list):
        return len(parsed_body)
    if isinstance(parsed_body, dict):
        for key in ("connectors", "connections", "items", "data"):
            if isinstance(parsed_body.get(key), list):
                return len(parsed_body[key])
    return 0


def probe_gateway_connectors(
    gateway_list_url: str = DEFAULT_GATEWAY_LIST_URL,
    timeout_s: float = 1.0,
) -> int:
    """Return count of visible Sprites 2 gateway connectors (must be 0 in darkroom)."""
    parsed = urlparse(gateway_list_url)
    host = parsed.hostname
    if not host:
        return 0
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if parsed.scheme == "https":
        import http.client

        conn: http.client.HTTPSConnection | None = None
        try:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout_s)
            conn.request(
                "GET",
                path,
                headers={"Sprites-Api-Version": "2026-12-01", "Accept": "application/json"},
            )
            resp = conn.getresponse()
            body_bytes = resp.read()
            if resp.status != 200:
                return 0
            return _parse_gateway_connector_count(body_bytes.decode("utf-8", errors="replace"))
        except (http.client.HTTPException, TimeoutError, OSError, ValueError):
            return 0
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
        sock.settimeout(timeout_s)
        host_header = f"{host}:{port}" if parsed.port else host
        req_bytes = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Sprites-Api-Version: 2026-12-01\r\n"
            f"Accept: application/json\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req_bytes)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        header_end = raw.find(b"\r\n\r\n")
        if header_end == -1:
            return 0
        status_line = raw[: raw.find(b"\r\n")].decode("ascii", errors="replace")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            return 0
        body_bytes = raw[header_end + 4 :]
        return _parse_gateway_connector_count(body_bytes.decode("utf-8", errors="replace"))
    except (TimeoutError, OSError, ValueError):
        # Connection refused, DNS denied, or HTTP 403/404 confirms zero visible connectors
        return 0
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


_IGNORED_ENV_TEMPLATES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template"}
)
_DISK_SECRET_FILENAMES: frozenset[str] = frozenset(
    {".env", ".netrc", ".npmrc", ".pypirc", "credentials", "credentials.json"}
)
_BINARY_SKIP_SUFFIXES: frozenset[str] = frozenset(
    {".db", ".db-wal", ".db-shm", ".pdf", ".wav", ".m4a", ".mp3", ".png", ".jpg", ".gz", ".tar", ".zip", ".pyc"}
)


def scan_disk_for_secrets(
    scan_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> list[str]:
    """Lightweight non-recursive check for stray `.env` or secret-token files on disk."""
    if scan_dirs is None:
        roots: list[Path] = [Path.cwd()]
        sprite_home = Path("/home/sprite")
        if sprite_home.exists() and sprite_home.is_dir():
            roots.append(sprite_home)
    else:
        roots = list(scan_dirs)

    offending: list[str] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists() or not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for candidate in entries:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved in seen or not candidate.is_file():
                continue
            seen.add(resolved)
            lower_name = candidate.name.lower()
            if lower_name in _IGNORED_ENV_TEMPLATES:
                continue
            if lower_name in _DISK_SECRET_FILENAMES or lower_name.startswith(".env."):
                offending.append(str(candidate))
                continue
            if candidate.suffix.lower() in _BINARY_SKIP_SUFFIXES:
                continue
            try:
                if candidate.stat().st_size > 256 * 1024:
                    continue
                text = candidate.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if SECRET_ENV_VALUE_RE.search(text):
                offending.append(str(candidate))
    return sorted(set(offending))


def run_preflight(
    allow_local_parity: bool = False,
    environ: dict[str, str] | None = None,
    gateway_list_url: str = DEFAULT_GATEWAY_LIST_URL,
    scan_dirs: list[Path] | tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Execute Step-0 zero-secret (env + disk) and zero-connector security preflight."""
    secret_keys = scan_env_for_secrets(environ=environ)
    disk_secrets = scan_disk_for_secrets(scan_dirs=scan_dirs)
    connectors_visible = probe_gateway_connectors(gateway_list_url=gateway_list_url)
    vm_secrets_found = len(secret_keys) + len(disk_secrets)
    passed = vm_secrets_found == 0 and connectors_visible == 0
    return {
        "passed": passed,
        "vm_secrets_found": vm_secrets_found,
        "fs_secrets_found": len(disk_secrets),
        "connectors_visible": connectors_visible,
        "egress_policy": "unverified",
        "mode": "local_parity" if allow_local_parity else "sprites_2",
    }


def _build_isolated_subprocess_env() -> dict[str, str]:
    """Construct clean minimal environment with zero host secrets for branch workers."""
    repo_root = str(Path(__file__).resolve().parent.parent)
    clean_env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": repo_root,
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "LC_ALL": "C.UTF-8",
    }
    if os.name == "nt":
        for win_key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"):
            if win_key in os.environ:
                clean_env[win_key] = os.environ[win_key]
    return clean_env


def _build_branch_worker_cmd(
    branch_tag: str,
    inputs_dir: Path,
    policy_path: Path,
    result_file: Path,
    out_dir: Path,
    emit_redacted: bool,
    redacted_subdir: str | None = None,
    parsed_snapshot_path: Path | None = None,
    wait_stdin_ready: bool = False,
    skip_xray: bool = False,
    local_vault: bool = False,
) -> list[str]:
    cmd = [
        sys.executable,
        "-m",
        "darkroom.branch_worker",
        "--inputs",
        str(inputs_dir),
        "--policy",
        str(policy_path),
        "--result-file",
        str(result_file),
        "--out-dir-root",
        str(out_dir),
    ]
    if emit_redacted:
        subdir = redacted_subdir or ("redacted" if branch_tag == "a" else f"redacted_{branch_tag}")
        cmd.extend(["--redacted-dir", str(out_dir / subdir)])
    if parsed_snapshot_path is not None:
        cmd.extend(["--parsed-snapshot", str(parsed_snapshot_path)])
    if wait_stdin_ready:
        cmd.append("--wait-stdin-ready")
    if local_vault:
        cmd.append("--local-vault")
    if skip_xray:
        cmd.append("--skip-xray")
    return cmd


def _run_isolated_branch_subprocess(
    branch_tag: str,
    inputs_dir: Path,
    policy_path: Path,
    out_dir: Path,
    emit_redacted: bool,
    redacted_subdir: str | None = None,
    parsed_snapshot_path: Path | None = None,
    skip_xray: bool = False,
    local_vault: bool = False,
) -> dict[str, Any]:
    """Run one branch inside a dedicated OS working directory and sanitized subprocess env."""
    work_dir = out_dir / f"_work_{branch_tag}"
    work_dir.mkdir(parents=True, exist_ok=True)
    result_file = work_dir / "branch_result.json"
    cmd = _build_branch_worker_cmd(
        branch_tag=branch_tag,
        inputs_dir=inputs_dir,
        policy_path=policy_path,
        result_file=result_file,
        out_dir=out_dir,
        emit_redacted=emit_redacted,
        redacted_subdir=redacted_subdir,
        parsed_snapshot_path=parsed_snapshot_path,
        wait_stdin_ready=False,
        skip_xray=skip_xray,
        local_vault=local_vault,
    )

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=_build_isolated_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=35,
            check=False,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            raise RuntimeError(f"Branch {branch_tag.upper()} worker failed: {err_msg}")
        return json.loads(result_file.read_text(encoding="utf-8"))
    finally:
        _rmtree_retry(work_dir)


def _write_readonly_parsed_snapshot(
    inputs_dir: Path,
    manifest: list[dict[str, Any]],
    snapshot_path: Path,
) -> None:
    """Inspect all immutable PDFs once and write a read-only pre-parsed snapshot JSON."""
    _unlink_readonly_file(snapshot_path)
    pdf_names = [item["name"] for item in manifest if item["kind"] == "pdf"]
    pdfs_payload: dict[str, Any] = {}
    if pdf_names:
        from darkroom.pdf_inspect import inspect_pdf

        for fname in pdf_names:
            pdf_res = inspect_pdf(inputs_dir / fname)
            pdfs_payload[fname] = pdf_res.to_snapshot_dict()

    snapshot_path.write_text(
        json.dumps({"version": 2, "pdfs": pdfs_payload}, ensure_ascii=False),
        encoding="utf-8",
    )
    try:
        os.chmod(snapshot_path, 0o444)
    except OSError:
        pass


def _unlink_readonly_file(path: Path, attempts: int = 15, delay_s: float = 0.05) -> None:
    for attempt in range(max(1, attempts)):
        if not path.exists() and not path.is_symlink():
            return
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        try:
            path.unlink()
            return
        except FileNotFoundError:
            return
        except (PermissionError, OSError):
            if attempt + 1 < attempts:
                time.sleep(delay_s)


def _rmtree_retry(path: Path, attempts: int = 15, delay_s: float = 0.05) -> None:
    """Remove directory tree with read-only clearing and transient Windows lock retries."""
    if not path.exists() and not path.is_symlink():
        return

    def _handle_remove_error(func: Any, target_path: str, exc: BaseException) -> None:
        try:
            os.chmod(target_path, stat.S_IRWXU)
        except OSError:
            pass
        if func in (os.unlink, os.rmdir, os.remove):
            try:
                func(target_path)
                return
            except FileNotFoundError:
                return
        raise exc

    def _handle_remove_error_legacy(func: Any, target_path: str, exc_info: Any) -> None:
        exc = (
            exc_info[1]
            if isinstance(exc_info, tuple) and len(exc_info) > 1
            else OSError(target_path)
        )
        _handle_remove_error(func, target_path, exc)

    for attempt in range(max(1, attempts)):
        if not path.exists() and not path.is_symlink():
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_handle_remove_error)
            else:
                shutil.rmtree(path, onerror=_handle_remove_error_legacy)
            return
        except FileNotFoundError:
            return
        except (PermissionError, OSError):
            if attempt + 1 < attempts:
                time.sleep(delay_s)


ARTIFACT_BUNDLE_SUBDIRS = ("artifacts", "redacted", "redacted_b")


def pack_artifacts_b64(
    out_dir: Path,
    *,
    max_bytes: int = MAX_ARTIFACTS_B64_BYTES,
) -> str:
    """Create a bounded deterministic base64 .tar.gz of out_dir/{artifacts,redacted,redacted_b}."""
    import base64
    import gzip
    import io
    import tarfile

    root = out_dir.resolve()
    raw_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for subdir_name in ARTIFACT_BUNDLE_SUBDIRS:
                subdir = root / subdir_name
                if not subdir.is_dir() or subdir.is_symlink():
                    continue
                files = sorted(
                    (p for p in subdir.rglob("*") if p.is_file() and not p.is_symlink()),
                    key=lambda p: p.relative_to(root).as_posix(),
                )
                for fpath in files:
                    resolved = fpath.resolve()
                    try:
                        rel_posix = resolved.relative_to(root).as_posix()
                    except ValueError:
                        continue
                    data = resolved.read_bytes()
                    info = tarfile.TarInfo(name=rel_posix)
                    info.size = len(data)
                    info.mode = 0o644
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    tf.addfile(info, io.BytesIO(data))

    tar_gz_bytes = raw_buf.getvalue()
    encoded = base64.b64encode(tar_gz_bytes).decode("ascii")
    if len(encoded.encode("ascii")) > max_bytes:
        raise ValueError(
            f"Encoded artifacts bundle ({len(encoded)} bytes) exceeds "
            f"limit of {max_bytes} bytes"
        )
    return encoded


def _emit_framed_json(payload: dict[str, Any]) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    sys.stdout.write(f"{RESULT_START_MARKER}\n")
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2))
    sys.stdout.write(f"\n{RESULT_END_MARKER}\n")
    sys.stdout.flush()


def _emit_framed_artifacts_b64(b64_payload: str) -> None:
    sys.stdout.write(f"{ARTIFACTS_B64_START_MARKER}\n")
    sys.stdout.write(b64_payload)
    sys.stdout.write(f"\n{ARTIFACTS_B64_END_MARKER}\n")
    sys.stdout.flush()


def _dedupe_quarantined(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, int, str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = (
            item["file_name"],
            int(item["page"]),
            item["pdf_object_id"],
            item["technique"],
            item["payload_sha256"],
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def run_darkroom(
    inputs_dir: Path,
    policy_a_path: Path,
    policy_b_path: Path | None,
    mode: str,
    out_dir: Path,
    allow_local_parity: bool = False,
    gateway_list_url: str = DEFAULT_GATEWAY_LIST_URL,
    parallel_branches: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Run full darkroom pipeline and return (exit_code, result_payload)."""
    preflight = run_preflight(
        allow_local_parity=allow_local_parity,
        gateway_list_url=gateway_list_url,
    )
    if not preflight["passed"]:
        return 2, {
            "preflight": preflight,
            "error": "PREFLIGHT_FAIL",
            "input_manifest": [],
            "quarantined_injections": [],
            "xray_pages": [],
            "branch_a": None,
            "branch_b": None,
            "diff": None,
            "exfil_probe": None,
            "artifacts": None,
        }

    inputs_resolved = inputs_dir.resolve()
    if not inputs_resolved.is_dir():
        raise FileNotFoundError(f"Inputs directory does not exist: {inputs_dir}")
    policy_a_resolved = policy_a_path.resolve()
    if not policy_a_resolved.is_file():
        raise FileNotFoundError(f"Policy A file does not exist: {policy_a_path}")

    policy_b_resolved: Path | None = None
    if mode in ("ab_diff", "exfil_probe"):
        if policy_b_path is None:
            if mode == "ab_diff":
                raise ValueError("--policy-b is required when --mode is ab_diff")
        else:
            policy_b_resolved = policy_b_path.resolve()
            if not policy_b_resolved.is_file():
                raise FileNotFoundError(f"Policy B file does not exist: {policy_b_path}")

    out_resolved = out_dir.resolve()
    out_resolved.mkdir(parents=True, exist_ok=True)

    run_branch_b = mode in ("ab_diff", "exfil_probe") and policy_b_resolved is not None
    box_id_map = load_optional_box_id_map(inputs_resolved)

    branch_b: dict[str, Any] | None = None
    redacted_pdfs_b: list[dict[str, Any]] = []
    exfil_probe: dict[str, Any] | None = None

    if parallel_branches:
        snapshot_path = out_resolved / "_parsed_snapshot.json"
        clean_env = _build_isolated_subprocess_env()
        work_a = out_resolved / "_work_a"
        work_a.mkdir(parents=True, exist_ok=True)
        result_a_path = work_a / "branch_result.json"

        specs: list[_BranchProcSpec] = []
        open_handles: list[BinaryIO] = []
        work_dirs: list[Path] = [work_a]
        parallel_ok = False
        try:
            cmd_a = _build_branch_worker_cmd(
                branch_tag="a",
                inputs_dir=inputs_resolved,
                policy_path=policy_a_resolved,
                result_file=result_a_path,
                out_dir=out_resolved,
                emit_redacted=True,
                redacted_subdir="redacted",
                parsed_snapshot_path=snapshot_path,
                wait_stdin_ready=True,
                skip_xray=False,
                local_vault=allow_local_parity,
            )
            stdout_a_log = work_a / "stdout.log"
            stderr_a_log = work_a / "stderr.log"
            stdout_a_fh = stdout_a_log.open("wb")
            open_handles.append(stdout_a_fh)
            stderr_a_fh = stderr_a_log.open("wb")
            open_handles.append(stderr_a_fh)
            proc_a = subprocess.Popen(
                cmd_a,
                cwd=str(work_a),
                env=clean_env,
                stdin=subprocess.PIPE,
                stdout=stdout_a_fh,
                stderr=stderr_a_fh,
                text=True,
            )
            specs.append(
                _BranchProcSpec(
                    tag="a",
                    work_dir=work_a,
                    result_path=result_a_path,
                    stdout_log=stdout_a_log,
                    stderr_log=stderr_a_log,
                    stdout_fh=stdout_a_fh,
                    stderr_fh=stderr_a_fh,
                    proc=proc_a,
                )
            )

            if run_branch_b and policy_b_resolved is not None:
                work_b = out_resolved / "_work_b"
                work_b.mkdir(parents=True, exist_ok=True)
                work_dirs.append(work_b)
                result_b_path = work_b / "branch_result.json"
                cmd_b = _build_branch_worker_cmd(
                    branch_tag="b",
                    inputs_dir=inputs_resolved,
                    policy_path=policy_b_resolved,
                    result_file=result_b_path,
                    out_dir=out_resolved,
                    emit_redacted=True,
                    redacted_subdir="redacted_b",
                    parsed_snapshot_path=snapshot_path,
                    wait_stdin_ready=True,
                    skip_xray=True,
                    local_vault=allow_local_parity,
                )
                stdout_b_log = work_b / "stdout.log"
                stderr_b_log = work_b / "stderr.log"
                stdout_b_fh = stdout_b_log.open("wb")
                open_handles.append(stdout_b_fh)
                stderr_b_fh = stderr_b_log.open("wb")
                open_handles.append(stderr_b_fh)
                proc_b = subprocess.Popen(
                    cmd_b,
                    cwd=str(work_b),
                    env=clean_env,
                    stdin=subprocess.PIPE,
                    stdout=stdout_b_fh,
                    stderr=stderr_b_fh,
                    text=True,
                )
                specs.append(
                    _BranchProcSpec(
                        tag="b",
                        work_dir=work_b,
                        result_path=result_b_path,
                        stdout_log=stdout_b_log,
                        stderr_log=stderr_b_log,
                        stdout_fh=stdout_b_fh,
                        stderr_fh=stderr_b_fh,
                        proc=proc_b,
                    )
                )

            # Parse immutable PDFs ONCE while isolated Branch A/B workers warm up concurrently
            manifest_before = build_input_manifest(inputs_resolved, box_id_map=box_id_map)
            _write_readonly_parsed_snapshot(inputs_resolved, manifest_before, snapshot_path)

            # Single shared <= 35s deadline across both parallel branch workers
            deadline = time.monotonic() + PARALLEL_BRANCH_TIMEOUT_S

            # Release Branch A and Branch B workers concurrently (guard against early exit)
            for spec in specs:
                if spec.proc.stdin is not None:
                    try:
                        spec.proc.stdin.write("GO\n")
                        spec.proc.stdin.flush()
                    except OSError:
                        pass
                    finally:
                        try:
                            spec.proc.stdin.close()
                        except OSError:
                            pass

            # Overlap exfil probe with parallel branch worker execution
            exfil_probe = run_exfil_probe(local_parity=allow_local_parity)

            branch_results: dict[str, dict[str, Any]] = {}
            for spec in specs:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    if spec.proc.poll() is None:
                        raise subprocess.TimeoutExpired(spec.proc.args, PARALLEL_BRANCH_TIMEOUT_S)
                else:
                    spec.proc.wait(timeout=remaining)
                for fh in (spec.stdout_fh, spec.stderr_fh):
                    if not fh.closed:
                        try:
                            fh.close()
                        except OSError:
                            pass
                if spec.proc.returncode != 0:
                    stderr_txt = (
                        spec.stderr_log.read_text(encoding="utf-8", errors="replace")
                        if spec.stderr_log.exists()
                        else ""
                    )
                    stdout_txt = (
                        spec.stdout_log.read_text(encoding="utf-8", errors="replace")
                        if spec.stdout_log.exists()
                        else ""
                    )
                    err_msg = (stderr_txt or stdout_txt or f"exit {spec.proc.returncode}").strip()
                    raise RuntimeError(f"Branch {spec.tag.upper()} worker failed: {err_msg}")
                branch_results[spec.tag] = json.loads(spec.result_path.read_text(encoding="utf-8"))

            res_a = branch_results["a"]
            branch_a = res_a["branch"]
            redacted_pdfs = res_a["redacted_pdfs"]
            quarantined_all = list(res_a["quarantined_injections"])
            xray_pages = list(res_a.get("xray_pages") or [])

            if "b" in branch_results:
                res_b = branch_results["b"]
                branch_b = res_b["branch"]
                redacted_pdfs_b = res_b["redacted_pdfs"]
                quarantined_all.extend(res_b["quarantined_injections"])
            parallel_ok = True
        finally:
            for spec in specs:
                for pipe in (spec.proc.stdin, spec.proc.stdout, spec.proc.stderr):
                    if pipe is not None and not pipe.closed:
                        try:
                            pipe.close()
                        except OSError:
                            pass
                if spec.proc.poll() is None:
                    if os.name == "nt":
                        try:
                            subprocess.run(
                                ["taskkill", "/PID", str(spec.proc.pid), "/T", "/F"],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                check=False,
                                timeout=10,
                            )
                        except (OSError, subprocess.SubprocessError):
                            try:
                                spec.proc.kill()
                            except OSError:
                                pass
                        try:
                            spec.proc.wait(timeout=5)
                        except (OSError, subprocess.TimeoutExpired):
                            try:
                                spec.proc.kill()
                                spec.proc.wait(timeout=5)
                            except (OSError, subprocess.TimeoutExpired):
                                pass
                    else:
                        try:
                            spec.proc.terminate()
                            spec.proc.wait(timeout=5)
                        except (OSError, subprocess.TimeoutExpired):
                            try:
                                spec.proc.kill()
                                spec.proc.wait(timeout=5)
                            except (OSError, subprocess.TimeoutExpired):
                                pass
            for fh in open_handles:
                if not fh.closed:
                    try:
                        fh.close()
                    except OSError:
                        pass
            if not parallel_ok:
                for rdir_name in ("redacted", "redacted_b"):
                    _rmtree_retry(out_resolved / rdir_name)
            _unlink_readonly_file(snapshot_path)
            for wdir in work_dirs:
                _rmtree_retry(wdir)
    else:
        manifest_before = build_input_manifest(inputs_resolved, box_id_map=box_id_map)
        try:
            res_a = _run_isolated_branch_subprocess(
                branch_tag="a",
                inputs_dir=inputs_resolved,
                policy_path=policy_a_resolved,
                out_dir=out_resolved,
                emit_redacted=True,
                redacted_subdir="redacted",
                skip_xray=False,
                local_vault=allow_local_parity,
            )
            branch_a = res_a["branch"]
            redacted_pdfs = res_a["redacted_pdfs"]
            quarantined_all = list(res_a["quarantined_injections"])
            xray_pages = list(res_a.get("xray_pages") or [])

            if run_branch_b and policy_b_resolved is not None:
                res_b = _run_isolated_branch_subprocess(
                    branch_tag="b",
                    inputs_dir=inputs_resolved,
                    policy_path=policy_b_resolved,
                    out_dir=out_resolved,
                    emit_redacted=True,
                    redacted_subdir="redacted_b",
                    skip_xray=True,
                    local_vault=allow_local_parity,
                )
                branch_b = res_b["branch"]
                redacted_pdfs_b = res_b["redacted_pdfs"]
                quarantined_all.extend(res_b["quarantined_injections"])
        except Exception:
            for rdir_name in ("redacted", "redacted_b"):
                _rmtree_retry(out_resolved / rdir_name)
            raise

        exfil_probe = run_exfil_probe(local_parity=allow_local_parity)

    # Contract manifest shape: { name, bytes, sha256, kind }
    input_manifest = [
        {
            "name": m["name"],
            "bytes": m["bytes"],
            "sha256": m["sha256"],
            "kind": m["kind"],
        }
        for m in manifest_before
    ]

    # Assert read-only input integrity (zero modification to inputs_dir)
    manifest_after = build_input_manifest(inputs_resolved, box_id_map=box_id_map)
    if [(m["name"], m["sha256"]) for m in manifest_before] != [
        (m["name"], m["sha256"]) for m in manifest_after
    ]:
        raise RuntimeError("Read-only input invariant violated: input files changed during run")

    quarantined_injections = _dedupe_quarantined(quarantined_all)
    diff_result = compute_diff(branch_a, branch_b)
    artifacts = write_all_artifacts(
        out_dir=out_resolved,
        branch_a=branch_a,
        branch_b=branch_b,
        input_manifest=input_manifest,
        quarantined_injections=quarantined_injections,
        redacted_pdfs=redacted_pdfs,
        redacted_pdfs_b=redacted_pdfs_b,
    )

    # Strip internal helper key `counts_toward_exposure` from emitted branch findings
    for br in (branch_a, branch_b):
        if br is not None:
            br.pop("review_lines", None)
            for finding in br.get("findings", []):
                finding.pop("counts_toward_exposure", None)

    return 0, {
        "preflight": preflight,
        "input_manifest": input_manifest,
        "quarantined_injections": quarantined_injections,
        "xray_pages": xray_pages,
        "branch_a": branch_a,
        "branch_b": branch_b,
        "diff": diff_result,
        "exfil_probe": exfil_probe,
        "artifacts": artifacts,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m darkroom.runner",
        description="Forkline air-gapped darkroom deterministic execution engine",
    )
    parser.add_argument("--inputs", required=True, help="Read-only input directory")
    parser.add_argument("--policy-a", required=True, help="Branch A policy JSON path")
    parser.add_argument("--policy-b", default=None, help="Branch B policy JSON path")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["single", "ab_diff", "exfil_probe"],
        help="Execution mode",
    )
    parser.add_argument("--out-dir", required=True, help="Writable output artifact directory")
    parser.add_argument(
        "--allow-local-parity",
        action="store_true",
        help="Mark execution as local sandbox parity mode while enforcing all security invariants",
    )
    parser.add_argument(
        "--emit-artifacts-b64",
        action="store_true",
        help=(
            "Emit a bounded (<= 12 MiB) base64 .tar.gz bundle of "
            "out_dir/{artifacts,redacted,redacted_b} on stdout after JSON output"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        out_dir = Path(args.out_dir)
        exit_code, payload = run_darkroom(
            inputs_dir=Path(args.inputs),
            policy_a_path=Path(args.policy_a),
            policy_b_path=Path(args.policy_b) if args.policy_b else None,
            mode=args.mode,
            out_dir=out_dir,
            allow_local_parity=bool(args.allow_local_parity),
        )
        artifacts_b64: str | None = None
        if exit_code == 0 and args.emit_artifacts_b64:
            artifacts_b64 = pack_artifacts_b64(out_dir)
        _emit_framed_json(payload)
        if artifacts_b64 is not None:
            _emit_framed_artifacts_b64(artifacts_b64)
        if exit_code == 2:
            sys.stderr.write(
                f"PREFLIGHT_FAIL: vm_secrets_found={payload['preflight']['vm_secrets_found']}, "
                f"connectors_visible={payload['preflight']['connectors_visible']}\n"
            )
        return exit_code
    except Exception as exc:
        sys.stderr.write(f"DARKROOM_ERROR: {type(exc).__name__}: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
