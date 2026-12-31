"""Private, fixed-function document service. Only Fly's authenticated http endpoint."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from forkline_core.models import PolicyConfig, sanitize_filename

ROOT = Path("/dev/shm/forkline-http-r1")
APP = Path(__file__).resolve().parents[1]
MAX_BODY = 23 * 1024**2
MAX_RESULT = 10 * 1024**2
CONTRACT = "forkline.analysis.v1"


def check_gateway() -> None:
    conn = http.client.HTTPConnection("sprite.internal", timeout=4)
    try:
        conn.request("GET", "/v1/gateway/list", headers={"Sprites-Api-Version": "2026-12-01"})
        response = conn.getresponse()
        if response.status != 200 or json.load(response).get("connections") != []:
            raise RuntimeError("Worker connector isolation unconfirmed")
    finally:
        conn.close()


def stage(body: bytes, root: Path) -> tuple[str, str]:
    doc = json.loads(body)
    if (set(doc) != {"contract", "request_id", "mode", "files", "policy_a", "policy_b"}
            or doc["contract"] != CONTRACT or not re.fullmatch("[0-9a-f]{32}", doc["request_id"])
            or doc["mode"] not in ("single", "ab_diff", "exfil_probe")
            or not isinstance(doc["files"], list) or not 1 <= len(doc["files"]) <= 24):
        raise ValueError("Invalid request")
    for key in ("policy_a", "policy_b"):
        raw = doc[key]
        if not isinstance(raw, dict) or set(raw) - set(PolicyConfig.model_fields):
            raise ValueError("Invalid policy")
        policy = PolicyConfig.model_validate(raw, strict=True)
        if len(policy.allowlist_terms) > 128 or any(len(x) > 256 for x in policy.allowlist_terms):
            raise ValueError("Invalid allowlist")
        (root / (key + ".json")).write_text(policy.model_dump_json(), encoding="utf8")
    inputs = root / "inputs"
    inputs.mkdir()
    total = 0
    seen = set()
    for item in doc["files"]:
        if not isinstance(item, dict) or set(item) != {"name", "data", "sha256"}:
            raise ValueError("Invalid document")
        name = item["name"]
        if (not name or sanitize_filename(name, fallback="") != name or name.lower() in seen
                or Path(name).suffix.lower() not in {".pdf", ".csv", ".txt", ".md", ".wav", ".m4a"}):
            raise ValueError("Invalid name")
        seen.add(name.lower())
        content = base64.b64decode(item["data"], validate=True)
        total += len(content)
        if (not 0 < len(content) <= 5 * 1024**2 or total > 16 * 1024**2
                or hashlib.sha256(content).hexdigest() != item["sha256"]):
            raise ValueError("Invalid document size or hash")
        (inputs / name).write_bytes(content)
        (inputs / name).chmod(0o444)
    return doc["request_id"], doc["mode"]


class ResultTooLarge(Exception):
    """The worker never publishes partial results."""


def run_job(root: Path, mode: str) -> None:
    if sys.platform == "linux":
        import resource
        for kind, value in ((resource.RLIMIT_CPU, 35), (resource.RLIMIT_FSIZE, 32 * 1024**2),
                            (resource.RLIMIT_AS, 4 * 1024**3), (resource.RLIMIT_NOFILE, 128),
                            (resource.RLIMIT_CORE, 0)):
            resource.setrlimit(kind, (value, value))
    from darkroom.runner import pack_artifacts_b64, run_darkroom

    out = root / "out"
    out.mkdir()
    code, result = run_darkroom(
        inputs_dir=root / "inputs", policy_a_path=root / "policy_a.json",
        policy_b_path=root / "policy_b.json", mode=mode, out_dir=out, allow_local_parity=False,
    )
    if code or not result["preflight"]["passed"]:
        raise RuntimeError("Preflight failed")
    result["exfil_probe"].pop("egress_audit_event", None)
    # Large branches repeat the same citation three times. Reference the diff
    # and send only the fields that differ. Keep the existing 10 MiB cap.
    diff = result["diff"]["findings"]
    if len(diff) > 100:
        indexes = {f["id"]: i for i, f in enumerate(diff)}
        for tag in ("a", "b"):
            branch = result.get("branch_" + tag)
            if not branch:
                continue
            compact = []
            for f in branch.pop("findings"):
                index = indexes[f["id"]]
                base = diff[index]
                overrides = {k: f[k] for k in ("category", "label", "severity") if f[k] != base[k]}
                reasons = {k: v for k, v in f["reasoning"].items() if v != base["reasoning"].get(k)}
                compact.append([index, f["status"], f["value"], f["exposure_usd"], f["rule_applied"],
                                overrides, reasons])
            branch["citation_refs_v1"] = compact
    hashes = {
        file.relative_to(out).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
        for subdir in ("artifacts", "redacted", "redacted_b")
        for file in (out / subdir).rglob("*") if file.is_file()
    }
    result_bytes = json.dumps({"result": result, "bundle": pack_artifacts_b64(out),
                               "sha256": hashes}, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(result_bytes) > MAX_RESULT:
        raise ResultTooLarge()
    (root / "response.json").write_bytes(result_bytes)


def launch(root: Path, mode: str) -> None:
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(APP), "PYTHONUTF8": "1",
           "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(root), "HOME": str(root)}
    if os.name == "nt":
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ})
    proc = subprocess.Popen([sys.executable, "-B", "-m", "darkroom.service", "--job", mode],
                            cwd=root, env=env, start_new_session=os.name == "posix",
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        status = proc.wait(timeout=40)
        if status == 73:
            raise ResultTooLarge()
        if status:
            raise RuntimeError("Analysis failed")
    finally:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        elif proc.poll() is None:
            proc.kill()
        proc.wait(timeout=3)


def analyze(body: bytes) -> dict:
    digest = hashlib.sha256(body).hexdigest()
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="job-") as temp:
        root = Path(temp)
        request_id, mode = stage(body, root)
        check_gateway()
        (root / "inputs").chmod(0o555)
        try:
            launch(root, mode)
        finally:
            (root / "inputs").chmod(0o755)
        result = json.loads((root / "response.json").read_bytes())
    if root.exists():
        raise RuntimeError("Workspace cleanup failed")
    return {**result, "contract": CONTRACT, "request_id": request_id, "input_digest": digest,
            "workspace_removed": True}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never log request headers or user data.

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def respond(self, code, data):
        raw = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        if len(raw) > MAX_RESULT:
            code, raw = 413, b"{}"
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path != "/health":
            return self.respond(404, {})
        if "Authorization" in self.headers:
            return self.respond(403, {})
        try:
            check_gateway()
        except Exception:
            return self.respond(503, {"ready": False})
        self.respond(200, {"contract": CONTRACT, "ready": True, "workspaces": len(list(ROOT.iterdir()))})

    def do_POST(self):
        if self.path != "/analyze":
            return self.respond(404, {})
        if "Authorization" in self.headers:
            return self.respond(403, {})
        if (self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers
                or len(self.headers.get_all("Content-Length", [])) != 1):
            return self.respond(400, {})
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= MAX_BODY:
                return self.respond(413, {})
            body = self.rfile.read(length)
            if len(body) != length:
                return self.respond(400, {})
            result = analyze(body)
        except (ValueError, TypeError, KeyError, AttributeError):
            return self.respond(400, {})
        except ResultTooLarge:
            return self.respond(413, {"error": "result_too_large"})
        except subprocess.TimeoutExpired:
            return self.respond(504, {})
        except Exception:
            return self.respond(503, {})
        self.respond(200, result)


def serve():
    os.umask(0o077)
    with HTTPServer(("0.0.0.0", 8080), Handler) as httpd:
        ROOT.mkdir(mode=0o700, exist_ok=True)
        if ROOT.is_symlink() or ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o077:
            raise RuntimeError("Unsafe workspace")
        for path in ROOT.glob("job-*"):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
        httpd.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--job" and sys.argv[2] in {"ab_diff", "single", "exfil_probe"}:
        try:
            run_job(Path.cwd(), sys.argv[2])
        except ResultTooLarge:
            raise SystemExit(73)
    elif len(sys.argv) == 1:
        serve()
    else:
        raise SystemExit(2)
