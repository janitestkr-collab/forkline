"""Fixed Python program sent as argv to the reserved v1 chamber. No shell interpolation."""

from __future__ import annotations

import hashlib
import http.client
import json
import sys
import tarfile
import tempfile
from pathlib import Path


def check_gateway() -> None:
    # The v1 runner treats a gateway outage as zero. Require affirmative evidence here.
    conn = http.client.HTTPConnection("sprite.internal", timeout=4)
    try:
        conn.request("GET", "/v1/gateway/list", headers={"Sprites-Api-Version": "2026-12-01"})
        response = conn.getresponse()
        if response.status != 200 or json.load(response).get("connections") != []:
            raise RuntimeError("Worker connector isolation unconfirmed")
    finally:
        conn.close()


def run(archive: Path, digest: str, mode: str) -> None:
    from darkroom.runner import pack_artifacts_b64, run_darkroom

    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise RuntimeError("Input digest mismatch")
    check_gateway()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        inputs = root / "inputs"
        inputs.mkdir()
        with tarfile.open(archive, "r:gz") as files:
            for member in files:
                target = Path(member.name)
                if not member.isfile() or not (
                    member.name in {"policy_a.json", "policy_b.json"}
                    or (target.parent == Path("inputs") and target.name not in {"", ".", ".."})
                ):
                    raise ValueError("Invalid input member")
                with files.extractfile(member) as src:
                    (root / target).write_bytes(src.read())
                (root / target).chmod(0o444)
        inputs.chmod(0o555)
        out = root / "out"
        out.mkdir()
        try:
            code, result = run_darkroom(
                inputs_dir=inputs, policy_a_path=root / "policy_a.json",
                policy_b_path=root / "policy_b.json", mode=mode, out_dir=out,
                allow_local_parity=False,
            )
            if code:
                raise SystemExit(code)
            bundle = pack_artifacts_b64(out)
            hashes = {
                file.relative_to(out).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
                for subdir in ("artifacts", "redacted", "redacted_b")
                for file in (out / subdir).rglob("*") if file.is_file()
            }
            print(json.dumps({"result": result, "bundle": bundle, "sha256": hashes,
                              "input_digest": digest}, ensure_ascii=False))
        finally:
            inputs.chmod(0o755)


if __name__ == "__main__":
    run(Path("/tmp/forkline-input.tar.gz"), sys.argv[1], sys.argv[2])
