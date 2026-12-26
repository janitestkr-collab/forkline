"""GitHub Sprites 2 Connector (Strict Read-Only Allowlist).

- Routes via `http://sprite.internal/v1/gateway/github/<conn_id>/...`
- Mechanically allows ONLY `GET` on `/repos/<owner>/<repo>/pulls*`,
  `/repos/<owner>/<repo>/issues*`, and `/repos/<owner>/<repo>/commits*`.
- Rejects all write verbs (`POST`, `PUT`, `PATCH`, `DELETE`) with HTTP 403 error.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from forkline_core.config import Settings
from forkline_core.gateway_client import GatewayClient

_READ_ONLY_ALLOWLIST_RE = re.compile(
    r"^repos/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}/(pulls|issues|commits)(?:/[A-Za-z0-9_.-]+)*(?:\?[A-Za-z0-9_=&.%+-]*)?$"
)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)


class GitHubReadOnlyViolation(PermissionError):
    """Raised when a non-GET or non-allowlisted GitHub path is attempted."""


class GitHubConnector:
    """Read-only GitHub cross-check connector."""

    def __init__(self, settings: Settings, gateway: GatewayClient) -> None:
        self.settings = settings
        self.gateway = gateway

    def validate_readonly_request(self, method: str, path: str) -> str:
        clean_method = method.upper()
        clean_path = path.lstrip("/")
        if clean_method != "GET":
            raise GitHubReadOnlyViolation(
                f"GitHub connector is strictly read-only; method {clean_method} blocked (403)."
            )
        if (
            "#" in clean_path
            or "\\" in clean_path
            or "\x00" in clean_path
            or _ENCODED_TRAVERSAL_RE.search(clean_path)
        ):
            raise GitHubReadOnlyViolation(
                f"GitHub path '/{clean_path}' contains forbidden traversal or control characters."
            )
        path_part, _, _query = clean_path.partition("?")
        decoded_path = urllib.parse.unquote(path_part)
        for variant in (path_part, decoded_path):
            if ".." in variant or "//" in variant or "\\" in variant:
                raise GitHubReadOnlyViolation(
                    f"GitHub path '/{clean_path}' contains forbidden path traversal segments."
                )
            if any(seg in ("", ".", "..") for seg in variant.split("/")):
                raise GitHubReadOnlyViolation(
                    f"GitHub path '/{clean_path}' contains forbidden dot or empty path segments."
                )
        if not _READ_ONLY_ALLOWLIST_RE.match(clean_path):
            raise GitHubReadOnlyViolation(
                f"GitHub path '/{clean_path}' is outside read-only allowlist (/pulls, /issues, /commits)."
            )
        return clean_path

    async def get_readonly(self, path: str) -> dict[str, Any]:
        clean_path = self.validate_readonly_request("GET", path)
        if not self.settings.is_local_parity or self.gateway._transport is not None:
            conn_id = await self.gateway.resolve_connection_id(
                "github", self.settings.github_conn_id
            )
            resp = await self.gateway.gateway_request(
                "GET",
                "github",
                conn_id,
                clean_path,
                headers={"Accept": "application/vnd.github+json"},
                timeout_s=15.0,
            )
            if resp.status_code == 200:
                return {
                    "mode": "live_github_gateway",
                    "path": f"/{clean_path}",
                    "status": 200,
                    "data": resp.json(),
                }
            return {
                "mode": "live_github_gateway",
                "path": f"/{clean_path}",
                "status": resp.status_code,
                "data": None,
            }

        return {
            "mode": "local_parity",
            "path": f"/{clean_path}",
            "status": 200,
            "data": [],
            "note": "Attach GitHub OAuth connector on Sprites 2 for live PR/issue cross-checks.",
        }

    async def cross_check_checklist(
        self, repo_slug: str | None = None
    ) -> list[dict[str, Any]]:
        if not repo_slug or "/" not in repo_slug:
            return []
        result = await self.get_readonly(f"repos/{repo_slug}/pulls")
        return [
            {
                "repo": repo_slug,
                "mode": result["mode"],
                "endpoint": result["path"],
                "status": result["status"],
                "items_checked": len(result["data"])
                if isinstance(result.get("data"), list)
                else 0,
            }
        ]
