"""Sprites 2 Gateway & Control-Plane HTTP Client.

Strict Sprites 2 invariants enforced mechanically:
1. Every connector request routes via:
   `http://sprite.internal/v1/gateway/<provider>/<connection_id>/<upstream_path>`
   with ZERO `Authorization` header (credentials live off-Sprite on Fly host).
2. Every Sprites 2 control-plane call sends `Sprites-Api-Version: 2026-12-01`.
3. Removed Sprites 1 endpoints (`fs/read`, `fs/list`, `services/signal`,
   `/v1/tasks`, `/proxy`, `api.sprites.dev/v1/gateway`) raise
   `Sprites1RemovedEndpointError` before any socket is opened.
"""

from __future__ import annotations

import re
import time
from typing import Any

import httpx

from forkline_core.config import SPRITES_API_VERSION, Settings

_REMOVED_SPRITES1_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fs/read", re.compile(r"(?:^|/)fs/read(?:/|\?|$)")),
    ("fs/list", re.compile(r"(?:^|/)fs/list(?:/|\?|$)")),
    ("services/signal", re.compile(r"(?:^|/)services/signal(?:/|\?|$)")),
    ("/v1/tasks", re.compile(r"(?:^|/)v1/tasks(?:/|\?|$)")),
    ("/proxy", re.compile(r"(?:^|/)proxy(?:/|\?|$)")),
    (
        "api.sprites.dev/v1/gateway",
        re.compile(r"api\.sprites\.dev/v1/gateway", re.IGNORECASE),
    ),
)


class Sprites1RemovedEndpointError(ValueError):
    """Raised whenever code attempts to invoke a removed Sprites 1 endpoint."""


def assert_sprites2_path(url_or_path: str) -> None:
    """Mechanically block any removed Sprites 1 endpoint."""
    for label, pattern in _REMOVED_SPRITES1_PATTERNS:
        if pattern.search(url_or_path):
            raise Sprites1RemovedEndpointError(
                f"Removed Sprites 1 endpoint '{label}' is forbidden in Sprites 2: {url_or_path}"
            )


class GatewayClient:
    """Zero-secret HTTP client for Sprites 2 Connectors Gateway & Control Plane."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self._discovery_cache: tuple[float, list[dict[str, Any]]] | None = None
        self._discovered_connections: list[dict[str, str]] = []

    def build_connector_url(
        self,
        provider: str,
        connection_id: str,
        upstream_path: str,
    ) -> str:
        clean_provider = provider.strip("/")
        clean_conn = connection_id.strip("/")
        clean_path = upstream_path.lstrip("/")
        url = (
            f"{self.settings.gateway_base_url}/"
            f"{clean_provider}/{clean_conn}/{clean_path}"
        )
        assert_sprites2_path(url)
        return url

    def _new_async_client(self, timeout_s: float = 30.0) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"timeout": httpx.Timeout(timeout_s)}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.AsyncClient(trust_env=False, **kwargs)

    async def gateway_request(
        self,
        method: str,
        provider: str,
        connection_id: str,
        upstream_path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        content: bytes | None = None,
        files: Any | None = None,
        data: dict[str, Any] | None = None,
        timeout_s: float = 30.0,
        include_sprites_version: bool = False,
    ) -> httpx.Response:
        """Issue an authenticated connector call via `http://sprite.internal/v1/gateway/...`.

        Strips any caller-supplied `Authorization` header so raw tokens can never
        be injected from inside the Sprite.
        """
        url = self.build_connector_url(provider, connection_id, upstream_path)
        clean_headers: dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                if k.lower() == "authorization":
                    continue
                clean_headers[k] = v
        if include_sprites_version:
            clean_headers["Sprites-Api-Version"] = SPRITES_API_VERSION
        async with self._new_async_client(timeout_s=timeout_s) as client:
            return await client.request(
                method.upper(),
                url,
                headers=clean_headers,
                params=params,
                json=json_body,
                content=content,
                files=files,
                data=data,
            )

    async def sprites_control_request(
        self,
        method: str,
        control_path: str,
        *,
        connection_id: str | None = None,
        base_url_override: str | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        content: bytes | None = None,
        timeout_s: float = 50.0,
    ) -> httpx.Response:
        """Issue a Sprites 2 control-plane call with mandatory `Sprites-Api-Version: 2026-12-01`."""
        if self.settings.dedicated:
            raise ValueError("Document service mode has no control-plane access")
        clean_path = control_path.lstrip("/")
        assert_sprites2_path(clean_path)

        req_headers = dict(headers or {})
        req_headers["Sprites-Api-Version"] = SPRITES_API_VERSION

        if base_url_override:
            url = f"{base_url_override.rstrip('/')}/{clean_path}"
            assert_sprites2_path(url)
            async with self._new_async_client(timeout_s=timeout_s) as client:
                return await client.request(
                    method.upper(),
                    url,
                    headers=req_headers,
                    params=params,
                    json=json_body,
                    content=content,
                )

        conn_id = await self.resolve_connection_id(
            "custom_api", connection_id or self.settings.custom_api_conn_id
        )
        return await self.gateway_request(
            method,
            "custom_api",
            conn_id,
            clean_path,
            headers=req_headers,
            params=params,
            json_body=json_body,
            content=content,
            timeout_s=timeout_s,
            include_sprites_version=True,
        )

    def default_parity_connectors(self) -> list[dict[str, Any]]:
        """Honest connector descriptors for Local Sandbox Parity mode."""
        base = self.settings.gateway_base_url
        return [
            {
                "provider": "box",
                "status": "parity_ready",
                "gateway_route": f"{base}/box/{self.settings.box_conn_id}",
                "scope": "root_readwrite (DELETE blocked)",
                "required": True,
            },
            {
                "provider": "gemini",
                "status": "parity_ready",
                "gateway_route": f"{base}/gemini/{self.settings.gemini_conn_id}",
                "scope": "generateContent (<500KB scrubbed excerpts only)",
                "required": False,
            },
            {
                "provider": "pinecone",
                "status": "parity_ready",
                "gateway_route": f"{base}/pinecone/{self.settings.pinecone_conn_id}",
                "scope": "query/upsert (X-Pinecone-Api-Version: 2026-10; DELETE blocked)",
                "required": False,
            },
            {
                "provider": "deepgram",
                "status": "parity_ready",
                "gateway_route": f"{base}/deepgram/{self.settings.deepgram_conn_id}",
                "scope": "HTTP /v1/listen & /v1/speak (<=32 MiB, no WebSocket)",
                "required": False,
            },
            {
                "provider": "github",
                "status": "parity_ready",
                "gateway_route": f"{base}/github/{self.settings.github_conn_id}",
                "scope": "read-only GET allowlist (/pulls, /issues, /commits)",
                "required": False,
            },
        ]

    async def discover_connectors(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Query `GET http://sprite.internal/v1/gateway/list` (10s cache) or return parity list."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._discovery_cache is not None
            and (now - self._discovery_cache[0]) < 10.0
        ):
            return self._discovery_cache[1]

        if self.settings.is_local_parity and self._transport is None:
            connectors = self.default_parity_connectors()
            self._discovered_connections = []
            self._discovery_cache = (now, connectors)
            return connectors

        url = f"{self.settings.gateway_base_url}/list"
        assert_sprites2_path(url)
        try:
            async with self._new_async_client(timeout_s=5.0) as client:
                resp = await client.get(
                    url,
                    headers={"Sprites-Api-Version": SPRITES_API_VERSION},
                )
            if resp.status_code == 200:
                payload = resp.json()
                raw_items: Any = payload
                if isinstance(payload, dict):
                    for key in ("connections", "connectors", "items", "data"):
                        if isinstance(payload.get(key), list):
                            raw_items = payload[key]
                            break
                discovered: list[dict[str, Any]] = []
                discovered_index: list[dict[str, str]] = []
                if isinstance(raw_items, list):
                    for item in raw_items:
                        if not isinstance(item, dict):
                            continue
                        provider = str(item.get("provider") or "unknown").strip().lower()
                        conn_id = str(
                            item.get("id")
                            or item.get("connection_id")
                            or item.get("slug")
                            or "default"
                        ).strip()
                        conn_name = str(item.get("name") or item.get("slug") or "").strip()
                        if self.settings.dedicated:
                            if provider != "custom_api" or conn_id != self.settings.custom_api_conn_id:
                                continue
                            discovered.append({
                                "provider": provider, "status": "connected",
                                "gateway_route": f"{self.settings.gateway_base_url}/custom_api",
                                "scope": "dedicated_chamber", "required": True,
                            })
                            continue
                        discovered.append(
                            {
                                "provider": provider,
                                "status": "connected",
                                "gateway_route": f"{self.settings.gateway_base_url}/{provider}/{conn_id}",
                                "scope": str(item.get("scope") or "gateway_scoped"),
                                "required": provider == "box",
                            }
                        )
                        discovered_index.append(
                            {
                                "provider": provider,
                                "id": conn_id,
                                "name": conn_name,
                            }
                        )
                if discovered:
                    self._discovered_connections = discovered_index
                    self._discovery_cache = (now, discovered)
                    return discovered
        except (httpx.HTTPError, ValueError):
            pass

        if self.settings.dedicated:
            return []
        fallback = self.default_parity_connectors()
        if not self.settings.is_local_parity:
            for item in fallback:
                item["status"] = "unconfigured"
        self._discovered_connections = []
        self._discovery_cache = (now, fallback)
        return fallback

    async def resolve_connection_id(
        self,
        provider: str,
        default: str | None = None,
    ) -> str:
        """Resolve live Sprites 2 connection ID from `/v1/gateway/list` (cached), else `default`."""
        fallback = (default or "default").strip() or "default"
        target_provider = provider.strip().lower()
        if self.settings.dedicated and target_provider == "custom_api":
            # Never let discovery redirect a document to an unrelated credential.
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", fallback):
                raise ValueError("Invalid Custom API connection ID")
            return fallback
        await self.discover_connectors()
        matches = [
            c for c in self._discovered_connections if c.get("provider") == target_provider
        ]
        if not matches:
            return fallback

        for entry in matches:
            if entry["id"] == fallback or (entry["name"] and entry["name"].lower() == fallback.lower()):
                return entry["id"]

        if target_provider != "custom_api":
            return matches[0]["id"]

        if len(matches) == 1:
            return matches[0]["id"]

        # Disambiguate multiple custom_api connections by hint substring (e.g. "broker" vs "sprites")
        hint_tokens = [tok for tok in re.split(r"[^a-z0-9]+", fallback.lower()) if tok]
        for entry in matches:
            haystack = f"{entry['id']} {entry['name']}".lower()
            if any(tok in haystack for tok in hint_tokens):
                return entry["id"]
        return fallback
