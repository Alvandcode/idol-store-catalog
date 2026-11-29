"""GitHub API client with SSRF protection, safe redirects and bounded downloads.

Security rules:
- HTTPS only, exact GitHub-owned host allowlist, standard TLS port only.
- Credentials are sent only to api.github.com, never release/CDN hosts.
- Redirect destinations are revalidated and cross-host credentials are stripped.
- Downloads are size-capped while streaming (at most one byte over the cap).
"""
from __future__ import annotations

import json
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import USER_AGENT
from .config import API_CALL_BUDGET_PER_APP, DOWNLOAD_TIMEOUT_SECONDS, HTTP_RETRIES, MAX_REDIRECTS

_ALLOWED_HOSTS = {
    "github.com",
    "www.github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "codeload.github.com",
}
_CHUNK = 1024 * 1024


class GitHubError(RuntimeError):
    pass


class RateLimitError(GitHubError):
    pass


class SSRFBlocked(GitHubError):
    pass


def validate_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlocked("Malformed URL blocked") from exc
    if parsed.scheme != "https":
        raise SSRFBlocked(f"Non-HTTPS URL blocked: {url[:120]}")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlocked("URL credentials are not allowed")
    if port not in (None, 443):
        raise SSRFBlocked("Non-standard HTTPS port blocked")
    if parsed.fragment:
        raise SSRFBlocked("URL fragments are not allowed")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        raise SSRFBlocked(f"Host not allowed: {host}")
    return url


def repo_ref(value: str) -> str:
    """Accept 'owner/repo' or full GitHub URL; return a normalized repo name."""
    value = str(value).strip().rstrip("/")
    if value.lower().startswith(("http://", "https://")) or "github.com" in value.split("/")[0]:
        parsed = urllib.parse.urlparse(value if "://" in value else "https://" + value)
        if (parsed.hostname or "").lower() != "github.com":
            raise SSRFBlocked("Only github.com repositories are supported")
        parts = [p for p in parsed.path.split("/") if p and p not in ("tree", "releases", "tag")]
    else:
        parts = [p for p in value.split("/") if p]
    if len(parts) >= 2:
        owner, name = parts[0], parts[1]
        if owner in (".", "..") or name in (".", ".."):
            raise GitHubError("Repository path traversal segments are not allowed")
        candidate = f"{owner}/{name}"
        if candidate.endswith(".git"):
            candidate = candidate[:-4]
            name = candidate.split("/", 1)[1]
        import re
        if (
            owner not in (".", "..")
            and name not in (".", "..")
            and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", candidate)
        ):
            return candidate
    raise GitHubError(f"Unsupported GitHub repository reference: {value[:120]}")


class GitHubClient:
    def __init__(self, token: str | None = None, api_call_budget: int = API_CALL_BUDGET_PER_APP):
        self.token = token or ""
        self.calls = 0
        self.api_call_budget = max(1, int(api_call_budget))
        self._api_budget_lock = threading.Lock()

    def _consume_api_call(self) -> None:
        """Atomically account for one outbound GitHub REST request attempt."""
        with self._api_budget_lock:
            if self.calls >= self.api_call_budget:
                raise RateLimitError(
                    f"Per-app GitHub API call budget exhausted ({self.api_call_budget})"
                )
            self.calls += 1

    def _headers(self, binary: bool, host: str | None = None) -> dict:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/octet-stream" if binary else "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token and (host or "").lower() == "api.github.com":
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _open(self, url: str, binary: bool):
        validate_url(url)
        host = urllib.parse.urlsplit(url).hostname
        req = urllib.request.Request(url, headers=self._headers(binary, host))
        opener = urllib.request.build_opener(_SafeRedirectHandler(self))
        return opener.open(req, timeout=DOWNLOAD_TIMEOUT_SECONDS)

    def request(self, url: str, *, binary: bool = False, max_bytes: int | None = None) -> bytes:
        validate_url(url)
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        last_error: Exception | None = None
        for attempt in range(HTTP_RETRIES + 1):
            # Count every outbound REST attempt, including retries.
            if host == "api.github.com":
                self._consume_api_call()
            try:
                with self._open(url, binary) as response:
                    data = bytearray()
                    while True:
                        read_size = _CHUNK
                        if max_bytes is not None:
                            remaining = max_bytes - len(data)
                            read_size = min(_CHUNK, max(1, remaining + 1))
                        part = response.read(read_size)
                        if not part:
                            break
                        data.extend(part)
                        if max_bytes is not None and len(data) > max_bytes:
                            raise GitHubError(f"Download exceeded limit of {max_bytes} bytes")
                    return bytes(data)
            except urllib.error.HTTPError as exc:
                if exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0":
                    reset = exc.headers.get("X-RateLimit-Reset")
                    wait = max(0, int(reset) - int(time.time()) + 1) if reset else 60
                    raise RateLimitError(f"GitHub API rate limit hit; resets in ~{wait}s") from exc
                if exc.code in (500, 502, 503, 504) and attempt < HTTP_RETRIES:
                    time.sleep(2 * (attempt + 1))
                    last_error = exc
                    continue
                raise GitHubError(f"HTTP {exc.code} for {url[:120]}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt < HTTP_RETRIES:
                    time.sleep(2 * (attempt + 1))
                    last_error = exc
                    continue
                raise GitHubError(f"Network error for {url[:120]}: {exc}") from exc
        raise GitHubError(f"Request failed: {url[:120]}") from last_error

    def api_json(self, path: str) -> Any:
        url = f"https://api.github.com{path}"
        return json.loads(self.request(url).decode("utf-8"))

    def download(self, url: str, max_bytes: int) -> bytes:
        return self.request(url, binary=True, max_bytes=max_bytes)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Cap redirects and account for API redirects without leaking credentials."""
    max_redirections = MAX_REDIRECTS

    def __init__(self, client: GitHubClient):
        super().__init__()
        self.client = client

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
        if new_host == "api.github.com":
            self.client._consume_api_call()
        count = getattr(req, "_idol_redirect_count", 0)
        if count >= self.max_redirections:
            raise GitHubError("Too many redirects")
        redirected = urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl
        )
        if redirected is not None:
            old_host = (urllib.parse.urlsplit(req.full_url).hostname or "").lower()
            if old_host != new_host:
                redirected.remove_header("Authorization")
            redirected._idol_redirect_count = count + 1
        return redirected
