"""Runtime fetch + cache of the AWS Well-Architected custom lens.

AWS content is never stored in this repo. It is fetched from the public
aws-samples lens (MIT-0) and cached under the user cache dir.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LENS_URL = (
    "https://raw.githubusercontent.com/aws-samples/sample-well-architected-custom-lens/"
    "main/well-architected-framework/well-architected-framework.json"
)
LICENSE = "MIT-0"
DEFAULT_TTL = 7 * 86400
CONNECT_TIMEOUT = 5
READ_TIMEOUT = 20
MAX_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 3
_RISK_RE = re.compile(
    r"Level of risk exposed if this best practice is not established:\**\s*([A-Za-z]+)"
)
_BP_RE = re.compile(r"([A-Z]+)(\d{2})-BP(\d{2})\Z")
_Q_RE = re.compile(r"([A-Z]+)\d{2}\Z")
_DOC_URL_RE = re.compile(r"https://docs\.aws\.amazon\.com/[A-Za-z0-9._~/#%-]*\Z")


class WAError(Exception):
    """User-facing failure (no cache and offline, bad lens, ...)."""


class FetchError(WAError):
    """Network-level failure."""


@dataclass
class BP:
    id: str
    title: str
    url: str
    description: str
    question_id: str
    pillar: str
    risk: str | None = None


@dataclass
class Question:
    id: str
    title: str
    description: str
    risk_rules: list[dict[str, str]]
    pillar: str
    bps: list[BP] = field(default_factory=list)


@dataclass
class Lens:
    name: str
    description: str
    questions: list[Question]

    def bps(self) -> list[BP]:
        return [bp for q in self.questions for bp in q.bps]


@dataclass
class Fetched:
    """Body plus provenance of one cached/fetched document."""

    body: str
    source: str
    fetched_at: float
    stale: bool = False
    note: str = ""


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "infragraph" / "wa"


def http_get(url: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    """GET with connect 5s / read 20s timeouts. Raises FetchError."""
    for _ in range(MAX_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise FetchError(f"refusing non-https url: {url}")
        conn = http.client.HTTPSConnection(
            parts.hostname,
            parts.port or 443,
            timeout=CONNECT_TIMEOUT,
            context=ssl.create_default_context(),
        )
        try:
            conn.connect()
            if conn.sock is not None:
                conn.sock.settimeout(READ_TIMEOUT)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            conn.request("GET", path, headers={"User-Agent": "infragraph-slicer", **headers})
            resp = conn.getresponse()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in (301, 302, 303, 307, 308) and "location" in hdrs:
                url = urllib.parse.urljoin(url, hdrs["location"])
                continue
            body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise FetchError(f"response too large: {url}")
            return resp.status, hdrs, body
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            raise FetchError(f"{type(exc).__name__} fetching {url}: {exc}") from exc
        finally:
            conn.close()
    raise FetchError(f"too many redirects: {url}")


def _key(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _read_cache(path: Path) -> tuple[str, dict[str, Any]] | None:
    meta_path = path.with_suffix(path.suffix + ".meta")
    try:
        meta = json.loads(meta_path.read_text())
        return path.read_text(encoding="utf-8"), meta
    except (OSError, ValueError):
        return None


def _write_cache(path: Path, body: bytes, meta: dict[str, Any]) -> None:
    _atomic_write(path, body)
    _atomic_write(path.with_suffix(path.suffix + ".meta"), json.dumps(meta).encode())


def _fmt(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%MZ")


def fetch_cached(
    url: str,
    *,
    subdir: str,
    offline: bool = False,
    refresh: bool = False,
    ttl: float = DEFAULT_TTL,
    now: float | None = None,
) -> Fetched:
    """Fetch url through the cache. TTL, ETag/Last-Modified, offline fallback."""
    t = time.time() if now is None else now
    path = cache_dir() / subdir / _key(url)
    cached = _read_cache(path)
    if cached is not None:
        body, meta = cached
        age = t - float(meta.get("fetched_at", 0))
        if offline:
            stale = age > ttl
            note = f"stale, fetched {_fmt(meta['fetched_at'])}" if stale else ""
            return Fetched(body, url, meta["fetched_at"], stale, note)
        if not refresh and age <= ttl:
            return Fetched(body, url, meta["fetched_at"])
    elif offline:
        raise WAError(f"offline and no cache for {url}; run once online (or pass --lens PATH)")
    headers: dict[str, str] = {}
    if cached is not None:
        meta = cached[1]
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        if meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]
    try:
        status, hdrs, data = http_get(url, headers)
        if status == 200:
            meta = {
                "url": url,
                "etag": hdrs.get("etag"),
                "last_modified": hdrs.get("last-modified"),
                "fetched_at": t,
            }
            _write_cache(path, data, meta)
            return Fetched(data.decode("utf-8", "replace"), url, t)
        if status == 304 and cached is not None:
            meta = {**cached[1], "fetched_at": t}
            _write_cache(path, cached[0].encode(), meta)
            return Fetched(cached[0], url, t)
        raise FetchError(f"HTTP {status} fetching {url}")
    except FetchError as exc:
        if cached is None:
            raise WAError(f"{exc} (no cache to fall back on)") from exc
        ts = cached[1]["fetched_at"]
        return Fetched(cached[0], url, ts, True, f"stale, fetched {_fmt(ts)}")


def parse_lens(raw: str) -> Lens:
    try:
        data = json.loads(raw)
        questions: list[Question] = []
        for pillar in data["pillars"]:
            for q in pillar["questions"]:
                m = _Q_RE.fullmatch(q["id"]) if isinstance(q["id"], str) else None
                if not m:
                    raise ValueError(f"unexpected question id {str(q['id'])[:40]!r}")
                code = m.group(1)
                qq = Question(
                    q["id"], q["title"], q.get("description", ""),
                    [
                        {"condition": r.get("condition", ""), "risk": r.get("risk", "")}
                        for r in q.get("riskRules", [])
                    ],
                    code,
                )
                for c in q.get("choices", []):
                    bp_id = c["id"].replace("_", "-")
                    if not _BP_RE.fullmatch(bp_id):
                        continue  # "none of these" style choices
                    res = dict(c.get("helpfulResource", {}))
                    if not _DOC_URL_RE.fullmatch(str(res.get("url", ""))):
                        res["url"] = ""  # only AWS docs links are passed into a session
                    qq.bps.append(
                        BP(bp_id, c["title"], res.get("url", ""), res.get("displayText", ""),
                           q["id"], code)
                    )
                questions.append(qq)
        return Lens(data.get("name", "unknown"), data.get("description", ""), questions)
    except (KeyError, TypeError, ValueError) as exc:
        raise WAError(f"lens is not a valid Well-Architected lens: {exc!r}") from exc


@dataclass
class LensResult:
    lens: Lens
    source: str
    fetched_at: float | None
    stale: bool
    note: str


def load_lens(
    source: str | None = None,
    *,
    offline: bool = False,
    refresh: bool = False,
    ttl: float = DEFAULT_TTL,
    now: float | None = None,
) -> LensResult:
    src = source or LENS_URL
    if src.startswith("https://"):
        f = fetch_cached(src, subdir="lens", offline=offline, refresh=refresh, ttl=ttl, now=now)
        return LensResult(parse_lens(f.body), src, f.fetched_at, f.stale, f.note)
    if "://" in src:
        raise WAError("--lens URL must be https")
    p = Path(src)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise WAError(f"cannot read lens {src}: {exc}") from exc
    return LensResult(parse_lens(raw), str(p), p.stat().st_mtime, False, "pinned local file")


def doc_url(bp: BP) -> str | None:
    if not bp.url.startswith("https://docs.aws.amazon.com/") or not bp.url.endswith(".html"):
        return None
    return bp.url[: -len(".html")] + ".md"


def extract_risk(md: str) -> str | None:
    m = _RISK_RE.search(md)
    return m.group(1).capitalize() if m else None


def fill_risks(
    bps: list[BP],
    *,
    offline: bool = False,
    refresh: bool = False,
    ttl: float = DEFAULT_TTL,
    now: float | None = None,
) -> list[str]:
    """Lazily fetch doc pages for exactly these BPs; set bp.risk. Returns warnings."""
    warnings: list[str] = []

    def one(bp: BP) -> str | None:
        url = doc_url(bp)
        if url is None:
            return None
        try:
            f = fetch_cached(url, subdir="docs", offline=offline, refresh=refresh, ttl=ttl, now=now)
        except WAError as exc:
            return f"{bp.id}: risk unavailable ({exc})"
        bp.risk = extract_risk(f.body)
        if bp.risk is None:
            return f"{bp.id}: no risk level found on doc page"
        return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        for w in pool.map(one, bps):
            if w:
                warnings.append(w)
    return warnings
