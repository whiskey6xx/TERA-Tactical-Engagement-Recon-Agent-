"""The public web, cached and small.

The 0.1 build had one DuckDuckGo HTML scrape capped at three calls per run.
That is not research; it is a title list. This module is the layer the campaign
can actually use:

    search()   structured results from a pluggable provider, cached on disk
    fetch()    readable text from a page, capped and sanitized
    nvd()      CVE lookup with version filtering and a rate limit
    cve()      local cache + NVD fallback

Rules that keep it usable on a Deck and honest about the operator's link:

- every call is cached by URL/query under `vault/kb/research/cache/`;
- search results expire after 7 days, pages after 30, CVEs after 7;
- fetches are capped at 40 KB of text and stripped of scripts/styles;
- private, loopback and link-local addresses are refused: research must never
  become a request to the target;
- a failure returns [] / a short error string, never an exception the caller
  has to catch around a campaign.

The one non-obvious choice: search snippets are preferred over full pages for
planning. A 9B does not need ten thousand words of a blog post; it needs the
credential, the CVE id and the URL it came from.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import requests

from . import config

UA = "Mozilla/5.0 (compatible; TERA-NOVA research; +https://localhost)"

SEARCH_TTL = 7 * 24 * 3600
PAGE_TTL = 30 * 24 * 3600
CVE_TTL = 7 * 24 * 3600
MAX_TEXT = 40_000
NVD_INTERVAL = 6.5          # NVD allows 5 requests / 30 s without a key


def _root() -> Path:
    return config.VAULT_DIR / "kb" / "research"


def _cache_dir() -> Path:
    path = _root() / "cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


def disabled() -> bool:
    return os.environ.get("TERANOVA_NO_RESEARCH", "").strip().lower() in (
        "1", "true", "yes", "on")


def _key(kind: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:24]
    return f"{kind}-{digest}.json"


def _cache_get(name: str, ttl: int) -> Any | None:
    path = _cache_dir() / name
    try:
        if time.time() - path.stat().st_mtime > ttl:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _cache_put(name: str, data: Any) -> None:
    path = _cache_dir() / name
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def _safe_url(url: str) -> str:
    """Refuse a URL that points back at the operator's own network.

    Research is a public-web operation. A model-supplied URL must not become an
    SSRF against the engagement target or the router's admin page.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return url                    # unresolved: let the request fail, it is not local
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return ""
    return url


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "template", "iframe"}
    BLOCK = {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "pre",
             "section", "article", "table", "ul", "ol"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title = ""
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in self.SKIP:
            self._skip += 1
        elif tag in self.BLOCK:
            self.parts.append("\n")
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        elif tag in self.BLOCK:
            self.parts.append("\n")
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title += data.strip() + " "
        self.parts.append(data)

    def text(self) -> str:
        raw = "".join(self.parts)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def fetch(url: str, limit: int = MAX_TEXT) -> dict:
    """Fetch one public page as readable text. Never raises."""
    safe = _safe_url(url)
    if not safe:
        return {"url": url, "title": "", "text": "", "error": "refused: not a public URL"}
    if disabled():
        return {"url": url, "title": "", "text": "", "error": "research disabled"}
    cache_name = _key("page", safe)
    cached = _cache_get(cache_name, PAGE_TTL)
    if cached is not None:
        return cached
    target = safe
    if "github.com" in target and "/blob/" in target:
        target = target.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
    try:
        response = requests.get(target, headers={"User-Agent": UA},
                                timeout=20, allow_redirects=True)
        response.raise_for_status()
        content_type = (response.headers.get("content-type") or "").lower()
        if "pdf" in content_type:
            text = _pdf_text(response.content)
            title = ""
        else:
            parser = _Text()
            parser.feed(response.text[:400_000])
            text = parser.text()
            title = " ".join(parser.title.split())
    except requests.RequestException as exc:
        result = {"url": url, "title": "", "text": "",
                  "error": f"{type(exc).__name__}: {exc}"[:160]}
        _cache_put(cache_name, result)
        return result
    text = text[:limit]
    result = {"url": response.url, "title": title[:200], "text": text, "error": ""}
    _cache_put(cache_name, result)
    return result


def _pdf_text(blob: bytes) -> str:
    """Best-effort PDF text: pdftotext if present, else nothing."""
    import shutil
    import subprocess
    import tempfile

    binary = shutil.which("pdftotext")
    if not binary:
        return ""
    try:
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as handle:
            handle.write(blob)
            path = handle.name
        out = subprocess.run([binary, "-layout", "-nopgbrk", path, "-"],
                             capture_output=True, text=True, timeout=20, check=False)
        return out.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""
    finally:
        try:
            os.unlink(path)  # type: ignore[possibly-undefined]
        except (OSError, UnboundLocalError):
            pass


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------
_DDG_RESULT = re.compile(
    r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_DDG_SNIPPET = re.compile(
    r'class="result__snippet"[^>]*>(.*?)</a>', re.S | re.I)
_TAG = re.compile(r"<[^>]+>")


def _strip(text: str) -> str:
    return html.unescape(_TAG.sub("", text or "")).strip()


def _ddg(query: str, limit: int) -> list[dict]:
    response = requests.post(
        "https://html.duckduckgo.com/html/",
        data={"q": query},
        headers={"User-Agent": UA},
        timeout=25,
    )
    response.raise_for_status()
    html_text = response.text
    snippets = [_strip(match.group(1)) for match in _DDG_SNIPPET.finditer(html_text)]
    results = []
    for index, match in enumerate(_DDG_RESULT.finditer(html_text)):
        href, title = match.group(1), _strip(match.group(2))
        if not title or not href.startswith("http"):
            continue
        # DDG wraps links in /l/?uddg=...; unwrap when possible
        parsed = urllib.parse.urlparse(href)
        if "duckduckgo.com" in parsed.netloc and parsed.path.startswith("/l/"):
            target = urllib.parse.parse_qs(parsed.query).get("uddg", [""])[0]
            href = urllib.parse.unquote(target) or href
        results.append({
            "title": title[:160],
            "url": href[:300],
            "snippet": (snippets[index] if index < len(snippets) else "")[:400],
            "source": "duckduckgo",
        })
        if len(results) >= limit:
            break
    return results


def _searx(query: str, limit: int) -> list[dict]:
    base = os.environ.get("TERA_SEARX_URL", "").rstrip("/")
    if not base:
        return []
    response = requests.get(f"{base}/search",
                            params={"q": query, "format": "json"},
                            headers={"User-Agent": UA}, timeout=25)
    response.raise_for_status()
    out = []
    for item in (response.json().get("results") or [])[:limit]:
        out.append({
            "title": str(item.get("title") or "")[:160],
            "url": str(item.get("url") or "")[:300],
            "snippet": str(item.get("content") or "")[:400],
            "source": "searx",
        })
    return out


def search(query: str, limit: int = 8) -> list[dict]:
    """Search the public web. Cached; falls back to an empty list twice."""
    query = " ".join(str(query or "").split())
    if len(query) < 3 or disabled():
        return []
    cache_name = _key("search", f"{limit}:{query}")
    cached = _cache_get(cache_name, SEARCH_TTL)
    if cached is not None:
        return cached
    providers = []
    if os.environ.get("TERA_SEARX_URL"):
        providers.append(_searx)
    providers.append(_ddg)
    for provider in providers:
        try:
            results = provider(query, limit)
        except Exception:  # noqa: BLE001 - one provider must not kill research
            continue
        if results:
            _cache_put(cache_name, results)
            return results
    return []


# ---------------------------------------------------------------------------
# CVEs
# ---------------------------------------------------------------------------
_NVD_LOCK = {"at": 0.0}


def nvd(keyword: str, limit: int = 20) -> list[dict]:
    """Look up CVEs by product/version keyword through the NVD 2.0 API.

    The free API allows five requests per 30 seconds. This waits rather than
    hammering it, and caches for a week. A failure is [] - the local mirror is
    still available through `exploit_search`.
    """
    keyword = " ".join(str(keyword or "").split())
    if len(keyword) < 3 or disabled():
        return []
    cache_name = _key("nvd", keyword)
    cached = _cache_get(cache_name, CVE_TTL)
    if cached is not None:
        return cached
    wait = NVD_INTERVAL - (time.time() - _NVD_LOCK["at"])
    if wait > 0:
        time.sleep(min(wait, NVD_INTERVAL))
    _NVD_LOCK["at"] = time.time()
    try:
        response = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": keyword, "resultsPerPage": limit},
            headers={"User-Agent": UA}, timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError):
        return []
    out = []
    for item in payload.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = str(cve.get("id") or "")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        text = next((d.get("value") for d in descriptions
                     if d.get("lang") == "en"), "")
        metrics = cve.get("metrics") or {}
        score, severity = 0.0, ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            rows = metrics.get(key) or []
            if rows:
                data = rows[0].get("cvssData") or {}
                score = float(data.get("baseScore") or 0)
                severity = str(data.get("baseSeverity") or rows[0].get("baseSeverity") or "")
                break
        refs = [r.get("url") for r in (cve.get("references") or []) if r.get("url")]
        out.append({
            "id": cve_id,
            "description": str(text)[:500],
            "score": score,
            "severity": severity,
            "published": str(cve.get("published") or "")[:10],
            "references": refs[:4],
        })
    _cache_put(cache_name, out)
    return out


def cve_for(product: str, version: str = "") -> list[dict]:
    """CVEs for a product/version, preferring exact version mentions."""
    query = " ".join(part for part in (product, version) if part).strip()
    queries = [query]
    if "sonicwall" in product.lower() and "sonicos" not in product.lower():
        queries.append("SonicOS")
    rows = []
    seen = set()
    for one_query in queries:
        for row in nvd(one_query, limit=50):
            if row.get("id") not in seen:
                seen.add(row.get("id"))
                rows.append(row)
    if version:
        exact = [row for row in rows if version in row.get("description", "")]
        if exact:
            rows = exact
    # NVD keyword search is relevance-ordered and returns decades-old hits
    # first. An operator looking up a current SonicWall needs the current CVEs.
    return sorted(rows, key=lambda row: (str(row.get("published") or ""),
                                         float(row.get("score") or 0)),
                  reverse=True)


# ---------------------------------------------------------------------------
# search helpers
# ---------------------------------------------------------------------------
def queries_for(subject: str) -> list[str]:
    subject = " ".join(str(subject or "").split())[:120]
    if not subject:
        return []
    return [
        f"{subject} default admin password",
        f"{subject} authentication bypass exploit",
        f"{subject} CVE vulnerabilities",
        f"{subject} admin manual login",
    ]


def research_snippets(subject: str, limit: int = 3) -> tuple[list[dict], str]:
    """Run the query set and return (results, a compact text block)."""
    seen: set[str] = set()
    rows: list[dict] = []
    for query in queries_for(subject):
        for result in search(query, limit=4):
            if result["url"] in seen:
                continue
            seen.add(result["url"])
            rows.append(result)
            if len(rows) >= limit * 4:
                break
        if len(rows) >= limit * 4:
            break
    lines = [f"- {row['title']} — {row['url']}"
             + (f"\n    {row['snippet']}" if row.get("snippet") else "")
             for row in rows[:limit * 4]]
    return rows, "\n".join(lines)


__all__ = ["cve_for", "disabled", "fetch", "nvd", "queries_for",
           "research_snippets", "search"]
