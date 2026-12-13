#!/usr/bin/env python3
"""Integrity checks for the loadbench.dev static site and the repository Markdown.

Python 3 standard library only. Run from anywhere:

    python3 scripts/check-site.py [--root PATH] [--warn-anchors] [--quiet]

Exit status is 0 when every check passes, 1 when any check fails, and 2 on usage
errors. Warnings never change the exit status.

Checks
------
1. Byte parity: ``docs/site/schemas/v1.json`` == ``schemas/loadbench-spec.v1.json``
   and ``docs/site/install.sh`` == ``install.sh``.
2. ``docs/site/_headers`` (Cloudflare Pages) sets a strict Content-Security-Policy
   (``default-src 'none'``, ``frame-ancestors 'none'``, ``base-uri 'none'``, and no
   unsafe or broad sources: ``'unsafe-inline'``, ``'unsafe-eval'``,
   ``'unsafe-hashes'``, ``'wasm-unsafe-eval'``, ``data:``, ``blob:``,
   ``filesystem:``, ``http:``, ``https:`` or any wildcard such as ``*`` or
   ``*.example.com``) and the other security headers for ``/*`` (including
   ``X-Frame-Options: DENY``); serves ``/install.sh`` as ``text/plain``; and serves
   every ``docs/site/schemas/*.json`` file as JSON with
   ``Access-Control-Allow-Origin: *``.
3. Every ``docs/site/**/*.html`` page is well-formed (balanced tags, checked with
   ``html.parser``) and has: ``<html lang>``, a ``<meta http-equiv=
   "Content-Security-Policy">`` inside ``<head>``, before the first ``<link>`` or
   ``<style>`` (a policy only governs resources requested after it), equal to the
   ``_headers`` policy minus the directives ``<meta>`` cannot carry
   (``frame-ancestors``, ``report-uri``, ``sandbox``), a ``<title>``, exactly one ``<h1>``, no skipped heading levels,
   one ``<main id="main">`` landmark plus ``<header>``/``<footer>``, a skip link
   to ``#main``, labelled ``<nav>`` elements, ``alt`` on every ``<img>``, a
   ``<label for>`` for every ``<input>``/``<select>``/``<textarea>``, unique
   ``id`` values, and no ``<script>``, ``<style>``, ``style=`` or ``on*=``
   attributes (the CSP would block them).
4. Every internal ``href``/``src`` in the site HTML resolves to a file inside
   ``docs/site`` (a directory resolves to its ``index.html``), and every
   ``#fragment`` exists as an ``id`` in the target page. Links to
   ``https://github.com/rkl1975/loadbench/{blob,tree}/main/<path>`` must name a
   path that exists in this checkout. Site links must be relative;
   root-absolute paths (``/x``) are allowed only in ``404.html``, which Cloudflare
   Pages serves at arbitrary depths.
5. ``README.md`` and ``SECURITY.md`` exist, and relative links in them and in
   ``docs/**/*.md`` (excluding ``docs/site``) resolve to files or directories inside the
   repository. ``#anchor`` fragments that point into Markdown files are checked
   against GitHub's heading-slug rules (and explicit ``<a id|name>`` anchors).

Historical records (``docs/adr/**`` and ``docs/audits/**``)
-------------------------------------------------------------
ADRs and audit reports are immutable records and must not be edited to chase
later renames, but they are still published and still read. So they are NOT
excluded: a link from them to a missing file is an error like anywhere else
(fix it by restoring or redirecting the target, not by editing the record).
Only their ``#anchor`` fragments are downgraded to warnings, because headings in
the documents they cite legitimately change over time.

``--warn-anchors`` downgrades every Markdown anchor failure to a warning (for
example if GitHub's slug rules ever disagree with this implementation).
"""

from __future__ import annotations

import argparse
import html
import re
import sys
import unicodedata
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


class Report:
    def __init__(self, quiet: bool = False) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.quiet = quiet

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")

    def warn(self, where: str, msg: str) -> None:
        self.warnings.append(f"{where}: {msg}")

    def info(self, msg: str) -> None:
        if not self.quiet:
            print(msg)


def rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


EXTERNAL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")  # http:, https:, mailto:, data:, ...
# Site pages link to repository files through GitHub URLs on main; those must exist in this checkout.
REPO_BLOB_URL = re.compile(r"^https://github\.com/rkl1975/loadbench/(?:blob|tree)/main/([^?#]+)")


# ---------------------------------------------------------------------------
# 1. Byte parity
# ---------------------------------------------------------------------------

PARITY_PAIRS = [
    ("schemas/loadbench-spec.v1.json", "docs/site/schemas/v1.json"),
    ("install.sh", "docs/site/install.sh"),
]


def check_parity(root: Path, rep: Report) -> None:
    for src_rel, copy_rel in PARITY_PAIRS:
        src, copy = root / src_rel, root / copy_rel
        if not src.is_file():
            rep.error(src_rel, "source file is missing")
            continue
        if not copy.is_file():
            rep.error(copy_rel, f"missing; create it with: cp {src_rel} {copy_rel}")
            continue
        a, b = src.read_bytes(), copy.read_bytes()
        if a == b:
            rep.info(f"ok   parity {copy_rel} == {src_rel} ({len(a)} bytes)")
            continue
        offset = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        rep.error(
            copy_rel,
            f"differs from {src_rel} (sizes {len(b)} vs {len(a)}, first difference at byte {offset}); "
            f"refresh with: cp {src_rel} {copy_rel}",
        )


# ---------------------------------------------------------------------------
# 2. _headers
# ---------------------------------------------------------------------------

META_UNSUPPORTED_DIRECTIVES = {"frame-ancestors", "report-uri", "sandbox"}
# Sources that defeat a strict policy. Any source containing "*" (a bare wildcard,
# "*.example.com", "https://*", "example.com:*") is rejected separately.
BAD_CSP_SOURCES = {
    "'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'wasm-unsafe-eval'",
    "data:", "blob:", "filesystem:", "http:", "https:",
}


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in out:  # browsers honour the first occurrence only
            out[name] = tokens[1:]
    return out


def parse_headers_file(text: str) -> list[tuple[str, list[tuple[str, str]]]]:
    rules: list[tuple[str, list[tuple[str, str]]]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            rules.append((raw.strip(), []))
            continue
        if not rules:
            raise ValueError(f"header line before any path: {raw.strip()!r}")
        name, sep, value = raw.strip().partition(":")
        if not sep:
            raise ValueError(f"malformed header line: {raw.strip()!r}")
        rules[-1][1].append((name.strip().lower(), value.strip()))
    return rules


def header_values(rules, path: str, name: str) -> list[str]:
    return [v for p, hs in rules if p == path for n, v in hs if n == name]


def check_headers(site: Path, root: Path, rep: Report) -> dict[str, list[str]] | None:
    hfile = site / "_headers"
    where = rel(hfile, root)
    if not hfile.is_file():
        rep.error(where, "missing (Cloudflare Pages response headers)")
        return None
    try:
        rules = parse_headers_file(hfile.read_text(encoding="utf-8"))
    except ValueError as exc:
        rep.error(where, str(exc))
        return None

    csps = header_values(rules, "/*", "content-security-policy")
    if len(csps) != 1:
        rep.error(where, f"expected exactly one Content-Security-Policy for /*, found {len(csps)}")
        return None
    csp = parse_csp(csps[0])
    if csp.get("default-src") != ["'none'"]:
        rep.error(where, "Content-Security-Policy must set default-src 'none'")
    if csp.get("frame-ancestors") != ["'none'"]:
        rep.error(where, "Content-Security-Policy must set frame-ancestors 'none'")
    if csp.get("base-uri") != ["'none'"]:
        rep.error(where, "Content-Security-Policy must set base-uri 'none'")
    for directive, sources in csp.items():
        bad = [s for s in sources if s.lower() in BAD_CSP_SOURCES or "*" in s]
        if bad:
            rep.error(where, f"Content-Security-Policy {directive} allows {' '.join(bad)}")
    if "script-src" in csp and csp["script-src"] != ["'none'"]:
        rep.error(where, "the site ships no JavaScript; script-src must be absent or 'none'")

    required = {
        "x-content-type-options": lambda v: v.lower() == "nosniff",
        "x-frame-options": lambda v: v.upper() == "DENY",  # legacy browsers ignore frame-ancestors
        "referrer-policy": lambda v: v.lower() == "no-referrer",
        "permissions-policy": lambda v: bool(v),
        "strict-transport-security": lambda v: re.search(r"max-age=(\d+)", v) is not None
        and int(re.search(r"max-age=(\d+)", v).group(1)) >= 31536000,
        "cross-origin-opener-policy": lambda v: v.lower() == "same-origin",
    }
    for name, ok in required.items():
        vals = header_values(rules, "/*", name)
        if len(vals) != 1 or not ok(vals[0]):
            rep.error(where, f"/* must set a valid {name} header (found {vals or 'none'})")

    ctype = header_values(rules, "/install.sh", "content-type")
    if ctype != ["text/plain; charset=utf-8"]:
        rep.error(where, f"/install.sh must be served as 'text/plain; charset=utf-8' (found {ctype or 'none'})")

    schema_dir = site / "schemas"
    for js in sorted(schema_dir.glob("*.json")) if schema_dir.is_dir() else []:
        url = "/" + rel(js, site)
        ct = header_values(rules, url, "content-type")
        if len(ct) != 1 or ct[0].split(";")[0].strip().lower() not in ("application/schema+json", "application/json"):
            rep.error(where, f"{url} must have a JSON Content-Type rule (found {ct or 'none'})")
        acao = header_values(rules, url, "access-control-allow-origin")
        if acao != ["*"]:
            rep.error(where, f"{url} must set Access-Control-Allow-Origin: * (found {acao or 'none'})")

    for path, _ in rules:
        if path.startswith("/schemas/") and "*" in path:
            rep.error(where, f"rule {path!r} would also match schemas/index.html; list schema files explicitly")

    if not any(e.startswith(where) for e in rep.errors):
        rep.info(f"ok   {where}: strict CSP and security headers")
    return csp


# ---------------------------------------------------------------------------
# 3 + 4. Site HTML
# ---------------------------------------------------------------------------

VOID_ELEMENTS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
    "source", "track", "wbr",
}
FORM_CONTROLS = {"input", "select", "textarea"}
URL_ATTRS = {("a", "href"), ("link", "href"), ("img", "src"), ("script", "src"), ("source", "src"),
             ("iframe", "src"), ("form", "action"), ("area", "href"), ("video", "src"), ("audio", "src")}


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, int]] = []
        self.problems: list[str] = []
        self.lang: str | None = None
        self.meta_csp: list[str] = []
        self.meta_csp_pos: list[tuple[int, int, bool]] = []  # (element index, line, inside <head>)
        self.first_resource: tuple[int, int, str] | None = None  # first <link>/<style>: (index, line, tag)
        self.element_index = 0
        self.has_title = False
        self.headings: list[tuple[int, int]] = []  # (level, line)
        self.mains: list[dict[str, str | None]] = []
        self.landmarks: set[str] = set()
        self.navs: list[dict[str, str | None]] = []
        self.ids: dict[str, int] = {}
        self.label_for: set[str] = set()
        self.controls: list[tuple[str, str | None, int]] = []
        self.links: list[tuple[str, str, int]] = []  # (tag, url, line)
        self.first_link: str | None = None
        self.aria_current_page = 0
        self.saw_doctype = False

    def handle_decl(self, decl: str) -> None:
        if decl.lower().strip() == "doctype html":
            self.saw_doctype = True

    def _start(self, tag: str, attrs: list[tuple[str, str | None]], self_closing: bool) -> None:
        line = self.getpos()[0]
        a = {k.lower(): v for k, v in attrs}
        self.element_index += 1
        if tag in ("link", "style") and self.first_resource is None:
            self.first_resource = (self.element_index, line, tag)
        if tag in ("script", "style"):
            self.problems.append(f"line {line}: <{tag}> is not allowed (blocked by the CSP; use assets/site.css)")
        for k in a:
            if k == "style":
                self.problems.append(f"line {line}: inline style= attribute on <{tag}> (blocked by the CSP)")
            elif k.startswith("on"):
                self.problems.append(f"line {line}: inline event handler {k}= on <{tag}> (blocked by the CSP)")
        if a.get("id") is not None:
            ident = a["id"] or ""
            if ident in self.ids:
                self.problems.append(f"line {line}: duplicate id {ident!r} (first on line {self.ids[ident]})")
            else:
                self.ids[ident] = line
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "meta" and (a.get("http-equiv") or "").lower() == "content-security-policy":
            self.meta_csp.append(a.get("content") or "")
            in_head = any(t == "head" for t, _ in self.stack)
            self.meta_csp_pos.append((self.element_index, line, in_head))
        elif tag == "title":
            self.has_title = True
        elif re.fullmatch(r"h[1-6]", tag):
            self.headings.append((int(tag[1]), line))
        elif tag == "main":
            self.mains.append(a)
        elif tag == "nav":
            self.navs.append(a)
        elif tag == "img" and a.get("alt") is None:
            self.problems.append(f"line {line}: <img> without alt attribute")
        elif tag == "label" and a.get("for"):
            self.label_for.add(a["for"] or "")
        if tag in ("header", "footer", "main", "nav"):
            self.landmarks.add(tag)
        if tag in FORM_CONTROLS and (a.get("type") or "").lower() != "hidden":
            self.controls.append((tag, a.get("id"), line))
        if a.get("aria-current") == "page":
            self.aria_current_page += 1
        for t, attr in URL_ATTRS:
            if tag == t and a.get(attr) is not None:
                url = a[attr] or ""
                self.links.append((tag, url, line))
                if tag == "a" and self.first_link is None:
                    self.first_link = url
        if tag not in VOID_ELEMENTS and not self_closing:
            self.stack.append((tag, line))

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, False)

    def handle_startendtag(self, tag, attrs):
        if tag not in VOID_ELEMENTS:
            self.problems.append(f"line {self.getpos()[0]}: self-closing <{tag}/> is not valid HTML")
        self._start(tag, attrs, True)

    def handle_endtag(self, tag):
        line = self.getpos()[0]
        if tag in VOID_ELEMENTS:
            self.problems.append(f"line {line}: end tag </{tag}> for a void element")
            return
        if not self.stack:
            self.problems.append(f"line {line}: unexpected </{tag}> with no open element")
            return
        open_tag, open_line = self.stack[-1]
        if open_tag == tag:
            self.stack.pop()
            return
        self.problems.append(f"line {line}: </{tag}> closes <{open_tag}> opened on line {open_line}")
        # Recover: pop up to the matching element if it is open.
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def finish(self) -> None:
        self.close()
        for tag, line in self.stack:
            self.problems.append(f"line {line}: <{tag}> is never closed")


def check_site_html(site: Path, root: Path, header_csp: dict[str, list[str]] | None, rep: Report) -> None:
    pages = sorted(site.rglob("*.html"))
    if not pages:
        rep.error(rel(site, root), "no HTML pages found")
        return
    parsed: dict[Path, PageParser] = {}
    for page in pages:
        where = rel(page, root)
        p = PageParser()
        try:
            p.feed(page.read_text(encoding="utf-8"))
            p.finish()
        except (UnicodeDecodeError, AssertionError) as exc:  # pragma: no cover - parser failure
            rep.error(where, f"cannot parse: {exc}")
            continue
        parsed[page] = p
        for prob in p.problems:
            rep.error(where, prob)
        if not p.saw_doctype:
            rep.error(where, "missing <!DOCTYPE html>")
        if not p.lang:
            rep.error(where, "<html> has no lang attribute")
        if not p.has_title:
            rep.error(where, "missing <title>")
        for idx, line, in_head in p.meta_csp_pos:
            if not in_head:
                rep.error(where, f"line {line}: CSP <meta> must be inside <head> (browsers ignore it elsewhere)")
            if p.first_resource is not None and p.first_resource[0] < idx:
                rep.error(where, f"line {line}: CSP <meta> must come before the first <{p.first_resource[2]}> "
                                 f"(line {p.first_resource[1]}); it does not apply to resources requested before it")
        if len(p.meta_csp) != 1:
            rep.error(where, f"expected one <meta http-equiv=\"Content-Security-Policy\">, found {len(p.meta_csp)}")
        elif header_csp is not None:
            meta = parse_csp(p.meta_csp[0])
            expected = {k: v for k, v in header_csp.items() if k not in META_UNSUPPORTED_DIRECTIVES}
            if meta != expected:
                rep.error(where, "meta CSP does not match _headers (excluding frame-ancestors/report-uri/sandbox): "
                                 f"meta={p.meta_csp[0]!r}")
        h1 = sum(1 for lvl, _ in p.headings if lvl == 1)
        if h1 != 1:
            rep.error(where, f"expected exactly one <h1>, found {h1}")
        prev = 0
        for lvl, line in p.headings:
            if prev and lvl > prev + 1:
                rep.error(where, f"line {line}: heading level jumps from h{prev} to h{lvl}")
            prev = lvl
        if len(p.mains) != 1:
            rep.error(where, f"expected exactly one <main> landmark, found {len(p.mains)}")
        elif p.mains[0].get("id") != "main":
            rep.error(where, '<main> must have id="main" (skip-link target)')
        for lm in ("header", "footer", "nav"):
            if lm not in p.landmarks:
                rep.error(where, f"missing <{lm}> landmark")
        if p.first_link != "#main":
            rep.error(where, 'first link in the page must be a skip link to "#main"')
        for nav in p.navs:
            if not (nav.get("aria-label") or nav.get("aria-labelledby")):
                rep.error(where, "<nav> without aria-label/aria-labelledby")
        if page.name != "404.html" and p.aria_current_page < 1:
            rep.error(where, 'no navigation link marked aria-current="page"')
        for tag, ident, line in p.controls:
            if not ident or ident not in p.label_for:
                rep.error(where, f"line {line}: <{tag}> has no <label for=...> (id={ident!r})")

    # Internal links (second pass: fragment targets need every page's ids).
    checked = 0
    for page, p in parsed.items():
        where = rel(page, root)
        for tag, url, line in p.links:
            url = html.unescape(url).strip()
            if not url:
                rep.error(where, f"line {line}: empty URL on <{tag}>")
                continue
            if url.startswith("//"):
                rep.error(where, f"line {line}: protocol-relative URL {url!r}")
                continue
            if EXTERNAL_SCHEME.match(url):
                if url.lower().startswith(("javascript:", "data:", "http:")):
                    rep.error(where, f"line {line}: disallowed URL scheme in {url!r}")
                repo = REPO_BLOB_URL.match(url)
                if repo:
                    checked += 1
                    repo_path = urllib.parse.unquote(repo.group(1)).rstrip("/")
                    if not (root / repo_path).exists():
                        rep.error(where, f"line {line}: {url!r} names {repo_path}, which does not exist in the repository")
                continue
            checked += 1
            parts = urllib.parse.urlsplit(url)
            path_part = urllib.parse.unquote(parts.path)
            frag = urllib.parse.unquote(parts.fragment)
            if path_part.startswith("/"):
                if page.name != "404.html":
                    rep.error(where, f"line {line}: root-absolute link {url!r}; use a relative path")
                    continue
                target = (site / path_part.lstrip("/")).resolve()
            elif path_part == "":
                target = page.resolve()
            else:
                target = (page.parent / path_part).resolve()
            try:
                target.relative_to(site.resolve())
            except ValueError:
                rep.error(where, f"line {line}: {url!r} points outside docs/site")
                continue
            if target.is_dir():
                target = target / "index.html"
            if not target.is_file():
                rep.error(where, f"line {line}: broken link {url!r} (no file {rel(target, root)})")
                continue
            if frag:
                tp = parsed.get(target) or next((v for k, v in parsed.items() if k.resolve() == target), None)
                if tp is None:
                    rep.error(where, f"line {line}: fragment #{frag} on non-HTML target {url!r}")
                elif frag not in tp.ids:
                    rep.error(where, f"line {line}: {url!r}: no id={frag!r} in {rel(target, root)}")
    status = "FAIL" if any(e.startswith(rel(site, root)) for e in rep.errors) else "ok  "
    rep.info(f"{status} site: {len(pages)} HTML pages parsed, {checked} internal links checked")


# ---------------------------------------------------------------------------
# 5. Markdown links
# ---------------------------------------------------------------------------

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
ATX = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
INLINE_LINK = re.compile(
    r"(!?)\[((?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*)\]"
    r"\(\s*(<[^>\n]*>|[^\s()]*(?:\([^\s()]*\)[^\s()]*)*)(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)"
)
REF_DEF = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(<[^>]*>|\S+)")
HTML_URL = re.compile(r"<(?:a|img)\b[^>]*?\b(?:href|src)\s*=\s*\"([^\"]*)\"", re.IGNORECASE)
HTML_ANCHOR = re.compile(r"<a\b[^>]*?\b(?:id|name)\s*=\s*\"([^\"]+)\"", re.IGNORECASE)


def strip_code_spans(line: str) -> str:
    """Blank out inline code spans so links inside them are ignored."""
    out, i = [], 0
    while i < len(line):
        if line[i] == "`":
            j = i
            while j < len(line) and line[j] == "`":
                j += 1
            ticks = line[i:j]
            end = line.find(ticks, j)
            while end != -1 and end + len(ticks) < len(line) and line[end + len(ticks)] == "`":
                end = line.find(ticks, end + len(ticks) + 1)
            if end == -1:
                out.append(line[i:j])
                i = j
                continue
            out.append(" " * (end + len(ticks) - i))
            i = end + len(ticks)
        else:
            out.append(line[i])
            i += 1
    return "".join(out)


def heading_text(raw: str) -> str:
    """Approximate the rendered text of a Markdown heading."""
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", raw)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "")
    return html.unescape(text)


def github_slug(text: str) -> str:
    """GitHub heading anchor: lowercase, drop punctuation (keep letters, digits,
    marks, '_', '-', and spaces), then spaces to hyphens."""
    text = text.strip().lower()
    kept = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "-_ " or cat[0] in ("L", "N", "M"):
            kept.append(ch)
    return "".join(kept).replace(" ", "-")


class MdDoc:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.links: list[tuple[str, int]] = []
        self.anchors: set[str] = set()
        counts: dict[str, int] = {}
        fence: str | None = None
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = FENCE.match(line)
            if fence:
                if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not line.strip()[len(m.group(1)):].strip():
                    fence = None
                continue
            if m:
                fence = m.group(1)
                continue
            h = ATX.match(line)
            if h:
                base = github_slug(heading_text(h.group(2)))
                n = counts.get(base, 0)
                counts[base] = n + 1
                self.anchors.add(base if n == 0 else f"{base}-{n}")
            for a in HTML_ANCHOR.findall(line):
                self.anchors.add(a.lower())
            code_free = strip_code_spans(line)
            for mm in INLINE_LINK.finditer(code_free):
                self.links.append((mm.group(3), lineno))
            r = REF_DEF.match(code_free)
            if r and not r.group(1).startswith("^"):
                self.links.append((r.group(2), lineno))
            for u in HTML_URL.findall(code_free):
                self.links.append((u, lineno))


def markdown_files(root: Path, rep: Report) -> list[Path]:
    files = []
    for name in ("README.md", "SECURITY.md"):
        p = root / name
        if p.is_file():
            files.append(p)
        else:
            rep.error(name, "missing (required at the repository root)")
    docs = root / "docs"
    site = docs / "site"
    for p in sorted(docs.rglob("*.md")):
        if site in p.parents:
            continue
        files.append(p)
    return files


def is_historical(path: Path, root: Path) -> bool:
    r = rel(path, root)
    return r.startswith("docs/adr/") or r.startswith("docs/audits/")


def check_markdown(root: Path, rep: Report, warn_anchors: bool) -> None:
    files = markdown_files(root, rep)
    docs: dict[Path, MdDoc] = {}

    def load(p: Path) -> MdDoc:
        key = p.resolve()
        if key not in docs:
            docs[key] = MdDoc(p)
        return docs[key]

    errors_before = len(rep.errors)
    total = 0
    anchors_checked = 0
    for md in files:
        doc = load(md)
        where = rel(md, root)
        historical = is_historical(md, root)
        for url, line in doc.links:
            url = url.strip()
            if url.startswith("<") and url.endswith(">"):
                url = url[1:-1].strip()
            if not url or EXTERNAL_SCHEME.match(url) or url.startswith("//"):
                continue
            total += 1
            parts = urllib.parse.urlsplit(url)
            path_part = urllib.parse.unquote(parts.path)
            frag = urllib.parse.unquote(parts.fragment)
            if path_part.startswith("/"):
                target = (root / path_part.lstrip("/")).resolve()
            elif path_part == "":
                target = md.resolve()
            else:
                target = (md.parent / path_part).resolve()
            try:
                target.relative_to(root.resolve())
            except ValueError:
                rep.error(where, f"line {line}: {url!r} points outside the repository")
                continue
            if not target.exists():
                target_rel = rel(target, root)
                msg = f"line {line}: broken link {url!r} (no such file: {target_rel})"
                if historical and target_rel.startswith("crates/"):
                    rep.warn(where, msg)
                else:
                    rep.error(where, msg)
                continue
            if frag and target.is_file() and target.suffix.lower() == ".md":
                anchors_checked += 1
                tdoc = load(target)
                if frag.lower() not in tdoc.anchors:
                    msg = f"line {line}: {url!r}: no heading anchor #{frag} in {rel(target, root)}"
                    if historical or warn_anchors:
                        rep.warn(where, msg)
                    else:
                        rep.error(where, msg)
    status = "FAIL" if len(rep.errors) > errors_before else "ok  "
    rep.info(f"{status} markdown: {len(files)} files, {total} relative links, {anchors_checked} anchors checked")

    examples_readme = root / "examples" / "README.md"
    if examples_readme.is_file():
        ex_text = examples_readme.read_text(encoding="utf-8")
        missing_ex = [
            p.name
            for p in sorted((root / "examples").iterdir())
            if p.is_file() and p.suffix in {".yaml", ".yml", ".json"} and p.name not in ex_text
        ]
        if missing_ex:
            rep.error("examples/README.md", f"missing example entries: {', '.join(missing_ex)}")
        else:
            rep.info("ok   examples/README.md: all top-level example specs indexed")


# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                    help="repository root (default: parent of scripts/)")
    ap.add_argument("--warn-anchors", action="store_true",
                    help="report Markdown #anchor failures as warnings instead of errors")
    ap.add_argument("--quiet", action="store_true", help="only print warnings and errors")
    args = ap.parse_args(argv)

    root = args.root.resolve()
    site = root / "docs" / "site"
    rep = Report(quiet=args.quiet)
    if not site.is_dir():
        print(f"error: {rel(site, root)} does not exist", file=sys.stderr)
        return 1

    check_parity(root, rep)
    header_csp = check_headers(site, root, rep)
    check_site_html(site, root, header_csp, rep)
    check_markdown(root, rep, args.warn_anchors)

    active_warnings = [w for w in rep.warnings if not w.startswith("docs/audits/")]
    audit_warnings = len(rep.warnings) - len(active_warnings)
    for w in active_warnings:
        print(f"warning: {w}", file=sys.stderr)
    if audit_warnings and not args.quiet:
        print(f"info docs/audits/: {audit_warnings} historical file-link warning(s) suppressed")
    for e in rep.errors:
        print(f"error: {e}", file=sys.stderr)
    status = "FAILED" if rep.errors else "passed"
    print(f"check-site {status}: {len(rep.errors)} error(s), {len(active_warnings)} warning(s)")
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
