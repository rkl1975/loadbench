#!/usr/bin/env python3
"""Deterministic invariant ratchet (<1s, zero AI tokens)."""
from __future__ import annotations

import collections
import fnmatch
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_TEXT_PATTERNS = [
    (re.compile("file://" + "/Users/"), "machine-local Users file:// path is forbidden"),
    (
        re.compile(r"\.gemini/" + r"antigravity(?:-cli)?/brain/"),
        "local artifact path is forbidden in tracked files",
    ),
]

REQUIRED_GITIGNORE_ENTRIES = ("*spec*.md", "SPEC.md", ".env", ".env.*", ".claude/worktrees/")
FORBIDDEN_TRACKED_GLOBS = (
    "*spec*.md",
    "prd.md",
    "master_plan.md",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
)

# Ratcheted maximum line count for new production Rust files under crates/*/src/**/*.rs.
# Existing monoliths are grandfathered at their 0feddee baseline; 18 test-inflated files
# remain until M16 removes this map (ADR-0020).
DEFAULT_MAX_PROD_RS_LINES = 1000
RATCHETED_PROD_RS_LIMITS: dict[str, int] = {
    "crates/loadbench-cli/src/ui/attach.rs": 1403,
    "crates/loadbench-cluster/src/coordinator.rs": 1140,
    "crates/loadbench-cluster/src/merge.rs": 1367,
    "crates/loadbench-core/src/config/strict.rs": 1257,
    "crates/loadbench-core/src/engine/find_limit.rs": 1451,
    "crates/loadbench-core/src/engine/llm_exec.rs": 1156,
    "crates/loadbench-core/src/protocols/h3.rs": 1492,
    "crates/loadbench-core/src/safety/jwt.rs": 1491,
    "crates/loadbench-core/src/safety/policy.rs": 1574,
    "crates/loadbench-core/src/safety/ssrf.rs": 1084,
    "crates/loadbench-core/src/safety/taint.rs": 1659,
    "crates/loadbench-core/src/thresholds/eval.rs": 1268,
    "crates/loadbench-core/src/transport/sigv4.rs": 1477,
    "crates/loadbench-importers/src/openapi.rs": 1415,
    "crates/loadbench-importers/src/postman.rs": 1470,
    "crates/loadbench-importers/src/replay_runner.rs": 1427,
    "crates/loadbench-report/src/store.rs": 1280,
    "crates/loadbench-scripting/src/rhai_hook.rs": 1088,
}

# Map high-churn crates/modules to canonical non-ADR docs for pre-review doc sync.
CODE_TO_DOCS_MAP: dict[str, tuple[str, ...]] = {
    "crates/loadbench-cli/": (
        "docs/cli-reference.md",
        "docs/compatibility-v1.md",
        "docs/getting-started.md",
        "README.md",
    ),
    "crates/loadbench-core/src/config/": (
        "docs/yaml-reference.md",
        "docs/compatibility-v1.md",
        "docs/getting-started.md",
    ),
    "crates/loadbench-core/src/safety/": (
        "docs/security-and-safety.md",
        "docs/yaml-reference.md",
    ),
    "crates/loadbench-core/src/protocols/": (
        "docs/protocols-and-scripting.md",
        "docs/yaml-reference.md",
    ),
    "crates/loadbench-core/src/telemetry/": (
        "docs/integrations.md",
        "docs/yaml-reference.md",
    ),
    "crates/loadbench-core/": (
        "docs/architecture-and-contributing.md",
        "docs/yaml-reference.md",
        "docs/troubleshooting.md",
    ),
    "crates/loadbench-scripting/": (
        "docs/protocols-and-scripting.md",
        "docs/security-and-safety.md",
    ),
    "crates/loadbench-cluster/": (
        "docs/distributed-cluster.md",
        "docs/security-and-safety.md",
    ),
    "crates/loadbench-operator/": (
        "docs/distributed-cluster.md",
        "docs/integrations.md",
    ),
    "crates/loadbench-importers/": (
        "docs/cli-reference.md",
        "docs/integrations.md",
    ),
    "crates/loadbench-report/": (
        "docs/integrations.md",
        "docs/cli-reference.md",
    ),
    "crates/loadbench-mcp/": (
        "docs/integrations.md",
        "docs/security-and-safety.md",
    ),
    "scripts/": (
        "docs/architecture-and-contributing.md",
        "README.md",
    ),
    "justfile": (
        "docs/architecture-and-contributing.md",
        "README.md",
    ),
}

_DOC_EXEMPT_PREFIXES = ("docs/adr/", "docs/audits/", "docs/site/")
_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\n]+)\)")
_VOLATILE_TEST_COUNT_RE = re.compile(
    r"\b\d+\s+(?:unit|integration|e2e|ignored|passing)\s+tests?\b|\(\s*\d+\s+tests?\s*\)",
    re.IGNORECASE,
)

_RUST_TEST_CFG_RE = re.compile(
    r'#\s*\[\s*cfg\s*\(\s*(?:test\b|(?:any|all)\s*\([^)]*\btest\b|feature\s*=\s*"test-support")'
)
_RUST_TRAIT_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\b")
_RUST_DEAD_ALLOW_RE = re.compile(
    r"#\s*\[\s*(?:allow|expect)\s*\([^)]*\b(?:dead_code|unused(?:_[a-z]+)?)\b"
)
_RUST_DEPRECATED_RE = re.compile(r"#\s*\[\s*deprecated\b")
_RUST_FN_NAME_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\b"
)
_RUST_COMPAT_FN_RE = re.compile(r"(?:_(?:backwards?_)?compat(?:ibility)?|_legacy|^deprecated_)\b")
_RUST_PUB_DECL_RE = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:const\s+)?(?:fn|const|static)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b"
)
_RUST_CHAR_LIT_RE = re.compile(
    r"\x27(?:[^\\\x27]|\\(?:[nrt0\\\x27\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}))\x27"
)
_RUST_SKIP_PUB_NAMES = frozenset(
    {
        "new",
        "default",
        "from",
        "try_from",
        "into",
        "try_into",
        "fmt",
        "clone",
        "eq",
        "cmp",
        "hash",
        "drop",
        "deref",
        "deref_mut",
        "as_ref",
        "as_mut",
        "index",
        "index_mut",
        "next",
        "size_hint",
        "serialize",
        "deserialize",
        "len",
        "is_empty",
        "build",
        "run",
        "main",
    }
)
_NON_PROD_RUST_FILENAMES = frozenset({"tests.rs", "test_support.rs", "testkit.rs", "testsupport.rs"})


def _is_prod_rust_path(rel: str) -> bool:
    if not rel.endswith(".rs"):
        return False
    if not (rel.startswith("src/") or (rel.startswith("crates/") and "/src/" in rel)):
        return False
    if "/tests/" in rel or "/benches/" in rel or "/examples/" in rel:
        return False
    name = rel.rsplit("/", 1)[-1]
    if name in _NON_PROD_RUST_FILENAMES or name.endswith("_tests.rs"):
        return False
    return True


def _git_rev_parse(ref: str) -> str | None:
    res = subprocess.run(
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return res.stdout.strip() or None
    return None


def _resolve_diff_base() -> str | None:
    head_sha = _git_rev_parse("HEAD")
    if not head_sha:
        return None
    candidates: list[str] = []
    env_base = os.environ.get("SFA_BASE_SHA", "").strip()
    if env_base:
        candidates.append(env_base)
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    branch_res = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    branch = branch_res.stdout.strip() if branch_res.returncode == 0 else ""
    if branch not in {"main", "master"}:
        candidates.extend(["origin/main", "main", "origin/master", "master"])
    for ref in candidates:
        resolved = _git_rev_parse(ref)
        if not resolved:
            continue
        mb = subprocess.run(
            ["git", "merge-base", resolved, head_sha],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        if mb.returncode == 0 and mb.stdout.strip():
            return mb.stdout.strip()
    return None


def _diff_targets(base_sha: str | None) -> list[list[str]]:
    head_sha = _git_rev_parse("HEAD")
    if base_sha and head_sha and base_sha != head_sha:
        return [["git", "diff", "--no-color", base_sha]]
    if head_sha:
        return [
            ["git", "diff", "--no-color", "HEAD"],
            ["git", "diff", "--no-color", "--cached"],
        ]
    return [["git", "diff", "--no-color", "--cached"]]


def _collect_changed_paths(base_sha: str | None) -> list[str]:
    paths: set[str] = set()
    for base_cmd in _diff_targets(base_sha):
        cmd = [*base_cmd[:2], "--name-only", *base_cmd[2:]]
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if res.returncode != 0:
            continue
        for line in res.stdout.splitlines():
            p = line.strip()
            if p:
                paths.add(p)
    return sorted(paths)


def resolve_impacted_docs() -> list[str]:
    changed = _collect_changed_paths(_resolve_diff_base())
    docs: set[str] = set()
    for rel in changed:
        for pattern, mapped_docs in CODE_TO_DOCS_MAP.items():
            matched = (
                rel.startswith(pattern)
                if pattern.endswith("/")
                else (rel == pattern or fnmatch.fnmatch(rel, pattern))
            )
            if not matched:
                continue
            for doc in mapped_docs:
                if (ROOT / doc).is_file():
                    docs.add(doc)
    return sorted(docs)


def _collect_added_diff_lines(base_sha: str | None) -> list[tuple[str, int, str]]:
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    seen: set[tuple[str, int, str]] = set()
    added: list[tuple[str, int, str]] = []
    for base_cmd in _diff_targets(base_sha):
        cmd = [*base_cmd[:2], "--unified=0", *base_cmd[2:]]
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        if res.returncode != 0:
            continue
        cur_file = ""
        new_lineno = 0
        for line in res.stdout.splitlines():
            if line.startswith("+++ b/"):
                cur_file = line[6:]
            elif line.startswith("+++ /dev/null"):
                cur_file = ""
            elif line.startswith("@@ "):
                hm = hunk_re.match(line)
                if hm:
                    new_lineno = int(hm.group(1))
            elif line.startswith("+") and not line.startswith("+++") and cur_file:
                text_line = line[1:]
                key = (cur_file, new_lineno, text_line)
                if key not in seen:
                    seen.add(key)
                    added.append(key)
                new_lineno += 1
    return added


def _read_lines_cached(cache: dict[str, list[str]], rel: str) -> list[str]:
    if rel not in cache:
        p = ROOT / rel
        try:
            cache[rel] = p.read_text(encoding="utf-8").splitlines() if p.is_file() else []
        except (OSError, UnicodeDecodeError):
            cache[rel] = []
    return cache[rel]


def _has_justification_marker(lines: list[str], lineno: int, marker: str) -> bool:
    pat = re.compile(rf"//\s*{re.escape(marker)}\s*:\s*\S")
    start = max(1, lineno - 2)
    for ln in range(start, lineno + 1):
        if 1 <= ln <= len(lines) and pat.search(lines[ln - 1]):
            return True
    return False


def _strip_markdown_code(text: str) -> str:
    no_fences = re.sub(r"(?m)^(`{3,}|~{3,})[^\n]*\n.*?^\1[ \t]*$", "", text, flags=re.DOTALL)
    return re.sub(r"`[^`\n]+`", "", no_fences)


def _split_rust_code(text: str) -> tuple[str, set[int]]:
    """Return comment-stripped non-test/non-trait Rust code and excluded line numbers."""
    lines = text.splitlines()
    prod_code_lines: list[str] = []
    excluded_linenos: set[int] = set()
    depth = 0
    paren_depth = 0
    bracket_depth = 0
    block_comment = 0
    raw_str_hashes: int | None = None
    in_str = False
    pending_excl = False
    excl_target_depth: int | None = None

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not block_comment and not in_str and raw_str_hashes is None:
            if _RUST_TEST_CFG_RE.search(line) or _RUST_TRAIT_RE.match(line):
                if excl_target_depth is None:
                    pending_excl = True

        in_excluded = (excl_target_depth is not None) or pending_excl
        if in_excluded:
            excluded_linenos.add(lineno)

        code_chars: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if block_comment > 0:
                if ch == "/" and i + 1 < n and line[i + 1] == "*":
                    block_comment += 1
                    i += 2
                elif ch == "*" and i + 1 < n and line[i + 1] == "/":
                    block_comment -= 1
                    i += 2
                else:
                    i += 1
                continue
            if raw_str_hashes is not None:
                if ch == '"':
                    end_hashes = 0
                    j = i + 1
                    while j < n and line[j] == "#" and end_hashes < raw_str_hashes:
                        end_hashes += 1
                        j += 1
                    if end_hashes == raw_str_hashes:
                        raw_str_hashes = None
                        i = j
                        continue
                i += 1
                continue
            if in_str:
                if ch == "\\":
                    code_chars.append(line[i : i + 2])
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                code_chars.append(ch)
                i += 1
                continue

            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                break
            if ch == "/" and i + 1 < n and line[i + 1] == "*":
                block_comment += 1
                i += 2
                continue
            is_word_start = i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")
            if is_word_start and (
                line[i : i + 2] in ('r"', "r#") or line[i : i + 3] in ('br"', "br#", 'cr"', "cr#")
            ):
                j = i + (2 if line[i] in ("b", "c") else 1)
                k = j
                while k < n and line[k] == "#":
                    k += 1
                if k < n and line[k] == '"':
                    raw_str_hashes = k - j
                    i = k + 1
                    continue
            if ch == '"':
                in_str = True
                code_chars.append(ch)
                i += 1
                continue
            if ch == "'":
                m_ch = _RUST_CHAR_LIT_RE.match(line, i)
                if m_ch:
                    i = m_ch.end()
                    continue
                code_chars.append(ch)
                i += 1
                continue

            code_chars.append(ch)
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                if pending_excl and excl_target_depth is None:
                    excl_target_depth = depth
                    pending_excl = False
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                if excl_target_depth is not None and depth == excl_target_depth:
                    excl_target_depth = None
            elif (
                ch == ";"
                and pending_excl
                and excl_target_depth is None
                and bracket_depth == 0
                and paren_depth == 0
                and not stripped.startswith("#[")
            ):
                pending_excl = False
            i += 1

        if not in_excluded and not re.match(r"^\s*pub(?:\([^)]*\))?\s+use\b", line):
            prod_code_lines.append("".join(code_chars))

    return "\n".join(prod_code_lines), excluded_linenos


def git_tracked_files() -> list[pathlib.Path]:
    res = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=str(ROOT),
        capture_output=True,
        check=True,
    )
    items = [p for p in res.stdout.decode("utf-8").split("\x00") if p]
    return [ROOT / p for p in items]


def check_gitignore(errors: list[str]) -> None:
    gi = ROOT / ".gitignore"
    if not gi.exists():
        errors.append(".gitignore is missing")
        return
    lines = [
        line.strip()
        for line in gi.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    line_set = set(lines)
    for req in REQUIRED_GITIGNORE_ENTRIES:
        if req not in line_set:
            errors.append(f".gitignore missing required entry: {req}")
        if f"!{req}" in line_set or f"!/{req}" in line_set:
            errors.append(f".gitignore must not negate required entry: {req}")


def check_adr_status_parity(errors: list[str]) -> None:
    index_path = ROOT / "docs" / "adr" / "README.md"
    if not index_path.is_file():
        errors.append("docs/adr/README.md is missing")
        return
    row_re = re.compile(r"^\|\s*\[ADR-(\d{4})\]\(\./([^)]+)\)\s*\|[^|]+\|\s*([^|]+?)\s*\|$")
    status_re = re.compile(r"^\s*-\s*\*\*Status:\*\*\s*`?([^`\n|]+?)`?\s*$")
    for line in index_path.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line.strip())
        if not m:
            continue
        adr_num, filename, index_status = m.groups()
        if adr_num == "0000":
            continue
        adr_path = ROOT / "docs" / "adr" / filename
        if not adr_path.is_file():
            errors.append(f"docs/adr/README.md references missing ADR file: {filename}")
            continue
        found_status = None
        for adr_line in adr_path.read_text(encoding="utf-8").splitlines()[:20]:
            sm = status_re.match(adr_line)
            if sm:
                found_status = sm.group(1).strip()
                break
        if found_status is None:
            errors.append(f"docs/adr/{filename}: missing '- **Status:**' header")
        elif found_status != index_status.strip():
            errors.append(
                f"ADR-{adr_num} status mismatch: docs/adr/README.md says {index_status!r}, "
                f"docs/adr/{filename} says {found_status!r}"
            )


def check_added_lines_for_em_dash(
    added_lines: list[tuple[str, int, str]],
    errors: list[str],
) -> None:
    """Enforce no new em dashes (U+2014) in diffs without breaking legacy docs."""
    for rel, lineno, line_text in added_lines:
        if "\u2014" in line_text:
            errors.append(f"{rel}:{lineno}: added line contains forbidden em dash (U+2014)")


def check_added_doc_hygiene(
    added_lines: list[tuple[str, int, str]],
    errors: list[str],
) -> None:
    for rel, lineno, text_line in added_lines:
        if not (rel == "README.md" or (rel.startswith("docs/") and rel.endswith(".md"))):
            continue
        if rel.startswith(_DOC_EXEMPT_PREFIXES):
            continue
        if _VOLATILE_TEST_COUNT_RE.search(text_line):
            errors.append(
                f"{rel}:{lineno}: hardcoded volatile test count in docs is forbidden; "
                "reference the verification command or target instead"
            )


def check_added_rust_invariants(
    added_lines: list[tuple[str, int, str]],
    errors: list[str],
) -> None:
    if not (ROOT / "Cargo.toml").is_file():
        return
    file_cache: dict[str, list[str]] = {}
    prod_excl_cache: dict[str, set[int]] = {}
    pub_candidates: list[tuple[str, int, str]] = []

    def _excluded_for(rel: str) -> set[int]:
        if rel not in prod_excl_cache:
            lines = _read_lines_cached(file_cache, rel)
            _, excl = _split_rust_code("\n".join(lines))
            prod_excl_cache[rel] = excl
        return prod_excl_cache[rel]

    for rel, lineno, text_line in added_lines:
        if not _is_prod_rust_path(rel):
            continue
        stripped = text_line.lstrip()
        if stripped.startswith(("//", "*")):
            continue
        excl = _excluded_for(rel)
        if lineno in excl:
            continue
        file_lines = _read_lines_cached(file_cache, rel)

        if _RUST_DEAD_ALLOW_RE.search(text_line):
            if not _has_justification_marker(file_lines, lineno, "allow-dead-code"):
                errors.append(
                    f"{rel}:{lineno}: new dead-code suppression is forbidden without "
                    "`// allow-dead-code: <reason>`; delete dead code or gate with #[cfg(test)]"
                )

        m_fn = _RUST_FN_NAME_RE.match(text_line)
        is_deprecated = bool(_RUST_DEPRECATED_RE.search(text_line))
        is_compat_name = bool(m_fn and _RUST_COMPAT_FN_RE.search(m_fn.group(1)))
        if is_deprecated or is_compat_name:
            if not _has_justification_marker(file_lines, lineno, "allow-compat-wrapper"):
                errors.append(
                    f"{rel}:{lineno}: unrequested backwards-compat wrapper or #[deprecated] item "
                    "is forbidden without `// allow-compat-wrapper: <reason>`"
                )

        m_pub = _RUST_PUB_DECL_RE.match(text_line)
        if m_pub:
            sym = m_pub.group(1)
            if sym not in _RUST_SKIP_PUB_NAMES and not _has_justification_marker(
                file_lines, lineno, "allow-public-api"
            ):
                pub_candidates.append((rel, lineno, sym))

    if not pub_candidates:
        return

    cand_names = sorted({sym for _, _, sym in pub_candidates})
    cand_re = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in cand_names) + r")\b")
    cand_def_files = {rel for rel, _, _ in pub_candidates}

    prod_files: dict[str, set[str]] = collections.defaultdict(set)
    file_prod_counts: dict[str, collections.Counter[str]] = {}

    rs_paths: list[pathlib.Path] = []
    for root_dir in ("src", "crates"):
        d = ROOT / root_dir
        if d.is_dir():
            for p in sorted(d.rglob("*.rs")):
                if _is_prod_rust_path(p.relative_to(ROOT).as_posix()):
                    rs_paths.append(p)

    for p in rs_paths:
        rel = p.relative_to(ROOT).as_posix()
        try:
            txt = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if rel not in cand_def_files and not cand_re.search(txt):
            continue
        prod_code, _ = _split_rust_code(txt)
        counts = collections.Counter(cand_re.findall(prod_code))
        file_prod_counts[rel] = counts
        for tok in counts:
            prod_files[tok].add(rel)

    seen_syms: set[tuple[str, int, str]] = set()
    for rel, lineno, sym in pub_candidates:
        if (rel, lineno, sym) in seen_syms:
            continue
        seen_syms.add((rel, lineno, sym))
        other_prod = prod_files[sym] - {rel}
        own_prod = file_prod_counts.get(rel, {}).get(sym, 0)
        if not other_prod and own_prod <= 1:
            errors.append(
                f"{rel}:{lineno}: newly added public symbol `{sym}` has zero production callers "
                "(delete it, gate behind #[cfg(test)] / feature = \"test-support\", "
                "or annotate `// allow-public-api: <reason>`)"
            )


def check_tracked_files(files: list[pathlib.Path], errors: list[str]) -> None:
    tracked_rels = {path.relative_to(ROOT).as_posix() for path in files}
    for rel in sorted(RATCHETED_PROD_RS_LIMITS):
        if rel not in tracked_rels:
            errors.append(
                f"RATCHETED_PROD_RS_LIMITS entry does not resolve to a tracked file: {rel}"
            )

    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        name_lower = path.name.lower()
        for pat in FORBIDDEN_TRACKED_GLOBS:
            if fnmatch.fnmatch(name_lower, pat):
                errors.append(f"Forbidden tracked file matching {pat}: {rel}")
                break

        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        lines = text.splitlines()
        for lineno, line in enumerate(lines, start=1):
            for regex, msg in FORBIDDEN_TEXT_PATTERNS:
                if regex.search(line):
                    errors.append(f"{rel}:{lineno}: {msg}")

        if path.suffix == ".sh":
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            if res.returncode != 0:
                errors.append(f"{rel}: bash -n failed: {res.stderr.strip()}")

        if rel.startswith(".github/workflows/") and path.suffix in {".yml", ".yaml"}:
            if "security-events: write" in text and "upload-sarif" not in text:
                errors.append(f"{rel}: security-events: write without upload-sarif")
            if "write-all" in text:
                errors.append(f"{rel}: permissions: write-all is forbidden")
            if "pull_request_target" in text:
                errors.append(f"{rel}: pull_request_target is forbidden")

        if (
            rel.startswith("crates/")
            and "/src/" in rel
            and path.suffix == ".rs"
            and not path.name.endswith("_tests.rs")
            and path.name != "tests.rs"
        ):
            limit = RATCHETED_PROD_RS_LIMITS.get(rel, DEFAULT_MAX_PROD_RS_LINES)
            if len(lines) > limit:
                errors.append(
                    f"{rel}: {len(lines)} lines exceeds ratcheted limit {limit} "
                    f"(split into focused submodules or extract sibling *_tests.rs)"
                )

        if (
            (rel == "README.md" or (rel.startswith("docs/") and path.suffix == ".md"))
            and not rel.startswith(_DOC_EXEMPT_PREFIXES)
        ):
            prose = _strip_markdown_code(text)
            for m in _LINK_RE.finditer(prose):
                raw_target = m.group(1).strip()
                if not raw_target or raw_target.startswith(
                    ("http://", "https://", "mailto:", "#")
                ):
                    continue
                target_file = raw_target.split("#", 1)[0].strip()
                if not target_file:
                    continue
                if " " in target_file and not (path.parent / target_file).exists():
                    target_file = target_file.split()[0]
                resolved = (path.parent / target_file).resolve()
                try:
                    resolved.relative_to(ROOT.resolve())
                except ValueError:
                    errors.append(f"{rel}: relative link escapes repo root '{raw_target}'")
                    continue
                if not resolved.exists():
                    errors.append(f"{rel}: broken relative link '{raw_target}'")


def main() -> int:
    if "--impacted-docs" in sys.argv[1:]:
        for doc in resolve_impacted_docs():
            print(doc)
        return 0
    errors: list[str] = []
    check_gitignore(errors)
    check_adr_status_parity(errors)
    check_tracked_files(git_tracked_files(), errors)
    added_lines = _collect_added_diff_lines(_resolve_diff_base())
    check_added_lines_for_em_dash(added_lines, errors)
    check_added_doc_hygiene(added_lines, errors)
    check_added_rust_invariants(added_lines, errors)
    if errors:
        for err in errors:
            print(f"INVARIANT_ERROR: {err}", file=sys.stderr)
        return 1
    print("lint-invariants: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
