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

LEGACY_LARGE_FILE_BASELINES: dict[str, int] = {
    "crates/loadbench-cli/src/tui_tests.rs": 556,
    "crates/loadbench-cli/src/ui/attach_tests.rs": 609,
    "crates/loadbench-cluster/src/data_sync/bundles/feeder_bundle.rs": 501,
    "crates/loadbench-cluster/src/data_sync/tests.rs": 571,
    "crates/loadbench-cluster/src/grpc/coordinator/state.rs": 555,
    "crates/loadbench-cluster/src/grpc/tests.rs": 890,
    "crates/loadbench-cluster/src/grpc/worker/exec.rs": 588,
    "crates/loadbench-cluster/src/grpc/worker/session.rs": 520,
    "crates/loadbench-cluster/src/operator_assets_tests.rs": 546,
    "crates/loadbench-core/src/config/mixed_tests.rs": 516,
    "crates/loadbench-core/src/config/step_validation/core.rs": 508,
    "crates/loadbench-core/src/config/strict_tests.rs": 624,
    "crates/loadbench-core/src/engine/find_limit_tests.rs": 603,
    "crates/loadbench-core/src/engine/lifecycle/auth.rs": 549,
    "crates/loadbench-core/src/engine/pacer_tests.rs": 781,
    "crates/loadbench-core/src/engine/runner/dispatch/grpc/dispatch.rs": 559,
    "crates/loadbench-core/src/engine/runner/dispatch/ws/dispatch.rs": 516,
    "crates/loadbench-core/src/engine/runner/hooks/active.rs": 595,
    "crates/loadbench-core/src/engine/runner/init/runtime.rs": 523,
    "crates/loadbench-core/src/engine/runner/orchestrator.rs": 507,
    "crates/loadbench-core/src/engine/runner/telemetry/active.rs": 505,
    "crates/loadbench-core/src/engine/tool_dispatch_tests.rs": 765,
    "crates/loadbench-core/src/feeders/local/feeder.rs": 549,
    "crates/loadbench-core/src/feeders/object_store_tests.rs": 1073,
    "crates/loadbench-core/src/feeders/tests.rs": 668,
    "crates/loadbench-core/src/protocols/connector/dialer.rs": 561,
    "crates/loadbench-core/src/protocols/grpc/client/client.rs": 527,
    "crates/loadbench-core/src/protocols/h3_tests.rs": 701,
    "crates/loadbench-core/src/protocols/llm_tests.rs": 651,
    "crates/loadbench-core/src/safety/jwt_tests.rs": 612,
    "crates/loadbench-core/src/safety/oidc_tests.rs": 1076,
    "crates/loadbench-core/src/safety/policy_tests.rs": 770,
    "crates/loadbench-core/src/safety/ssrf_tests.rs": 622,
    "crates/loadbench-core/src/safety/taint_tests.rs": 777,
    "crates/loadbench-core/src/telemetry/tests.rs": 858,
    "crates/loadbench-core/src/transport/pool/client/client.rs": 566,
    "crates/loadbench-core/src/transport/redirect_tests.rs": 660,
    "crates/loadbench-importers/src/replay_runner_tests.rs": 558,
    "crates/loadbench-mcp/src/sandbox/spec_validation/validate.rs": 527,
    "crates/loadbench-mcp/src/tools_tests.rs": 800,
    "crates/loadbench-operator/src/assets_tests.rs": 510,
    "crates/loadbench-report/src/store_tests.rs": 650,
    "scripts/check-hygiene.py": 1514,
    "scripts/check-site.py": 720,
}

FORBIDDEN_TEXT_PATTERNS = [
    (re.compile("file://" + "/Users/"), "machine-local Users file:// path is forbidden"),
    (
        re.compile(r"(?:^|/)\.[a-z0-9_-]+/[a-z0-9_-]+/brain/[0-9a-f]{8}-"),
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

# Maximum line count for every non-test production Rust file under crates/*/src/**/*.rs
# (zero grandfathered exemptions per ADR-0020 and ADR-0024).
DEFAULT_MAX_PROD_RS_LINES = 600

# Maximum line count for lib.rs, mod.rs, and parent module files declaring at least one
# non-#[cfg(test)] external `mod <name>;` submodule (excludes main.rs and leaf files).
DEFAULT_MAX_THIN_INDEX_LINES = 150

# ADR-0022: narrow whole-tree allowlist for direct ambient filesystem reads/opens and
# path-based protox compilation inside loadbench-core and loadbench-cluster production code.
DIRECT_FS_ALLOWLIST: frozenset[str] = frozenset(
    {
        "crates/loadbench-core/src/config/loader/yaml_json.rs",
        "crates/loadbench-core/src/safety/policy/types.rs",
        "crates/loadbench-core/src/engine/secret_files.rs",
        "crates/loadbench-core/src/engine/runner/hooks/active.rs",
        "crates/loadbench-core/src/feeders/idx.rs",
        "crates/loadbench-core/src/feeders/local/stream.rs",
        "crates/loadbench-core/src/feeders/object_store/sidecar.rs",
        "crates/loadbench-core/src/protocols/grpc/descriptors.rs",
        "crates/loadbench-core/src/metrics/bench/rss.rs",
        "crates/loadbench-core/src/metrics/bench/size_budget.rs",
        "crates/loadbench-cluster/src/certs.rs",
        "crates/loadbench-cluster/src/data_sync/bundles/feeder_bundle.rs",
        "crates/loadbench-cluster/src/data_sync/bundles/rhai_inline.rs",
        "crates/loadbench-cluster/src/data_sync/wasm.rs",
        "crates/loadbench-cluster/src/feeder_shard/probe.rs",
    }
)
AMBIENT_CAP_ALLOWLIST: frozenset[str] = frozenset(
    {"crates/loadbench-core/src/safety/cap_fs.rs"}
)
_DIRECT_FS_SCOPED_PREFIXES = ("crates/loadbench-core/src/", "crates/loadbench-cluster/src/")
_DIRECT_FS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\buse\s+(?:std|tokio)::fs(?:\s+as\b|::\{|::(?:read|read_to_string|write|"
            r"metadata|symlink_metadata|canonicalize|read_dir|read_link|copy|rename|"
            r"remove_file|remove_dir|remove_dir_all|create_dir|create_dir_all|exists|"
            r"try_exists|set_permissions|hard_link|symlink|DirBuilder)\b)"
        ),
        "direct or aliased std/tokio fs import",
    ),
    (re.compile(r"\buse\s+std::fs::File\s+as\b"), "aliased std::fs::File import"),
    (re.compile(r"\bstd::fs::(?!File\b)\w+"), "direct std::fs access"),
    (
        re.compile(r"\bstd::fs::File::(?:open|create|create_new|options)\b"),
        "direct std::fs::File access",
    ),
    (re.compile(r"\btokio::fs::\w+"), "direct tokio::fs access"),
    (
        re.compile(r"\b(?:fs::)?File::(?:open|create|create_new|options)\b"),
        "direct File open/create access",
    ),
    (re.compile(r"\b(?:fs::)?OpenOptions\b"), "direct OpenOptions access"),
    (
        re.compile(
            r"\bfs::(?:read|read_to_string|write|metadata|symlink_metadata|canonicalize|"
            r"read_dir|read_link|copy|rename|remove_file|remove_dir|remove_dir_all|"
            r"create_dir|create_dir_all|exists|try_exists|set_permissions|hard_link|"
            r"symlink|DirBuilder)\b"
        ),
        "direct fs:: helper access",
    ),
    (
        re.compile(r"\bprotox::(?:compile|Compiler::new)\b"),
        "path-based protox compilation (use CapStdFileResolver)",
    ),
)
_AMBIENT_CAP_RE = re.compile(
    r"\b(?:ambient_authority|open_ambient_dir)\b|"
    r"\buse\s+cap_std::[^;\n]*\b(?:ambient_authority|open_ambient_dir)\s+as\b"
)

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
        if rel == "THIRD_PARTY_LICENSES.txt":
            # Verbatim generated upstream license texts (e.g. Unicode-3.0).
            continue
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


_RUST_TEST_ATTR_NAMES = frozenset(
    {
        "test",
        "core::prelude::v1::test",
        "std::prelude::v1::test",
        "tokio::test",
    }
)
_RUST_CFG_ATTR_RE = re.compile(r"^cfg\s*\((.*)\)$", re.DOTALL)
_RUST_IDENT_RE = re.compile(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*")


def _strip_rust_comments_and_literals(text: str) -> str:
    """Replace Rust comments and string/char literal interiors with spaces, keeping newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        is_word_start = i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        if is_word_start and (
            text[i : i + 2] in ('r"', "r#") or text[i : i + 3] in ('br"', "br#", 'cr"', "cr#")
        ):
            prefix_len = 2 if ch in ("b", "c") else 1
            k = i + prefix_len
            while k < n and text[k] == "#":
                k += 1
            if k < n and text[k] == '"':
                hashes = k - (i + prefix_len)
                out.append(" " * (k + 1 - i))
                i = k + 1
                while i < n:
                    if text[i] == '"':
                        end_hashes = 0
                        j = i + 1
                        while j < n and text[j] == "#" and end_hashes < hashes:
                            end_hashes += 1
                            j += 1
                        if end_hashes == hashes:
                            out.append(" " * (j - i))
                            i = j
                            break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        if is_word_start and (text[i : i + 2] == 'b"' or text[i : i + 2] == 'c"'):
            out.append("  ")
            i += 2
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n " if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == '"':
                    break
            continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n " if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == '"':
                    break
            continue
        if is_word_start and text[i : i + 2] == "b'":
            m_bch = _RUST_CHAR_LIT_RE.match(text, i + 1)
            if m_bch:
                span = text[i : m_bch.end()]
                out.append("".join("\n" if c == "\n" else " " for c in span))
                i = m_bch.end()
                continue
        if ch == "'":
            m_ch = _RUST_CHAR_LIT_RE.match(text, i)
            if m_ch:
                span = text[i : m_ch.end()]
                out.append("".join("\n" if c == "\n" else " " for c in span))
                i = m_ch.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_top_level_commas(expr: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(expr):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(expr[start:idx].strip())
            start = idx + 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _cfg_requires_test(expr: str) -> bool:
    s = expr.strip()
    if not s:
        return False
    if s == "test":
        return True
    paren = s.find("(")
    if paren > 0 and s.endswith(")"):
        op = s[:paren].strip()
        inner = s[paren + 1 : -1]
        if op == "not":
            return False
        if op in {"all", "any"}:
            return any(_cfg_requires_test(part) for part in _split_top_level_commas(inner))
    return False


def _cfg_is_test_only(expr: str) -> bool:
    """Return True iff cfg predicate holds only under #[cfg(test)] (strict for thin-index)."""
    s = expr.strip()
    if not s:
        return False
    if s == "test":
        return True
    paren = s.find("(")
    if paren > 0 and s.endswith(")"):
        op = s[:paren].strip()
        inner = s[paren + 1 : -1]
        if op == "not":
            return False
        parts = _split_top_level_commas(inner)
        if not parts:
            return False
        if op == "all":
            return any(_cfg_is_test_only(part) for part in parts)
        if op == "any":
            return all(_cfg_is_test_only(part) for part in parts)
    return False


def _is_forbidden_test_attr(attr_inner: str) -> bool:
    head = attr_inner.split("(", 1)[0]
    norm = re.sub(r"\s+", "", head).lstrip(":")
    return norm in _RUST_TEST_ATTR_NAMES


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def check_rust_zero_inline_tests(rel: str, text: str, errors: list[str]) -> None:
    """Reject inline #[cfg(test)] mod blocks and bare #[test]/#[tokio::test] in prod files."""
    clean = _strip_rust_comments_and_literals(text)
    n = len(clean)
    i = 0
    lineno = 1
    pending_cfg_test = False

    def _advance_to(target: int) -> None:
        nonlocal i, lineno
        if target > i:
            lineno += clean.count("\n", i, target)
            i = target

    while i < n:
        ch = clean[i]
        if ch.isspace():
            if ch == "\n":
                lineno += 1
            i += 1
            continue
        if ch == "#" and i + 1 < n and clean[i + 1] == "[":
            end = _find_matching_delim(clean, i + 1, "[", "]")
            if end == -1:
                break
            attr_line = lineno
            inner = clean[i + 2 : end].strip()
            if _is_forbidden_test_attr(inner):
                errors.append(
                    f"{rel}:{attr_line}: forbidden inline test attribute '#[{inner}]' in "
                    "production file (extract to sibling *_tests.rs or */tests.rs)"
                )
            else:
                m_cfg = _RUST_CFG_ATTR_RE.match(inner)
                if m_cfg and _cfg_requires_test(m_cfg.group(1)):
                    pending_cfg_test = True
            _advance_to(end + 1)
            continue
        if ch == "#" and i + 2 < n and clean[i + 1] == "!" and clean[i + 2] == "[":
            end = _find_matching_delim(clean, i + 2, "[", "]")
            if end == -1:
                break
            _advance_to(end + 1)
            continue
        if pending_cfg_test:
            m_word = _RUST_IDENT_RE.match(clean, i)
            if m_word:
                word = m_word.group(0)
                _advance_to(m_word.end())
                if word == "pub":
                    j = i
                    while j < n and clean[j].isspace():
                        j += 1
                    if j < n and clean[j] == "(":
                        vis_end = _find_matching_delim(clean, j, "(", ")")
                        if vis_end != -1:
                            _advance_to(vis_end + 1)
                    continue
                if word == "mod":
                    j = i
                    while j < n and clean[j].isspace():
                        j += 1
                    m_name = _RUST_IDENT_RE.match(clean, j)
                    if m_name:
                        mod_line = lineno + clean.count("\n", i, m_name.start())
                        mod_name = m_name.group(0)
                        k = m_name.end()
                        while k < n and clean[k].isspace():
                            k += 1
                        if k < n and clean[k] == "{":
                            errors.append(
                                f"{rel}:{mod_line}: forbidden inline cfg(test) module "
                                f"'mod {mod_name}' in production file (extract to sibling "
                                "*_tests.rs or */tests.rs)"
                            )
                        _advance_to(k + 1 if k < n else m_name.end())
                    pending_cfg_test = False
                    continue
                pending_cfg_test = False
                continue
            pending_cfg_test = False
            i += 1
            continue
        i += 1


def _is_thin_index_rust_file(rel: str, text: str) -> bool:
    """Return True if a prod Rust file is lib.rs, mod.rs, or owns a non-test external submodule."""
    name = rel.rsplit("/", 1)[-1]
    if name == "main.rs":
        return False
    if name in {"lib.rs", "mod.rs"}:
        return True
    clean = _strip_rust_comments_and_literals(text)
    n = len(clean)
    i = 0
    brace_depth = 0
    pending_cfg_test = False
    while i < n:
        ch = clean[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            pending_cfg_test = False
            i += 1
            continue
        if ch == "}":
            brace_depth = max(0, brace_depth - 1)
            pending_cfg_test = False
            i += 1
            continue
        if ch == "#" and i + 1 < n and clean[i + 1] == "[":
            end = _find_matching_delim(clean, i + 1, "[", "]")
            if end == -1:
                break
            if brace_depth == 0:
                inner = clean[i + 2 : end].strip()
                m_cfg = _RUST_CFG_ATTR_RE.match(inner)
                if m_cfg and _cfg_is_test_only(m_cfg.group(1)):
                    pending_cfg_test = True
            i = end + 1
            continue
        if ch == "#" and i + 2 < n and clean[i + 1] == "!" and clean[i + 2] == "[":
            end = _find_matching_delim(clean, i + 2, "[", "]")
            if end == -1:
                break
            i = end + 1
            continue
        if brace_depth > 0:
            i += 1
            continue
        m_word = _RUST_IDENT_RE.match(clean, i)
        if m_word:
            word = m_word.group(0)
            i = m_word.end()
            if word == "pub":
                j = i
                while j < n and clean[j].isspace():
                    j += 1
                if j < n and clean[j] == "(":
                    vis_end = _find_matching_delim(clean, j, "(", ")")
                    if vis_end != -1:
                        i = vis_end + 1
                continue
            if word == "mod":
                j = i
                while j < n and clean[j].isspace():
                    j += 1
                m_name = _RUST_IDENT_RE.match(clean, j)
                if m_name:
                    k = m_name.end()
                    while k < n and clean[k].isspace():
                        k += 1
                    if k < n and clean[k] == ";" and not pending_cfg_test:
                        return True
                    i = k if k < n else m_name.end()
                pending_cfg_test = False
                continue
            pending_cfg_test = False
            continue
        pending_cfg_test = False
        i += 1
    return False


def check_cluster_core_direct_fs(rel: str, text: str, errors: list[str]) -> None:
    """Reject unallowlisted ambient filesystem calls and path-based protox compilation."""
    if not rel.startswith(_DIRECT_FS_SCOPED_PREFIXES):
        return
    clean = _strip_rust_comments_and_literals(text)
    in_fs_allowlist = rel in DIRECT_FS_ALLOWLIST
    in_cap_allowlist = rel in AMBIENT_CAP_ALLOWLIST
    route_hint = (
        "CapDir / OperatorAssetResolver"
        if rel.startswith("crates/loadbench-cluster/src/")
        else "CapDir"
    )
    for lineno, line in enumerate(clean.splitlines(), start=1):
        if not in_fs_allowlist:
            for regex, msg in _DIRECT_FS_PATTERNS:
                if regex.search(line):
                    errors.append(
                        f"{rel}:{lineno}: forbidden {msg} outside ADR-0022 allowlist "
                        f"(route through {route_hint})"
                    )
                    break
        if not in_cap_allowlist and _AMBIENT_CAP_RE.search(line):
            errors.append(
                f"{rel}:{lineno}: forbidden ambient capability acquisition outside "
                "crates/loadbench-core/src/safety/cap_fs.rs"
            )


def check_tracked_files(files: list[pathlib.Path], errors: list[str]) -> None:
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

        if rel.startswith("crates/") and _is_prod_rust_path(rel):
            if len(lines) > DEFAULT_MAX_PROD_RS_LINES:
                errors.append(
                    f"{rel}: {len(lines)} lines exceeds maximum limit {DEFAULT_MAX_PROD_RS_LINES} "
                    f"(split into focused submodules or extract sibling *_tests.rs)"
                )
            if _is_thin_index_rust_file(rel, text) and len(lines) > DEFAULT_MAX_THIN_INDEX_LINES:
                errors.append(
                    f"{rel}: {len(lines)} lines exceeds thin-index limit {DEFAULT_MAX_THIN_INDEX_LINES} "
                    "(keep lib.rs, mod.rs, and parent index files thin re-export routers)"
                )
            check_rust_zero_inline_tests(rel, text, errors)
            check_cluster_core_direct_fs(rel, text, errors)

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



MAX_NEW_PROD_FILE_LINES = 500
MAX_EXISTING_PROD_FILE_ADDED_LINES = 350
PROD_CODE_EXTS: frozenset[str] = frozenset(
    {".swift", ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".kt", ".java"}
)
_MODULARITY_EXEMPT_DIRS: frozenset[str] = frozenset(
    {"tests", "__tests__", "migrations", "generated", "fixtures", "vendor", "node_modules"}
)
_MODULARITY_EXEMPT_NAME_GLOBS: tuple[str, ...] = (
    "test_*.py",
    "*_test.py",
    "*_test.go",
    "*_test.rs",
    "*tests.swift",
    "*test.swift",
    "*.test.*",
    "*.spec.*",
    "*.generated.*",
    "*.gen.*",
    "*.pb.*",
    "*.min.*",
)
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")
_UI_VIEW_FILE_RE = re.compile(r"(?:^|[A-Za-z0-9_])View\.(?:swift|tsx|jsx|vue|svelte)$")
_SWIFT_VIEW_IMPORT_RE = re.compile(
    r"^\s*(?:@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|package|internal|fileprivate|private)\s+)?"
    r"import\s+(?:(?:typealias|struct|class|enum|protocol|let|var|func)\s+)?"
    r"(?:Network|Security|XPC|SQLite3|Darwin)\b"
)
_SWIFT_VIEW_TYPE_RE = re.compile(
    r"^\s*(?:(?:@[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?|"
    r"public|package|internal|private|fileprivate|open|final|nonisolated|distributed)\s+)*"
    r"(?:class|actor)\s+[A-Za-z0-9_]+"
    r"(?:Controller|Coordinator|Service|Manager|Store|Client|Adapter|Repository|Runner|Executor)\b"
)
_JS_VIEW_IMPORT_RE = re.compile(
    r"""(?:from\s+|\brequire\s*\(\s*|\bimport\s*(?:\(\s*)?)["']"""
    r"""(?:(?:node:)?(?:child_process|fs|net|tls|dgram|dns|worker_threads)(?:/[^"']*)?|"""
    r"""(?:pg|sqlite3|better-sqlite3)(?:/[^"']*)?)["']"""
)
_COMMENT_PREFIXES = ("//", "/*", "*", "<!--")


def is_modularity_exempt(rel: str) -> bool:
    if rel == "scripts/lint-invariants.py":
        return True
    parts = [p.lower() for p in rel.split("/")]
    if any(part in _MODULARITY_EXEMPT_DIRS for part in parts[:-1]):
        return True
    name_lower = parts[-1]
    return any(fnmatch.fnmatch(name_lower, pat) for pat in _MODULARITY_EXEMPT_NAME_GLOBS)


def has_file_marker(lines: list[str], marker: str, max_lines: int = 25) -> bool:
    pat = re.compile(rf"^\s*(?://|#|/\*|\*|<!--)\s*{re.escape(marker)}\s*:\s*\S")
    return any(pat.search(line) for line in lines[:max_lines])


def has_inline_or_file_marker(lines: list[str], lineno: int, marker: str) -> bool:
    if has_file_marker(lines, marker):
        return True
    pat = re.compile(rf"^\s*(?://|#|/\*|\*|<!--)\s*{re.escape(marker)}\s*:\s*\S")
    start = max(1, lineno - 2)
    return any(
        1 <= ln <= len(lines) and pat.search(lines[ln - 1]) for ln in range(start, lineno + 1)
    )


def git_rev_parse(root: pathlib.Path, ref: str) -> str | None:
    if not ref:
        return None
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    sha = res.stdout.strip()
    return sha if _HEX_SHA_RE.fullmatch(sha) else None


def resolve_diff_base(root: pathlib.Path) -> str | None:
    head_sha = git_rev_parse(root, "HEAD")
    if not head_sha:
        return None
    candidates: list[str] = []
    env_base = os.environ.get("SFA_BASE_SHA", "").strip()
    if env_base:
        candidates.append(env_base)
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    try:
        branch_res = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        branch = branch_res.stdout.strip() if branch_res.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        branch = ""
    if branch not in {"main", "master"}:
        candidates.extend(["origin/main", "main", "origin/master", "master"])
    for ref in candidates:
        resolved = git_rev_parse(root, ref)
        if not resolved:
            continue
        try:
            mb = subprocess.run(
                ["git", "merge-base", resolved, head_sha],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        sha = mb.stdout.strip()
        if mb.returncode == 0 and _HEX_SHA_RE.fullmatch(sha):
            return sha
    return None


def diff_target_args(
    root: pathlib.Path,
    base_sha: str | None,
) -> tuple[list[list[str]], str | None]:
    head_sha = git_rev_parse(root, "HEAD")
    safe_base = git_rev_parse(root, base_sha) if base_sha else None
    if safe_base and head_sha and safe_base != head_sha:
        return [[safe_base]], safe_base
    if head_sha:
        return [["HEAD"], ["--cached"]], head_sha
    return [["--cached"]], None


def collect_diff_file_stats(
    root: pathlib.Path,
    base_sha: str | None,
) -> tuple[set[str], dict[str, int], str | None]:
    targets, base_ref = diff_target_args(root, base_sha)
    new_files: set[str] = set()
    added_counts: dict[str, int] = {}
    for target in targets:
        try:
            add_res = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--no-color",
                    "--no-renames",
                    "--diff-filter=A",
                    "--name-only",
                    "-z",
                    *target,
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            add_res = None
        if add_res is not None and add_res.returncode == 0:
            for rel in add_res.stdout.split("\x00"):
                if rel:
                    new_files.add(rel)

        try:
            stat_res = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--no-color",
                    "--no-renames",
                    "--numstat",
                    "-z",
                    *target,
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            stat_res = None
        if stat_res is not None and stat_res.returncode == 0:
            for rec in stat_res.stdout.split("\x00"):
                if not rec:
                    continue
                cols = rec.split("\t", 2)
                if len(cols) != 3 or cols[0] == "-":
                    continue
                try:
                    added = int(cols[0])
                except ValueError:
                    continue
                rel = cols[2]
                if rel:
                    added_counts[rel] = max(added_counts.get(rel, 0), added)
    return new_files, added_counts, base_ref


def base_line_count(root: pathlib.Path, base_ref: str | None, rel: str) -> int | None:
    if base_ref is None or not _HEX_SHA_RE.fullmatch(base_ref):
        return None
    try:
        res = subprocess.run(
            ["git", "show", f"{base_ref}:{rel}"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return len(res.stdout.splitlines())


def check_modularity_invariants(
    root: pathlib.Path,
    files: list[pathlib.Path],
    base_sha: str | None,
    legacy_large_file_baselines: dict[str, int],
    errors: list[str],
) -> None:
    new_files, added_counts, base_ref = collect_diff_file_stats(root, base_sha)
    for path in files:
        if path.suffix.lower() not in PROD_CODE_EXTS or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if is_modularity_exempt(rel):
            continue
        in_legacy = rel in legacy_large_file_baselines
        in_new = rel in new_files
        in_modified = rel in added_counts
        if not (in_legacy or in_new or in_modified):
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        cur_len = len(lines)
        prev_len = (
            base_line_count(root, base_ref, rel)
            if (in_legacy and base_ref is not None)
            or (in_modified and not in_new and cur_len > MAX_NEW_PROD_FILE_LINES)
            else None
        )
        if in_legacy and not in_modified and prev_len is not None and cur_len <= prev_len:
            continue
        still_oversized_legacy = in_legacy and (
            prev_len is None or prev_len > MAX_NEW_PROD_FILE_LINES
        )
        if still_oversized_legacy:
            baseline = legacy_large_file_baselines[rel]
            effective_cap = min(baseline, prev_len) if prev_len is not None else baseline
            if cur_len > effective_cap:
                errors.append(
                    f"{rel}: legacy large file grew from baseline {effective_cap} to {cur_len} "
                    "lines; shrink or split into focused modules"
                )
        if has_file_marker(lines, "allow-large-file"):
            continue
        if in_new and cur_len > MAX_NEW_PROD_FILE_LINES:
            errors.append(
                f"{rel}: new production file has {cur_len} lines "
                f"(limit {MAX_NEW_PROD_FILE_LINES}); split into focused modules "
                "or add `allow-large-file: <reason>` at top of file"
            )
        elif in_modified and not in_new:
            added = added_counts.get(rel, 0)
            if added > MAX_EXISTING_PROD_FILE_ADDED_LINES:
                errors.append(
                    f"{rel}: added {added} lines in one diff "
                    f"(limit {MAX_EXISTING_PROD_FILE_ADDED_LINES}); extract a focused module "
                    "or add `allow-large-file: <reason>` at top of file"
                )
            if (
                not still_oversized_legacy
                and prev_len is not None
                and prev_len <= MAX_NEW_PROD_FILE_LINES
                and cur_len > MAX_NEW_PROD_FILE_LINES
            ):
                errors.append(
                    f"{rel}: grew from {prev_len} to {cur_len} lines, crossing "
                    f"limit {MAX_NEW_PROD_FILE_LINES}; extract a focused module "
                    "or add `allow-large-file: <reason>` at top of file"
                )


def _read_lines_for_view(
    root: pathlib.Path,
    cache: dict[str, list[str]],
    rel: str,
) -> list[str]:
    if rel not in cache:
        p = root / rel
        try:
            cache[rel] = p.read_text(encoding="utf-8").splitlines() if p.is_file() else []
        except (OSError, UnicodeDecodeError):
            cache[rel] = []
    return cache[rel]


def check_added_ui_view_boundaries(
    root: pathlib.Path,
    added_lines: list[tuple[str, int, str]],
    errors: list[str],
) -> None:
    file_cache: dict[str, list[str]] = {}
    for rel, lineno, text_line in added_lines:
        filename = pathlib.Path(rel).name
        if not _UI_VIEW_FILE_RE.search(filename) or is_modularity_exempt(rel):
            continue
        stripped = text_line.lstrip()
        if stripped.startswith(_COMMENT_PREFIXES):
            continue
        file_lines = _read_lines_for_view(root, file_cache, rel)
        if has_inline_or_file_marker(file_lines, lineno, "allow-view-logic"):
            continue
        if filename.endswith(".swift"):
            if _SWIFT_VIEW_IMPORT_RE.match(text_line):
                errors.append(
                    f"{rel}:{lineno}: UI view file must not import low-level I/O/security module; "
                    "move to a service/adapter or annotate `// allow-view-logic: <reason>`"
                )
            elif _SWIFT_VIEW_TYPE_RE.match(text_line):
                errors.append(
                    f"{rel}:{lineno}: UI view file must not declare controller/coordinator/store "
                    "types; move to a dedicated file or annotate `// allow-view-logic: <reason>`"
                )
        elif _JS_VIEW_IMPORT_RE.search(text_line):
            errors.append(
                f"{rel}:{lineno}: UI view file must not import server/DB/process modules; "
                "move to a service module or annotate `// allow-view-logic: <reason>`"
            )

def main() -> int:
    if "--impacted-docs" in sys.argv[1:]:
        for doc in resolve_impacted_docs():
            print(doc)
        return 0
    errors: list[str] = []
    tracked_files = git_tracked_files()
    base_sha = _resolve_diff_base()
    added_lines = _collect_added_diff_lines(base_sha)
    check_gitignore(errors)
    check_adr_status_parity(errors)
    check_tracked_files(tracked_files, errors)
    check_added_lines_for_em_dash(added_lines, errors)
    check_added_doc_hygiene(added_lines, errors)
    check_added_rust_invariants(added_lines, errors)
    check_modularity_invariants(ROOT, tracked_files, base_sha, LEGACY_LARGE_FILE_BASELINES, errors)
    check_added_ui_view_boundaries(ROOT, added_lines, errors)
    if errors:
        for err in errors:
            print(f"INVARIANT_ERROR: {err}", file=sys.stderr)
        return 1
    print("lint-invariants: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
