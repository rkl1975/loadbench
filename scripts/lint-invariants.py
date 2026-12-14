#!/usr/bin/env python3
"""Deterministic invariant ratchet (<1s, zero AI tokens)."""
from __future__ import annotations

import fnmatch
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
# Existing monoliths are grandfathered at their 0feddee baseline (+50 line buffer for M11 bug
# fixes) and must shrink as M12 and M13 decompose them.
DEFAULT_MAX_PROD_RS_LINES = 1000
RATCHETED_PROD_RS_LIMITS: dict[str, int] = {
    "crates/loadbench-cli/src/ui/attach.rs": 1403,
    "crates/loadbench-cluster/src/coordinator.rs": 1140,
    "crates/loadbench-cluster/src/merge.rs": 1367,
    "crates/loadbench-core/src/config/strict.rs": 1257,
    "crates/loadbench-core/src/config/types.rs": 2130,
    "crates/loadbench-core/src/engine/find_limit.rs": 1451,
    "crates/loadbench-core/src/engine/lifecycle.rs": 2256,
    "crates/loadbench-core/src/engine/llm_exec.rs": 1156,
    "crates/loadbench-core/src/engine/pacer.rs": 1407,
    "crates/loadbench-core/src/feeders/object_store.rs": 2322,
    "crates/loadbench-core/src/protocols/grpc.rs": 2151,
    "crates/loadbench-core/src/protocols/h3.rs": 1492,
    "crates/loadbench-core/src/protocols/llm.rs": 1936,
    "crates/loadbench-core/src/safety/jwt.rs": 1491,
    "crates/loadbench-core/src/safety/policy.rs": 1574,
    "crates/loadbench-core/src/safety/ssrf.rs": 1084,
    "crates/loadbench-core/src/safety/taint.rs": 1659,
    "crates/loadbench-core/src/thresholds/eval.rs": 1268,
    "crates/loadbench-core/src/transport/pool.rs": 1374,
    "crates/loadbench-core/src/transport/sigv4.rs": 1477,
    "crates/loadbench-mcp/src/tools.rs": 2128,
    "crates/loadbench-report/src/store.rs": 1280,
}

# Transitional M14 paired migrations: (src, dst) -> exact grandfathered line ceiling.
# Enforces a strict XOR check so exactly one of {src, dst} is git-tracked at all times.
TRANSITIONAL_M14_MIGRATIONS: dict[tuple[str, str], int] = {
    (
        "crates/loadbench-core/src/engine/replay.rs",
        "crates/loadbench-importers/src/replay_runner.rs",
    ): 1427,
    (
        "crates/loadbench-core/src/importers/openapi.rs",
        "crates/loadbench-importers/src/openapi.rs",
    ): 1415,
    (
        "crates/loadbench-core/src/importers/postman.rs",
        "crates/loadbench-importers/src/postman.rs",
    ): 1470,
    (
        "crates/loadbench-core/src/importers/replay.rs",
        "crates/loadbench-importers/src/replay.rs",
    ): 1511,
    (
        "crates/loadbench-core/src/scripting/rhai_hook.rs",
        "crates/loadbench-scripting/src/rhai_hook.rs",
    ): 1088,
    (
        "crates/loadbench-core/src/scripting/wasm_hook.rs",
        "crates/loadbench-scripting/src/wasm_hook.rs",
    ): 1395,
}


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


def check_tracked_files(files: list[pathlib.Path], errors: list[str]) -> None:
    tracked_rels = {path.relative_to(ROOT).as_posix() for path in files}
    for rel in sorted(RATCHETED_PROD_RS_LIMITS):
        if rel not in tracked_rels:
            errors.append(
                f"RATCHETED_PROD_RS_LIMITS entry does not resolve to a tracked file: {rel}"
            )

    migration_limits: dict[str, int] = {}
    for (src, dst), limit in sorted(TRANSITIONAL_M14_MIGRATIONS.items()):
        has_src = src in tracked_rels
        has_dst = dst in tracked_rels
        if has_src and has_dst:
            errors.append(
                f"TRANSITIONAL_M14_MIGRATIONS pair has both source and destination tracked: "
                f"{src} and {dst}"
            )
        elif not has_src and not has_dst:
            errors.append(
                f"TRANSITIONAL_M14_MIGRATIONS pair has neither source nor destination tracked: "
                f"{src} -> {dst}"
            )
        migration_limits[src] = limit
        migration_limits[dst] = limit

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
            limit = RATCHETED_PROD_RS_LIMITS.get(
                rel,
                migration_limits.get(rel, DEFAULT_MAX_PROD_RS_LINES),
            )
            if len(lines) > limit:
                errors.append(
                    f"{rel}: {len(lines)} lines exceeds ratcheted limit {limit} "
                    f"(split into focused submodules or extract sibling *_tests.rs)"
                )


def main() -> int:
    errors: list[str] = []
    check_gitignore(errors)
    check_adr_status_parity(errors)
    check_tracked_files(git_tracked_files(), errors)
    if errors:
        for err in errors:
            print(f"INVARIANT_ERROR: {err}", file=sys.stderr)
        return 1
    print("lint-invariants: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
