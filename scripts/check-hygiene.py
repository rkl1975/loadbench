#!/usr/bin/env python3
"""Deterministic toolchain, container, workflow, Dependabot, and docs hygiene check.

Python 3 standard library only (runs standalone or via `just hygiene` and CI).
Exits 0 on pass, 1 on any policy violation.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

STALE_DEBIAN_TOKENS = ("debian11", "debian12", "bullseye", "bookworm")
MIN_ALPINE_VERSION = (3, 22)
STALE_RUNNERS = {"ubuntu-20.04", "ubuntu-22.04", "macos-12", "macos-13", "macos-14"}
DISALLOWED_RELEASE_TRIGGERS = {
    "push",
    "pull_request",
    "pull_request_target",
    "release",
    "schedule",
}
RELEASE_SENSITIVE_WORKFLOWS = ("stage.yml", "release.yml", "bench.yml")
GENERATED_CODE_DEPENDENCY_EXCEPTIONS = {
    ("loadbench-cluster", "prost"): (
        "prost-build output included through tonic::include_proto references ::prost"
    ),
    ("loadbench-cluster", "tonic-prost"): (
        "tonic-prost-build output references tonic_prost::ProstCodec"
    ),
}


def check_rust_toolchain_and_cargo(errors: list[str]) -> None:
    tc_path = ROOT / "rust-toolchain.toml"
    if not tc_path.is_file():
        errors.append("rust-toolchain.toml: missing root toolchain file")
    else:
        data = tomllib.loads(tc_path.read_text(encoding="utf-8"))
        tc = data.get("toolchain")
        if not isinstance(tc, dict):
            errors.append("rust-toolchain.toml: missing [toolchain] table")
        else:
            if tc.get("channel") != "stable":
                errors.append(
                    f"rust-toolchain.toml: toolchain.channel must be 'stable' (got {tc.get('channel')!r})"
                )
            if "components" in tc:
                errors.append(
                    "rust-toolchain.toml: must not set toolchain.components (keep minimal-profile release jobs lean)"
                )

    manifests = [ROOT / "Cargo.toml", ROOT / "fuzz" / "Cargo.toml"]
    manifests.extend(sorted((ROOT / "crates").glob("*/Cargo.toml")))
    for manifest in manifests:
        rel = manifest.relative_to(ROOT).as_posix()
        if not manifest.is_file():
            errors.append(f"{rel}: missing Cargo.toml")
            continue
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        ws_pkg = data.get("workspace", {}).get("package", {})
        pkg = data.get("package", {})
        if isinstance(ws_pkg, dict) and "rust-version" in ws_pkg:
            errors.append(f"{rel}: forbidden [workspace.package].rust-version MSRV pin")
        if isinstance(pkg, dict) and "rust-version" in pkg:
            errors.append(f"{rel}: forbidden [package].rust-version MSRV pin")
        if rel == "Cargo.toml":
            if ws_pkg.get("edition") != "2024":
                errors.append(
                    f"{rel}: [workspace.package].edition must be '2024' (got {ws_pkg.get('edition')!r})"
                )
        elif rel == "fuzz/Cargo.toml":
            if pkg.get("edition") != "2024":
                errors.append(
                    f"{rel}: [package].edition must be '2024' (got {pkg.get('edition')!r})"
                )
        else:
            ed = pkg.get("edition")
            if ed != "2024" and ed != {"workspace": True}:
                errors.append(
                    f"{rel}: [package].edition must be workspace or '2024' (got {ed!r})"
                )


def _non_test_module_source_text(crate_root: Path) -> str:
    src_root = crate_root / "src"
    if not src_root.is_dir():
        return ""
    parts: list[str] = []
    for source in sorted(src_root.rglob("*.rs")):
        rel_parts = source.relative_to(src_root).parts
        if (
            source.name == "tests.rs"
            or source.name.endswith("_tests.rs")
            or "tests" in rel_parts[:-1]
        ):
            continue
        parts.append(source.read_text(encoding="utf-8"))
    return "\n".join(parts)


def check_direct_dependency_usage(errors: list[str]) -> None:
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        rel = manifest.relative_to(ROOT).as_posix()
        crate_root = manifest.parent
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        dependencies = data.get("dependencies", {})
        if not isinstance(dependencies, dict):
            continue
        non_test_text = _non_test_module_source_text(crate_root)
        for dep in sorted(dependencies):
            if (crate_root.name, dep) in GENERATED_CODE_DEPENDENCY_EXCEPTIONS:
                continue
            ident = re.escape(dep.replace("-", "_"))
            direct_ref = re.compile(
                rf"(?:use\s+(?:::)?{ident}(?![A-Za-z0-9_])"
                rf"|extern\s+crate\s+{ident}(?![A-Za-z0-9_])"
                rf"|(?<![A-Za-z0-9_:]){ident}::"
                rf"|(?<![A-Za-z0-9_])::{ident}::)"
            )
            if not direct_ref.search(non_test_text):
                errors.append(
                    f"{rel}: normal dependency '{dep}' has no direct crate references "
                    "in scanned non-test files; move it to dev-dependencies/build-dependencies or remove it"
                )


def _strip_from_args(tokens: list[str]) -> list[str]:
    out = []
    for tok in tokens:
        if tok.startswith("--"):
            continue
        out.append(tok)
    return out


def check_dockerfiles(errors: list[str]) -> None:
    dockerfiles = sorted(ROOT.glob("Dockerfile*"))
    if not dockerfiles:
        errors.append("Dockerfiles: none found at repo root")
        return

    rust_refs: dict[str, str] = {}
    ref_re = re.compile(r"^([^:@\s]+):([^@\s]+)@sha256:([0-9a-f]{64})$")
    alpine_ver_re = re.compile(r"^(\d+)\.(\d+)(?:\.\d+)?$")

    for df in dockerfiles:
        rel = df.relative_to(ROOT).as_posix()
        aliases: set[str] = set()
        for lineno, raw_line in enumerate(df.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if parts[0].upper() != "FROM":
                continue
            rest = _strip_from_args(parts[1:])
            if not rest:
                errors.append(f"{rel}:{lineno}: malformed FROM line")
                continue
            image_ref = rest[0]
            if len(rest) >= 3 and rest[1].upper() == "AS":
                aliases.add(rest[2])
            if image_ref == "scratch" or image_ref in aliases:
                continue

            m = ref_re.match(image_ref)
            if not m:
                errors.append(
                    f"{rel}:{lineno}: base image '{image_ref}' must match <repo>:<tag>@sha256:<64-hex>"
                )
                continue
            repo, tag, _digest = m.groups()
            lower_ref = image_ref.lower()
            if tag == "latest":
                errors.append(f"{rel}:{lineno}: ':latest' base tag is forbidden ('{image_ref}')")
            for bad in STALE_DEBIAN_TOKENS:
                if bad in lower_ref:
                    errors.append(
                        f"{rel}:{lineno}: stale Debian base '{bad}' in '{image_ref}' (use debian13 or newer)"
                    )
            if repo in ("rust", "docker.io/library/rust"):
                if not re.match(r"^\d+\.\d+(?:\.\d+)?(?:-|$)", tag):
                    errors.append(
                        f"{rel}:{lineno}: major-only Rust tag '{image_ref}' is forbidden (use e.g. rust:1.100-alpine)"
                    )
                if "-alpine" in tag:
                    rust_refs[f"{rel}:{lineno}"] = image_ref
            if repo in ("alpine", "docker.io/library/alpine"):
                am = alpine_ver_re.match(tag)
                if not am:
                    errors.append(
                        f"{rel}:{lineno}: alpine base '{image_ref}' must use numeric version tag"
                    )
                else:
                    ver = (int(am.group(1)), int(am.group(2)))
                    if ver < MIN_ALPINE_VERSION:
                        errors.append(
                            f"{rel}:{lineno}: alpine {ver[0]}.{ver[1]} is below minimum {MIN_ALPINE_VERSION[0]}.{MIN_ALPINE_VERSION[1]}"
                        )

    unique_rust = set(rust_refs.values())
    if len(unique_rust) > 1:
        locs = ", ".join(f"{k}={v}" for k, v in sorted(rust_refs.items()))
        errors.append(f"Dockerfiles: rust:*-alpine builder images diverged: {locs}")


def check_yaml_and_workflows(errors: list[str]) -> None:
    has_pyyaml = importlib.util.find_spec("yaml") is not None
    yaml_mod = __import__("yaml") if has_pyyaml else None

    yaml_files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    yaml_files.extend([ROOT / "action" / "action.yml", ROOT / ".github" / "dependabot.yml"])

    uses_sha_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}\s+#\s+\S+")

    for yf in yaml_files:
        rel = yf.relative_to(ROOT).as_posix()
        if not yf.is_file():
            errors.append(f"{rel}: missing YAML file")
            continue
        text = yf.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if re.match(r"^ *\t", line):
                errors.append(f"{rel}:{lineno}: tab indentation is forbidden in YAML")
        if yaml_mod is not None:
            try:
                yaml_mod.safe_load(text)
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(f"{rel}: YAML parse failure: {exc}")

    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    for wf in workflows + [ROOT / "action" / "action.yml"]:
        rel = wf.relative_to(ROOT).as_posix()
        lines = wf.read_text(encoding="utf-8").splitlines()
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            um = re.match(r"^(?:-\s+)?uses:\s*(.+?)\s*$", stripped)
            if not um:
                continue
            val = um.group(1)
            if val.startswith("./"):
                continue
            if not uses_sha_re.match(val):
                errors.append(
                    f"{rel}:{lineno}: 'uses: {val}' must pin a 40-char commit SHA with a '# <version>' comment"
                )

    for wf in workflows:
        rel = wf.relative_to(ROOT).as_posix()
        text = wf.read_text(encoding="utf-8")
        lines = text.splitlines()
        if not re.search(r"(?m)^permissions:\s*\{\s*\}\s*(?:#.*)?$", text):
            errors.append(f"{rel}: missing top-level 'permissions: {{}}'")

        # Check runs-on labels.
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            rm = re.match(r"^runs-on:\s*([^\s#]+)", stripped)
            if rm and rm.group(1) in STALE_RUNNERS:
                errors.append(
                    f"{rel}:{lineno}: stale runner label '{rm.group(1)}' (use ubuntu-latest / macos-latest)"
                )

        # Check dtolnay/rust-toolchain steps on non-fuzz workflows use toolchain: stable.
        if wf.name != "fuzz.yml":
            in_rust_tc_step = False
            step_indent = 0
            saw_toolchain_stable = False
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                indent = len(line) - len(line.lstrip(" "))
                if in_rust_tc_step:
                    if indent <= step_indent or stripped.startswith("- "):
                        if not saw_toolchain_stable:
                            errors.append(
                                f"{rel}:{lineno}: dtolnay/rust-toolchain step must set 'toolchain: stable'"
                            )
                        in_rust_tc_step = False
                    elif re.match(r"^toolchain:\s*stable\s*(?:#.*)?$", stripped):
                        saw_toolchain_stable = True
                    elif re.match(r"^toolchain:\s*\S+", stripped):
                        errors.append(
                            f"{rel}:{lineno}: non-fuzz workflow must pin dtolnay/rust-toolchain to 'stable' (got '{stripped}')"
                        )
                if "uses: dtolnay/rust-toolchain@" in stripped:
                    in_rust_tc_step = True
                    step_indent = indent
                    saw_toolchain_stable = False
            if in_rust_tc_step and not saw_toolchain_stable:
                errors.append(f"{rel}: dtolnay/rust-toolchain step must set 'toolchain: stable'")

        # Verify stage/release/bench workflows never enable automatic push/PR/release triggers.
        if wf.name in RELEASE_SENSITIVE_WORKFLOWS:
            in_on = False
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if re.match(r"^on:\s*(?:#.*)?$", line):
                    in_on = True
                    continue
                if in_on:
                    if not line.startswith(" "):
                        in_on = False
                        continue
                    tm = re.match(r"^\s{2}([A-Za-z0-9_-]+)\s*:", line)
                    if tm and tm.group(1) in DISALLOWED_RELEASE_TRIGGERS:
                        errors.append(
                            f"{rel}:{lineno}: release-sensitive workflow must not enable '{tm.group(1)}:' trigger"
                        )

    # Verify fuzz/README.md cargo-fuzz version matches fuzz.yml CARGO_FUZZ_VERSION.
    fuzz_yml = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text(encoding="utf-8")
    fuzz_readme = (ROOT / "fuzz" / "README.md").read_text(encoding="utf-8")
    ym = re.search(r'(?m)^  CARGO_FUZZ_VERSION:\s*"([^"]+)"', fuzz_yml)
    rm = re.search(r"cargo install cargo-fuzz --locked --version (\S+)", fuzz_readme)
    if not ym or not rm:
        errors.append("fuzz: could not verify CARGO_FUZZ_VERSION parity between fuzz.yml and fuzz/README.md")
    elif ym.group(1) != rm.group(1):
        errors.append(
            f"fuzz/README.md cargo-fuzz version ({rm.group(1)}) != .github/workflows/fuzz.yml CARGO_FUZZ_VERSION ({ym.group(1)})"
        )


def _parse_dependabot_entries(text: str) -> dict[str, set[str]]:
    ecosystems: dict[str, set[str]] = {}
    current_eco: str | None = None
    in_dirs = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        em = re.match(r'^\s*-\s+package-ecosystem:\s*["\']?([^"\'\s]+)["\']?\s*$', line)
        if em:
            current_eco = em.group(1)
            ecosystems.setdefault(current_eco, set())
            in_dirs = False
            continue
        if current_eco is None:
            continue
        dm = re.match(r'^\s*directory:\s*["\']?([^"\'\s]+)["\']?\s*$', line)
        if dm:
            ecosystems[current_eco].add(dm.group(1))
            in_dirs = False
            continue
        if re.match(r"^\s*directories:\s*$", line):
            in_dirs = True
            continue
        if in_dirs:
            lm = re.match(r'^\s*-\s*["\']?([^"\'\s]+)["\']?\s*$', line)
            if lm:
                ecosystems[current_eco].add(lm.group(1))
            else:
                in_dirs = False
    return ecosystems


def check_dependabot(errors: list[str]) -> None:
    dep_path = ROOT / ".github" / "dependabot.yml"
    if not dep_path.is_file():
        errors.append(".github/dependabot.yml: missing Dependabot configuration")
        return
    text = dep_path.read_text(encoding="utf-8")
    if not re.search(r"(?m)^version:\s*2\s*$", text):
        errors.append(".github/dependabot.yml: must specify 'version: 2'")

    ecosystems = _parse_dependabot_entries(text)
    required = {
        "cargo": {"/", "/fuzz"},
        "github-actions": {"/", "/action"},
        "docker": {"/"},
    }
    for eco, dirs in required.items():
        configured = ecosystems.get(eco, set())
        missing = sorted(dirs - configured)
        if missing:
            errors.append(
                f".github/dependabot.yml: ecosystem '{eco}' missing directories {missing}"
            )

    if (ROOT / "package.json").exists() and "npm" not in ecosystems:
        errors.append(".github/dependabot.yml: package.json present without 'npm' ecosystem")
    if ((ROOT / "pyproject.toml").exists() or (ROOT / "requirements.txt").exists()) and not (
        {"pip", "uv"} & set(ecosystems.keys())
    ):
        errors.append(".github/dependabot.yml: Python manifest present without 'pip'/'uv' ecosystem")
    if (ROOT / "go.mod").exists() and "gomod" not in ecosystems:
        errors.append(".github/dependabot.yml: go.mod present without 'gomod' ecosystem")

    compose = ROOT / "deploy" / "docker-compose.yml"
    if compose.is_file():
        has_compose_images = any(
            re.match(r"^\s*image\s*:", line)
            for line in compose.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        if has_compose_images and "docker-compose" not in ecosystems:
            errors.append(
                ".github/dependabot.yml: deploy/docker-compose.yml uses 'image:' without 'docker-compose' ecosystem"
            )


def check_docs_and_agents(errors: list[str]) -> None:
    stale_patterns = [
        (re.compile(r"Requires Rust 1\.\d+"), "hardcoded MSRV version claim"),
        (re.compile(r"Rust 1\.(?:8\d|9\d)\+"), "stale hardcoded Rust version"),
        (re.compile(r"Python 3\.(?:8|9|10)\+?"), "stale Python minimum version"),
        (re.compile(r"static-debian1[012]"), "stale Debian distroless reference"),
    ]

    active_doc_paths = [
        ROOT / "README.md",
        ROOT / "AGENTS.md",
        ROOT / "SECURITY.md",
        ROOT / "fuzz" / "README.md",
        ROOT / "scripts" / "check-site.py",
    ]
    active_doc_paths.extend(sorted((ROOT / "docs").glob("*.md")))
    active_doc_paths.extend(sorted((ROOT / "docs" / "site").rglob("*.html")))

    for path in active_doc_paths:
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for pat, reason in stale_patterns:
                if pat.search(line):
                    errors.append(f"{rel}:{lineno}: {reason}: '{line.strip()}'")

    agents_path = ROOT / "AGENTS.md"
    agents_text = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""
    if "rust-toolchain.toml" not in agents_text or 'channel = "stable"' not in agents_text:
        errors.append(
            "AGENTS.md: must document root rust-toolchain.toml (channel = \"stable\") toolchain policy"
        )
    if (
        "explicit user permission" not in agents_text.lower()
        or "stage.yml" not in agents_text
        or "release.yml" not in agents_text
    ):
        errors.append(
            "AGENTS.md: must require explicit user permission before triggering GitHub Actions binary/stage/release workflows"
        )


def check_feature_matrix_parity(errors: list[str], root: Path = ROOT) -> None:
    cli_manifest = root / "crates" / "loadbench-cli" / "Cargo.toml"
    justfile_path = root / "justfile"
    ci_path = root / ".github" / "workflows" / "ci.yml"

    if not cli_manifest.is_file():
        errors.append("crates/loadbench-cli/Cargo.toml: missing manifest for feature parity check")
        return
    cli_data = tomllib.loads(cli_manifest.read_text(encoding="utf-8"))
    features_tbl = cli_data.get("features")
    if not isinstance(features_tbl, dict):
        errors.append("crates/loadbench-cli/Cargo.toml: missing [features] table")
        return
    cli_features = {k for k in features_tbl.keys() if k != "default"}

    if not justfile_path.is_file():
        errors.append("justfile: missing file for feature parity check")
    else:
        just_text = justfile_path.read_text(encoding="utf-8")
        jm = re.search(r'(?m)^optional_features\s*:=\s*"([^"]+)"', just_text)
        if not jm:
            errors.append('justfile: missing `optional_features := "..."` variable')
        else:
            just_tokens = jm.group(1).split()
            just_features = set(just_tokens)
            if len(just_tokens) != len(just_features):
                errors.append("justfile: duplicate entries in optional_features")
            missing_just = sorted(cli_features - just_features)
            extra_just = sorted(just_features - cli_features)
            if missing_just:
                errors.append(
                    f"justfile: optional_features missing loadbench-cli features {missing_just}"
                )
            if extra_just:
                errors.append(
                    f"justfile: optional_features has unknown features not in loadbench-cli {extra_just}"
                )
            if just_text.count("{{optional_features}}") < 2:
                errors.append(
                    "justfile: verify recipe must loop {{optional_features}} for both clippy and test"
                )

    if not ci_path.is_file():
        errors.append(".github/workflows/ci.yml: missing file for feature parity check")
    else:
        ci_text = ci_path.read_text(encoding="utf-8")
        cm = re.search(r"(?m)^\s*for feat in ([^;\n]+);\s*do\s*$", ci_text)
        if not cm:
            errors.append(
                ".github/workflows/ci.yml: missing `for feat in ...; do` loop in feature-clippy"
            )
        else:
            ci_tokens = cm.group(1).split()
            ci_features = set(ci_tokens)
            if len(ci_tokens) != len(ci_features):
                errors.append(".github/workflows/ci.yml: duplicate entries in feature-clippy loop")
            missing_ci = sorted(cli_features - ci_features)
            extra_ci = sorted(ci_features - cli_features)
            if missing_ci:
                errors.append(
                    f".github/workflows/ci.yml: feature-clippy missing loadbench-cli features {missing_ci}"
                )
            if extra_ci:
                errors.append(
                    f".github/workflows/ci.yml: feature-clippy has unknown features not in loadbench-cli {extra_ci}"
                )


def _scan_rust_strip_comments_and_strings(text: str) -> str:
    """Replace Rust comments and string/char literals with whitespace while preserving #[path = \"...\"] values."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_path_attr = False
    attr_depth = 0
    recent_ident = ""

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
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

        # Raw string literal: r"...", r#"..."#, br#"..."#
        raw_start = -1
        if ch == "r" and (nxt == '"' or nxt == "#") and not recent_ident:
            raw_start = i + 1
        elif ch == "b" and nxt == "r" and i + 2 < n and (text[i + 2] == '"' or text[i + 2] == "#") and not recent_ident:
            raw_start = i + 2
        if raw_start != -1:
            j = raw_start
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                end_pat = '"' + ("#" * hashes)
                end_idx = text.find(end_pat, j + 1)
                if end_idx == -1:
                    end_idx = n
                else:
                    end_idx += len(end_pat)
                span = text[i:end_idx]
                if in_path_attr:
                    out.append(span)
                else:
                    out.append("".join("\n" if c == "\n" else " " for c in span))
                i = end_idx
                recent_ident = ""
                continue

        # Normal or byte string literal: "..." or b"..."
        if ch == '"' or (ch == "b" and nxt == '"' and not recent_ident):
            start = i
            i += 2 if ch == "b" else 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            span = text[start:i]
            if in_path_attr:
                out.append(span)
            else:
                out.append('""')
                out.append("\n" * span.count("\n"))
            recent_ident = ""
            continue

        # Char literal vs lifetime (handle escaped single quote '\'' cleanly)
        if ch == "'" and i + 2 < n:
            if text[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                end_q = text.find("'", j)
                if end_q != -1 and end_q - i <= 10:
                    out.append("''")
                    i = end_q + 1
                    recent_ident = ""
                    continue
            elif text[i + 2] == "'":
                out.append("''")
                i += 3
                recent_ident = ""
                continue

        if ch == "#" and nxt == "[":
            attr_depth = 1
            out.append("#[")
            i += 2
            ahead = text[i : i + 24].lstrip()
            in_path_attr = bool(re.match(r"^(?:path\s*=|cfg\s*\()", ahead))
            recent_ident = ""
            continue

        if attr_depth > 0:
            if ch == "[":
                attr_depth += 1
            elif ch == "]":
                attr_depth -= 1
                if attr_depth == 0:
                    in_path_attr = False

        if ch.isalnum() or ch == "_":
            recent_ident += ch
        else:
            recent_ident = ""

        out.append(ch)
        i += 1

    return "".join(out)


def _find_matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        if text[idx] == open_ch:
            depth += 1
        elif text[idx] == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _is_test_attr(attr_body: str) -> bool:
    head = attr_body.strip().split("(", 1)[0].strip()
    return head == "test" or head.endswith("::test")


def _extract_path_attr(attr_body: str) -> str | None:
    m = re.match(r'^path\s*=\s*r?(#*)"([^"]*)"\1\s*$', attr_body.strip())
    return m.group(2) if m else None


def _attr_is_cfg_not_feature(attr_body: str) -> bool:
    stripped = attr_body.strip()
    cm = re.match(r"^cfg\s*\(", stripped)
    if not cm:
        return False
    close_cfg = _find_matching_delim(stripped, cm.end() - 1, "(", ")")
    inner = stripped[cm.end() : close_cfg] if close_cfg != -1 else stripped[cm.end() :]
    for nm in re.finditer(r"\bnot\s*\(", inner):
        close_not = _find_matching_delim(inner, nm.end() - 1, "(", ")")
        not_body = inner[nm.end() : close_not] if close_not != -1 else inner[nm.end() :]
        if re.search(r'\bfeature\s*=\s*(?:r#*)?"[^"]*"', not_body):
            return True
    return False


def _collect_tests_in_block(
    text: str,
    start: int,
    end: int,
    file_path: Path,
    mod_dir: Path,
    mod_prefix: tuple[str, ...],
    tests: set[str],
    visited: set[tuple[Path, tuple[str, ...], bool]],
    *,
    cfg_not_only: bool = False,
    inherited_cfg_not: bool = False,
) -> None:
    i = start
    pending_test = False
    pending_cfg_not = False
    pending_path: str | None = None
    in_stmt = False

    while i < end:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        if ch == "#" and i + 1 < end and text[i + 1] == "[":
            close_idx = _find_matching_delim(text, i + 1, "[", "]")
            if close_idx == -1:
                break
            attr_body = text[i + 2 : close_idx]
            if _is_test_attr(attr_body):
                pending_test = True
            if cfg_not_only and _attr_is_cfg_not_feature(attr_body):
                pending_cfg_not = True
            path_val = _extract_path_attr(attr_body)
            if path_val is not None:
                pending_path = path_val
            i = close_idx + 1
            continue

        if ch == "#" and i + 1 < end and text[i + 1] == "!" and i + 2 < end and text[i + 2] == "[":
            close_idx = _find_matching_delim(text, i + 2, "[", "]")
            if close_idx == -1:
                break
            if cfg_not_only and _attr_is_cfg_not_feature(text[i + 3 : close_idx]):
                inherited_cfg_not = True
            i = close_idx + 1
            continue

        if not in_stmt:
            slice_tail = text[i:end]
            mod_m = re.match(
                r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*([;{])",
                slice_tail,
            )
            if mod_m:
                mod_name, delim = mod_m.group(1), mod_m.group(2)
                after = i + mod_m.end()
                child_prefix = mod_prefix + (mod_name,)
                child_cfg_not = inherited_cfg_not or pending_cfg_not
                if delim == ";":
                    candidates: list[tuple[Path, Path]] = []
                    if pending_path is not None:
                        p1 = (mod_dir / pending_path).resolve()
                        p2 = (file_path.parent / pending_path).resolve()
                        candidates.append((p1, p1.parent))
                        if p2 != p1:
                            candidates.append((p2, p2.parent))
                    else:
                        c1 = (mod_dir / f"{mod_name}.rs").resolve()
                        c2 = (mod_dir / mod_name / "mod.rs").resolve()
                        candidates.append((c1, mod_dir / mod_name))
                        candidates.append((c2, c2.parent))
                    for child_file, child_mod_dir in candidates:
                        if child_file.is_file():
                            _collect_tests_in_file(
                                child_file,
                                child_mod_dir,
                                child_prefix,
                                tests,
                                visited,
                                cfg_not_only=cfg_not_only,
                                inherited_cfg_not=child_cfg_not,
                            )
                            break
                    pending_test = False
                    pending_cfg_not = False
                    pending_path = None
                    i = after
                    continue
                close_brace = _find_matching_delim(text, after - 1, "{", "}")
                if close_brace == -1:
                    break
                child_mod_dir = (
                    (mod_dir / pending_path).resolve()
                    if pending_path is not None
                    else mod_dir / mod_name
                )
                pending_test = False
                pending_cfg_not = False
                pending_path = None
                _collect_tests_in_block(
                    text,
                    after,
                    close_brace,
                    file_path,
                    child_mod_dir,
                    child_prefix,
                    tests,
                    visited,
                    cfg_not_only=cfg_not_only,
                    inherited_cfg_not=child_cfg_not,
                )
                i = close_brace + 1
                continue

            fn_m = re.match(
                r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
                r"(?:extern\s+\S+\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]",
                slice_tail,
            )
            if fn_m:
                if pending_test and (not cfg_not_only or inherited_cfg_not or pending_cfg_not):
                    tests.add("::".join(mod_prefix + (fn_m.group(1),)))
                pending_test = False
                pending_cfg_not = False
                pending_path = None
                in_stmt = True
                i += fn_m.end() - 1
                continue

        if ch == "{":
            close_brace = _find_matching_delim(text, i, "{", "}")
            if close_brace == -1:
                break
            pending_test = False
            pending_cfg_not = False
            pending_path = None
            in_stmt = False
            i = close_brace + 1
            continue
        if ch == "(":
            close_paren = _find_matching_delim(text, i, "(", ")")
            if close_paren == -1:
                break
            i = close_paren + 1
            continue
        if ch == ";":
            pending_test = False
            pending_cfg_not = False
            pending_path = None
            in_stmt = False
            i += 1
            continue

        in_stmt = True
        i += 1


def _collect_tests_in_file(
    file_path: Path,
    mod_dir: Path,
    mod_prefix: tuple[str, ...],
    tests: set[str],
    visited: set[tuple[Path, tuple[str, ...], bool]],
    *,
    cfg_not_only: bool = False,
    inherited_cfg_not: bool = False,
) -> None:
    key = (file_path.resolve(), mod_prefix, inherited_cfg_not)
    if key in visited:
        return
    visited.add(key)
    raw = file_path.read_text(encoding="utf-8")
    stripped = _scan_rust_strip_comments_and_strings(raw)
    _collect_tests_in_block(
        stripped,
        0,
        len(stripped),
        file_path,
        mod_dir,
        mod_prefix,
        tests,
        visited,
        cfg_not_only=cfg_not_only,
        inherited_cfg_not=inherited_cfg_not,
    )


def _discover_workspace_tests(root: Path) -> dict[str, set[str]]:
    pkg_tests: dict[str, set[str]] = {}
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return pkg_tests
    for crate_dir in sorted(crates_dir.iterdir()):
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg_name = data.get("package", {}).get("name", crate_dir.name)
        found: set[str] = set()
        visited: set[tuple[Path, tuple[str, ...], bool]] = set()

        for entry_name in ("lib.rs", "main.rs"):
            entry = crate_dir / "src" / entry_name
            if entry.is_file():
                _collect_tests_in_file(entry, entry.parent, (), found, visited)

        tests_dir = crate_dir / "tests"
        if tests_dir.is_dir():
            for entry in sorted(tests_dir.iterdir()):
                if entry.is_file() and entry.suffix == ".rs":
                    _collect_tests_in_file(entry, tests_dir, (), found, visited)
                elif entry.is_dir() and (entry / "main.rs").is_file():
                    _collect_tests_in_file(entry / "main.rs", entry, (), found, visited)

        pkg_tests[pkg_name] = found
    return pkg_tests


def _discover_cfg_not_feature_integration_tests(root: Path) -> dict[str, set[str]]:
    pkg_tests: dict[str, set[str]] = {}
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return pkg_tests
    for crate_dir in sorted(crates_dir.iterdir()):
        manifest = crate_dir / "Cargo.toml"
        tests_dir = crate_dir / "tests"
        if not manifest.is_file() or not tests_dir.is_dir():
            continue
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg_name = data.get("package", {}).get("name", crate_dir.name)
        found: set[str] = set()
        visited: set[tuple[Path, tuple[str, ...], bool]] = set()
        for entry in sorted(tests_dir.iterdir()):
            if entry.is_file() and entry.suffix == ".rs":
                _collect_tests_in_file(
                    entry, tests_dir, (), found, visited, cfg_not_only=True
                )
            elif entry.is_dir() and (entry / "main.rs").is_file():
                _collect_tests_in_file(
                    entry / "main.rs", entry, (), found, visited, cfg_not_only=True
                )
        if found:
            pkg_tests[pkg_name] = found
    return pkg_tests


def _split_top_level(expr: str, sep: str) -> list[str]:
    """Split on top-level `sep` outside parens, char classes, regexes, and escapes."""
    parts: list[str] = []
    start = 0
    depth = 0
    in_regex = False
    in_class = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch == "\\":
            i += 2
            continue
        if in_regex:
            if in_class:
                if ch == "]":
                    in_class = False
            elif ch == "[":
                in_class = True
            elif ch == "/":
                in_regex = False
            i += 1
            continue
        if ch == "/" and not in_class:
            in_regex = True
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "]":
            in_class = False
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append(expr[start:i])
            start = i + 1
        i += 1
    parts.append(expr[start:])
    return parts


def _expand_single_level_alternations(pattern: str) -> list[str]:
    """Expand unparenthesized top-level `|` and single-level `(...|...)` groups."""
    top_branches = _split_top_level(pattern, "|")
    if len(top_branches) > 1:
        out: list[str] = []
        for branch in top_branches:
            out.extend(_expand_single_level_alternations(branch))
        return out

    groups: list[tuple[int, int, list[str]]] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] == "[":
            i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
            i += 1
            continue
        if pattern[i] == "(":
            depth = 1
            j = i + 1
            parts: list[str] = []
            part_start = j
            if pattern[j : j + 2] == "?:":
                j += 2
                part_start = j
            has_nested = False
            while j < n and depth > 0:
                if pattern[j] == "\\":
                    j += 2
                    continue
                if pattern[j] == "(":
                    depth += 1
                    has_nested = True
                elif pattern[j] == ")":
                    depth -= 1
                    if depth == 0:
                        parts.append(pattern[part_start:j])
                        break
                elif pattern[j] == "|" and depth == 1:
                    parts.append(pattern[part_start:j])
                    part_start = j + 1
                j += 1
            if not has_nested and len(parts) > 1:
                groups.append((i, j + 1, parts))
            i = j + 1
            continue
        i += 1

    if not groups:
        return [pattern]
    expanded = [pattern]
    for start, end, parts in reversed(groups):
        next_expanded: list[str] = []
        for cur in expanded:
            for alt in parts:
                next_expanded.append(cur[:start] + alt + cur[end:])
        expanded = next_expanded
    return expanded


def _read_nextest_paren_arg(text: str, open_paren_idx: int) -> int:
    """Find matching ')' for a nextest predicate, respecting regex /.../ and backslash escapes."""
    depth = 0
    in_regex = False
    in_class = False
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if in_regex:
            if in_class:
                if ch == "]":
                    in_class = False
            elif ch == "[":
                in_class = True
            elif ch == "/":
                in_regex = False
            i += 1
            continue
        if ch == "/":
            in_regex = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_nextest_test_terms(
    filter_expr: str, *, inclusive_only: bool = False
) -> tuple[list[tuple[str | None, str]], list[str]]:
    """Extract (package_or_none, test_arg) pairs and parse errors from a nextest filter."""
    terms: list[tuple[str | None, str]] = []
    parse_errors: list[str] = []

    if inclusive_only:
        for branch in _split_top_level(filter_expr, "|"):
            b = branch.strip()
            if not b or re.search(r"\bnot\b", b):
                continue
            inner = b
            while inner.startswith("(") and _read_nextest_paren_arg(inner, 0) == len(inner) - 1:
                inner = inner[1:-1].strip()
            b_terms, b_errs = _extract_nextest_test_terms(inner, inclusive_only=False)
            terms.extend(b_terms)
            parse_errors.extend(b_errs)
        return terms, parse_errors

    pkg_re = re.compile(r"\bpackage\(([A-Za-z0-9_-]+)\)")
    test_re = re.compile(r"\btest\(")

    # Walk `&`-joined groups inside each `|` branch so package(X) scopes adjacent test(...) terms.
    for branch in _split_top_level(filter_expr, "|"):
        b = branch.strip()
        while b.startswith("(") and _read_nextest_paren_arg(b, 0) == len(b) - 1:
            b = b[1:-1].strip()
        sub_parts = _split_top_level(b, "&")
        branch_pkg: str | None = None
        for sp in sub_parts:
            pm = pkg_re.search(sp)
            if pm:
                branch_pkg = pm.group(1)
                break
        for sp in sub_parts:
            sp_stripped = sp.strip()
            if sp_stripped.startswith("(") and _read_nextest_paren_arg(sp_stripped, 0) == len(sp_stripped) - 1:
                nested_terms, nested_errs = _extract_nextest_test_terms(
                    sp_stripped[1:-1].strip(), inclusive_only=False
                )
                for npkg, narg in nested_terms:
                    terms.append((npkg if npkg is not None else branch_pkg, narg))
                parse_errors.extend(nested_errs)
                continue
            for m in test_re.finditer(sp):
                close_idx = _read_nextest_paren_arg(sp, m.end() - 1)
                if close_idx == -1:
                    parse_errors.append(f"unclosed test(...) expression in filter: {filter_expr!r}")
                    continue
                arg = sp[m.end() : close_idx].strip()
                if not arg:
                    parse_errors.append(f"empty test() expression in filter: {filter_expr!r}")
                    continue
                terms.append((branch_pkg, arg))

    return terms, parse_errors


def _parse_nextest_matcher(arg: str) -> tuple[str, str]:
    if arg.startswith("#/") and arg.endswith("/") and len(arg) >= 3:
        return "regex", arg[2:-1]
    if arg.startswith("/") and arg.endswith("/") and len(arg) >= 2:
        return "regex", arg[1:-1]
    if arg.startswith("="):
        return "exact", arg[1:]
    if arg.startswith("~"):
        return "substr", arg[1:]
    return "substr", arg


def _term_matches_name(arg: str, name: str) -> tuple[bool, str | None]:
    kind, val = _parse_nextest_matcher(arg)
    if kind == "regex":
        try:
            return bool(re.search(val, name)), None
        except re.error as exc:
            return False, f"invalid regex {arg!r}: {exc}"
    if kind == "exact":
        return name == val, None
    return val in name, None


def _test_arg_matches(arg: str, candidates: set[str]) -> tuple[list[str], str | None]:
    kind, val = _parse_nextest_matcher(arg)
    if kind == "regex":
        try:
            compiled = re.compile(val)
        except re.error as exc:
            return [], f"invalid regex {arg!r}: {exc}"
        unmatched: list[str] = []
        if not any(compiled.search(name) for name in candidates):
            unmatched.append(arg)
        else:
            for branch in _expand_single_level_alternations(val):
                try:
                    bre = re.compile(branch)
                except re.error as exc:
                    return [], f"invalid alternation regex {branch!r}: {exc}"
                if not any(bre.search(name) for name in candidates):
                    unmatched.append(f"/{branch}/")
        return unmatched, None
    for name in candidates:
        ok, err = _term_matches_name(arg, name)
        if err is not None:
            return [], err
        if ok:
            return [], None
    return [arg], None


def check_nextest_binary_parity(errors: list[str], root: Path = ROOT) -> None:
    nextest_path = root / ".config" / "nextest.toml"
    if not nextest_path.is_file():
        errors.append(".config/nextest.toml: missing file")
        return

    text = nextest_path.read_text(encoding="utf-8")
    referenced = sorted(set(re.findall(r"\bbinary\(([A-Za-z0-9_-]+)\)", text)))
    available: set[str] = set()
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        for crate_dir in crates_dir.iterdir():
            tests_dir = crate_dir / "tests"
            if not tests_dir.is_dir():
                continue
            for entry in tests_dir.iterdir():
                if entry.is_file() and entry.suffix == ".rs":
                    available.add(entry.stem)
                elif entry.is_dir() and (entry / "main.rs").is_file():
                    available.add(entry.name)

    stale = [name for name in referenced if name not in available]
    if stale:
        errors.append(
            f".config/nextest.toml: binary(...) entries not matching any crates/*/tests/ target: {stale}"
        )

    data = tomllib.loads(text)
    pkg_tests = _discover_workspace_tests(root)
    all_tests = set().union(*pkg_tests.values()) if pkg_tests else set()
    profiles = data.get("profile", {})
    if not isinstance(profiles, dict):
        return
    for prof_name, prof_cfg in profiles.items():
        if not isinstance(prof_cfg, dict):
            continue
        overrides = prof_cfg.get("overrides", [])
        if not isinstance(overrides, list):
            continue
        for idx, ov in enumerate(overrides):
            if not isinstance(ov, dict):
                continue
            flt = ov.get("filter")
            if not isinstance(flt, str):
                continue
            terms, parse_errors = _extract_nextest_test_terms(flt)
            for perr in parse_errors:
                errors.append(f".config/nextest.toml profile.{prof_name}.overrides[{idx}]: {perr}")
            for pkg, arg in terms:
                if pkg is not None:
                    if pkg not in pkg_tests:
                        errors.append(
                            f".config/nextest.toml profile.{prof_name}.overrides[{idx}]: "
                            f"unknown package({pkg})"
                        )
                        continue
                    candidates = pkg_tests[pkg]
                    scope = f"package({pkg})"
                else:
                    candidates = all_tests
                    scope = "workspace"
                unmatched, regex_err = _test_arg_matches(arg, candidates)
                if regex_err is not None:
                    errors.append(
                        f".config/nextest.toml profile.{prof_name}.overrides[{idx}]: {regex_err}"
                    )
                for miss in unmatched:
                    errors.append(
                        f".config/nextest.toml profile.{prof_name}.overrides[{idx}]: "
                        f"test({miss}) in {scope} matches 0 discovered tests"
                    )


def check_slim_verify_coverage(errors: list[str], root: Path = ROOT) -> None:
    justfile_path = root / "justfile"
    if not justfile_path.is_file():
        errors.append("justfile: missing file for slim verify coverage check")
        return
    just_text = justfile_path.read_text(encoding="utf-8")
    fm = re.search(r'(?m)^slim_nextest_filter\s*:=\s*(?:"([^"]+)"|\'([^\']+)\')', just_text)
    if not fm:
        # Full `--no-default-features` suite runs in `just verify`; nothing narrowed.
        return
    slim_filter = fm.group(1) if fm.group(1) is not None else fm.group(2)
    terms, parse_errors = _extract_nextest_test_terms(slim_filter, inclusive_only=True)
    for perr in parse_errors:
        errors.append(f"justfile slim_nextest_filter: {perr}")

    # Require `verify-matrix` to still execute the full `--no-default-features` suite.
    vm = re.search(r"(?ms)^verify-matrix:\s*\n(.*?)(?:\n\S|\Z)", just_text)
    if not vm or not re.search(
        r"(?m)^\s*run_tests\s+--workspace\s+--exclude\s+loadbench-operator\s+--no-default-features(?:\s+#.*)?(?:\s+(?!.*-E\b).*)?$",
        vm.group(1),
    ):
        errors.append(
            "justfile: verify-matrix must run the full "
            "`run_tests --workspace --exclude loadbench-operator --no-default-features` leg "
            "when `just verify` narrows slim via slim_nextest_filter"
        )

    cfg_not_tests = _discover_cfg_not_feature_integration_tests(root)
    for pkg, test_names in sorted(cfg_not_tests.items()):
        for name in sorted(test_names):
            matched = False
            for term_pkg, arg in terms:
                if term_pkg is not None and term_pkg != pkg:
                    continue
                ok, regex_err = _term_matches_name(arg, name)
                if regex_err is not None:
                    errors.append(f"justfile slim_nextest_filter: {regex_err}")
                if ok:
                    matched = True
                    break
            if not matched:
                errors.append(
                    f"justfile slim_nextest_filter: missing #[cfg(not(feature = ...))] "
                    f"integration test {pkg}::{name}"
                )


def _join_shell_continuations(text: str) -> list[tuple[int, str]]:
    """Return `(start_lineno, joined_line)` ignoring full-line `#` comments."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start = 1
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start = lineno
        if raw.rstrip().endswith("\\"):
            buf.append(raw.rstrip()[:-1].rstrip())
        else:
            buf.append(raw)
            out.append((start, " ".join(buf)))
            buf = []
    if buf:
        out.append((start, " ".join(buf)))
    return out


def check_checkout_persist_credentials(errors: list[str], root: Path = ROOT) -> None:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return
    for wf in sorted(wf_dir.glob("*.yml")):
        rel = wf.relative_to(root).as_posix()
        lines = wf.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            if "uses: actions/checkout@" in stripped and not stripped.startswith("#"):
                indent = len(line) - len(line.lstrip(" "))
                step_indent = indent if stripped.startswith("- ") else max(0, indent - 2)
                has_persist_false = False
                has_explicit_token = False
                j = i + 1
                while j < len(lines):
                    nxt = lines[j]
                    n_stripped = nxt.strip()
                    if not n_stripped or n_stripped.startswith("#"):
                        j += 1
                        continue
                    n_indent = len(nxt) - len(nxt.lstrip(" "))
                    if n_indent < step_indent or (
                        n_indent == step_indent and n_stripped.startswith("- ")
                    ) or (n_indent == step_indent and not stripped.startswith("- ")):
                        break
                    if re.match(r"^persist-credentials:\s*false\s*(?:#.*)?$", n_stripped):
                        has_persist_false = True
                    if re.match(r"^token:\s*\S+", n_stripped):
                        has_explicit_token = True
                    j += 1
                if not has_persist_false and not has_explicit_token:
                    errors.append(
                        f"{rel}:{i + 1}: actions/checkout must set 'persist-credentials: false' "
                        "(unless using an explicit non-default 'token:')"
                    )
                i = j
                continue
            i += 1


def check_release_workflow_hardening(errors: list[str], root: Path = ROOT) -> None:
    stage_path = root / ".github" / "workflows" / "stage.yml"
    if stage_path.is_file():
        stage_text = stage_path.read_text(encoding="utf-8")
        if not re.search(
            r're\.fullmatch\(r"\[0-9A-Za-z\]\[0-9A-Za-z\._-\]\*",\s*stage_tag\)',
            stage_text,
        ) or '".." in stage_tag' not in stage_text:
            errors.append(
                ".github/workflows/stage.yml: stage_tag must match ^[0-9A-Za-z][0-9A-Za-z._-]*$ and reject '..'"
            )

    rel_path = root / ".github" / "workflows" / "release.yml"
    if not rel_path.is_file():
        return
    rel_text = rel_path.read_text(encoding="utf-8")
    if not re.search(
        r"(?m)^\s*STAGE_TAG_REGEXP:\s*'?\^\[0-9A-Za-z\]\[0-9A-Za-z\._-\]\*\$'?\s*$",
        rel_text,
    ):
        errors.append(
            ".github/workflows/release.yml: STAGE_TAG_REGEXP must be '^[0-9A-Za-z][0-9A-Za-z._-]*$'"
        )
    for var_name in ("STAGE_TAG", "VERSION"):
        if not re.search(rf'\[\[\s*"\$\{{{var_name}\}}"\s*==\s*\*"\.\."\*\s*\]\]', rel_text):
            errors.append(
                f".github/workflows/release.yml: must reject '..' in {var_name}"
            )
    for lineno, line in enumerate(rel_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#") or "gh release download" not in stripped:
            continue
        if not re.search(r'gh release download\b.*--\s+"\$\{STAGE_TAG\}"', stripped):
            errors.append(
                f".github/workflows/release.yml:{lineno}: gh release download must place flags before '-- \"${{STAGE_TAG}}\"'"
            )

    promote_m = re.search(r"(?ms)^  promote:\n(.*?)(?:^  [A-Za-z0-9_-]+:|\Z)", rel_text)
    if promote_m:
        promote_body = promote_m.group(1)
        if re.search(r"(?m)^\s*attestations:\s*write\b", promote_body):
            errors.append(
                ".github/workflows/release.yml: promote job must not grant 'attestations: write' (use 'attestations: read')"
            )
        sign_m = re.search(
            r"(?ms)- name: Cosign sign-blob[^\n]*\n(.*?)(?=\n      - |\Z)",
            promote_body,
        )
        if not sign_m or not re.search(
            r"(?m)^\s*if:\s*.*inputs\.dry_run\s*!=\s*true",
            sign_m.group(1),
        ):
            errors.append(
                ".github/workflows/release.yml: Cosign sign-blob step must be gated on 'inputs.dry_run != true'"
            )


def check_scripts_no_unpinned_curl_pipe_bash(errors: list[str], root: Path = ROOT) -> None:
    scripts_dir = root / "scripts"
    if not scripts_dir.is_dir():
        return
    pipe_re = re.compile(r"\bcurl\b[^#]*\|\s*(?:env\s+)?(?:ba)?sh\b")
    raw_main_re = re.compile(r"raw\.githubusercontent\.com/[^\s'\"]+/main/")
    for script in sorted(scripts_dir.glob("*.sh")):
        rel = script.relative_to(root).as_posix()
        text = script.read_text(encoding="utf-8")
        for lineno, joined in _join_shell_continuations(text):
            if raw_main_re.search(joined):
                errors.append(
                    f"{rel}:{lineno}: unpinned raw.githubusercontent.com /main/ download is forbidden"
                )
            if pipe_re.search(joined):
                errors.append(
                    f"{rel}:{lineno}: unverified 'curl | bash/sh' pipeline is forbidden"
                )


def check_action_yml_no_unverified_curl_pipe_bash(errors: list[str], root: Path = ROOT) -> None:
    action_path = root / "action" / "action.yml"
    if not action_path.is_file():
        return
    pipe_re = re.compile(r"\bcurl\b[^#]*\|\s*(?:env\s+)?(?:ba)?sh\b")
    for lineno, joined in _join_shell_continuations(action_path.read_text(encoding="utf-8")):
        if pipe_re.search(joined):
            errors.append(
                f"action/action.yml:{lineno}: unverified 'curl | bash/sh' pipeline is forbidden"
            )


def main() -> int:
    errors: list[str] = []
    check_rust_toolchain_and_cargo(errors)
    check_direct_dependency_usage(errors)
    check_dockerfiles(errors)
    check_yaml_and_workflows(errors)
    check_checkout_persist_credentials(errors)
    check_release_workflow_hardening(errors)
    check_scripts_no_unpinned_curl_pipe_bash(errors)
    check_action_yml_no_unverified_curl_pipe_bash(errors)
    check_dependabot(errors)
    check_docs_and_agents(errors)
    check_feature_matrix_parity(errors)
    check_nextest_binary_parity(errors)
    check_slim_verify_coverage(errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"check-hygiene failed: {len(errors)} error(s)", file=sys.stderr)
        return 1

    print("ok   rust-toolchain.toml and Cargo manifests (channel=stable, edition=2024, no rust-version)")
    print("ok   direct dependency usage (normal dependencies have scanned non-test-file references)")
    print("ok   Dockerfiles (digest-pinned, non-floating tags, Debian 13+ distroless, consistent rust:*-alpine)")
    print("ok   GitHub workflows & action.yml (40-char SHA pins, permissions: {}, manual release/bench triggers)")
    print("ok   checkout persist-credentials: false & release workflow hardening")
    print("ok   scripts/*.sh & action/action.yml (no unpinned /main/ downloads or curl | bash)")
    print("ok   .github/dependabot.yml (cargo, github-actions, docker ecosystems complete)")
    print("ok   active docs & AGENTS.md (no stale hardcoded versions, build-safety & toolchain rules documented)")
    print("ok   feature-matrix parity (loadbench-cli [features], justfile, .github/workflows/ci.yml)")
    print("ok   nextest binary and test(...) filter parity (.config/nextest.toml vs crates/*)")
    print("ok   slim verify coverage (cfg(not(feature = ...)) tests + verify-matrix full slim leg)")
    print("check-hygiene passed: 0 error(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
