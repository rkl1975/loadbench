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


def check_nextest_binary_parity(errors: list[str]) -> None:
    nextest_path = ROOT / ".config" / "nextest.toml"
    if not nextest_path.is_file():
        errors.append(".config/nextest.toml: missing file")
        return

    text = nextest_path.read_text(encoding="utf-8")
    referenced = sorted(set(re.findall(r"\bbinary\(([A-Za-z0-9_-]+)\)", text)))
    available: set[str] = set()
    for crate_dir in (ROOT / "crates").iterdir():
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


def main() -> int:
    errors: list[str] = []
    check_rust_toolchain_and_cargo(errors)
    check_direct_dependency_usage(errors)
    check_dockerfiles(errors)
    check_yaml_and_workflows(errors)
    check_dependabot(errors)
    check_docs_and_agents(errors)
    check_feature_matrix_parity(errors)
    check_nextest_binary_parity(errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"check-hygiene failed: {len(errors)} error(s)", file=sys.stderr)
        return 1

    print("ok   rust-toolchain.toml and Cargo manifests (channel=stable, edition=2024, no rust-version)")
    print("ok   direct dependency usage (normal dependencies have scanned non-test-file references)")
    print("ok   Dockerfiles (digest-pinned, non-floating tags, Debian 13+ distroless, consistent rust:*-alpine)")
    print("ok   GitHub workflows & action.yml (40-char SHA pins, permissions: {}, manual release/bench triggers)")
    print("ok   .github/dependabot.yml (cargo, github-actions, docker ecosystems complete)")
    print("ok   active docs & AGENTS.md (no stale hardcoded versions, build-safety & toolchain rules documented)")
    print("ok   feature-matrix parity (loadbench-cli [features], justfile, .github/workflows/ci.yml)")
    print("ok   nextest binary parity (.config/nextest.toml vs crates/*/tests/)")
    print("check-hygiene passed: 0 error(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
