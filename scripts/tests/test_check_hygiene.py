"""Unit tests for scripts/check-hygiene.py."""
from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
HYGIENE_SCRIPT = REPO_ROOT / "scripts" / "check-hygiene.py"


def _load_hygiene():
    spec = importlib.util.spec_from_file_location("loadbench_check_hygiene", HYGIENE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write(root: pathlib.Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_sample_repo(root: pathlib.Path, nextest_toml: str) -> None:
    _write(root, ".config/nextest.toml", nextest_toml)
    _write(
        root,
        "crates/demo/Cargo.toml",
        '[package]\nname = "demo"\nversion = "0.1.0"\n',
    )
    _write(
        root,
        "crates/demo/src/lib.rs",
        'mod engine;\n#[cfg(test)]\n#[path = "lib_tests.rs"]\nmod tests;\n',
    )
    _write(
        root,
        "crates/demo/src/lib_tests.rs",
        "#[test]\nfn root_unit_ok() {}\n",
    )
    _write(
        root,
        "crates/demo/src/engine.rs",
        '#[cfg(test)]\n#[path = "engine_tests.rs"]\nmod tests;\n',
    )
    _write(
        root,
        "crates/demo/src/engine_tests.rs",
        "#[tokio::test]\nasync fn alpha() {}\n#[tokio::test(flavor = \"multi_thread\")]\nasync fn beta() {}\n",
    )
    _write(
        root,
        "crates/demo/tests/integration/main.rs",
        "mod suite;\n",
    )
    _write(
        root,
        "crates/demo/tests/integration/suite.rs",
        "pub mod nested {\n    #[test]\n    fn real_test() {}\n    #[tokio::test]\n    async fn other_test() {}\n}\n",
    )


class CheckHygieneNextestParityTests(unittest.TestCase):
    def test_live_repo_nextest_parity_passes(self) -> None:
        mod = _load_hygiene()
        errors: list[str] = []
        mod.check_nextest_binary_parity(errors, REPO_ROOT)
        self.assertEqual(errors, [])

    def test_valid_unit_path_attr_and_integration_discovery_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _make_sample_repo(
                root,
                """
[profile.default]
[[profile.default.overrides]]
filter = 'binary(integration) | (package(demo) & test(/^engine::tests::(alpha|beta)$/)) | (package(demo) & test(/^tests::root_unit_ok$/)) | (package(demo) & test(/^suite::nested::(real_test|other_test)$/))'
priority = 1
""",
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_nextest_binary_parity(errors, root)
            self.assertEqual(errors, [])

    def test_stale_binary_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _make_sample_repo(
                root,
                """
[profile.default]
[[profile.default.overrides]]
filter = 'binary(nonexistent)'
priority = 1
""",
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_nextest_binary_parity(errors, root)
            self.assertTrue(any("nonexistent" in e for e in errors), errors)

    def test_stale_test_prefix_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _make_sample_repo(
                root,
                """
[profile.default]
[[profile.default.overrides]]
filter = 'package(demo) & test(/^nonexistent::/)'
priority = 1
""",
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_nextest_binary_parity(errors, root)
            self.assertTrue(any("nonexistent" in e for e in errors), errors)

    def test_stale_branch_inside_alternation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _make_sample_repo(
                root,
                """
[profile.default]
[[profile.default.overrides]]
filter = 'package(demo) & test(/^suite::nested::(real_test|stale_test)$/)'
priority = 1
""",
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_nextest_binary_parity(errors, root)
            self.assertTrue(any("stale_test" in e for e in errors), errors)

    def test_live_repo_slim_verify_coverage_passes(self) -> None:
        mod = _load_hygiene()
        errors: list[str] = []
        mod.check_slim_verify_coverage(errors, REPO_ROOT)
        self.assertEqual(errors, [])

    def test_slim_verify_coverage_catches_missing_cfg_not_feature_test(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                "justfile",
                'slim_nextest_filter := "kind(lib)"\n'
                "verify-matrix:\n"
                "    run_tests --workspace --exclude loadbench-operator --no-default-features\n",
            )
            _write(
                root,
                "crates/demo/Cargo.toml",
                '[package]\nname = "demo"\nversion = "0.1.0"\n',
            )
            _write(
                root,
                "crates/demo/tests/integration/main.rs",
                "mod slim_check;\n",
            )
            _write(
                root,
                "crates/demo/tests/integration/slim_check.rs",
                '#[cfg(not(feature = "foo"))]\n#[test]\nfn rejects_foo() {}\n',
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_slim_verify_coverage(errors, root)
            self.assertTrue(any("demo::slim_check::rejects_foo" in e for e in errors), errors)

    def test_slim_verify_coverage_requires_full_slim_leg_in_verify_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                "justfile",
                'slim_nextest_filter := "kind(lib)"\n'
                "verify-matrix:\n"
                "    just verify\n",
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_slim_verify_coverage(errors, root)
            self.assertTrue(any("verify-matrix" in e for e in errors), errors)

    def test_slim_verify_coverage_ignores_negated_filter_and_catches_single_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                "justfile",
                "slim_nextest_filter := 'kind(lib) | (package(demo) & not test(/rejects_foo/))'\n"
                "verify-matrix:\n"
                "    run_tests --workspace --exclude loadbench-operator --no-default-features\n",
            )
            _write(root, "crates/demo/Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
            _write(root, "crates/demo/tests/integration/main.rs", "mod slim_check;\n")
            _write(
                root,
                "crates/demo/tests/integration/slim_check.rs",
                '#[cfg (not(any(feature = "a", feature = "b")))]\n#[test]\nfn rejects_foo() {}\n',
            )
            mod = _load_hygiene()
            errors: list[str] = []
            mod.check_slim_verify_coverage(errors, root)
            self.assertTrue(any("demo::slim_check::rejects_foo" in e for e in errors), errors)

    def test_unparenthesized_alternation_and_match_prefixes_and_escaped_char(self) -> None:
        mod = _load_hygiene()
        unmatched, err = mod._test_arg_matches("/^real_test$|stale_test$/", {"real_test"})
        self.assertIsNone(err)
        self.assertEqual(unmatched, ["/stale_test$/"])
        self.assertEqual(mod._test_arg_matches("=real_test", {"real_test"}), ([], None))
        self.assertEqual(mod._test_arg_matches("~real", {"real_test"}), ([], None))
        self.assertEqual(mod._test_arg_matches("#/^real_/", {"real_test"}), ([], None))
        terms, perrs = mod._extract_nextest_test_terms(r"package(demo) & test(/a\/\(b\)/)")
        self.assertEqual(perrs, [])
        self.assertEqual(terms, [("demo", r"/a\/\(b\)/")])
        stripped = mod._scan_rust_strip_comments_and_strings("const Q: char = '\\'';\n#[test]\nfn after_q() {}")
        self.assertIn("fn after_q()", stripped)
        self.assertNotIn("'''", stripped)


class CheckHygieneSecurityHardeningTests(unittest.TestCase):
    def test_live_repo_security_hardening_checks_pass(self) -> None:
        mod = _load_hygiene()
        errors: list[str] = []
        mod.check_checkout_persist_credentials(errors, REPO_ROOT)
        mod.check_release_workflow_hardening(errors, REPO_ROOT)
        mod.check_scripts_no_unpinned_curl_pipe_bash(errors, REPO_ROOT)
        mod.check_action_yml_no_unverified_curl_pipe_bash(errors, REPO_ROOT)
        self.assertEqual(errors, [])

    def test_checkout_persist_credentials_rejects_missing_and_allows_explicit_token(self) -> None:
        mod = _load_hygiene()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                ".github/workflows/bad.yml",
                "jobs:\n"
                "  a:\n"
                "    steps:\n"
                "      - uses: actions/checkout@0000000000000000000000000000000000000000 # v1\n"
                "      - uses: actions/checkout@0000000000000000000000000000000000000000 # v1\n"
                "        with:\n"
                "          persist-credentials: false\n"
                "      - uses: actions/checkout@0000000000000000000000000000000000000000 # v1\n"
                "        with:\n"
                "          token: ${{ secrets.TAP_TOKEN }}\n",
            )
            errors: list[str] = []
            mod.check_checkout_persist_credentials(errors, root)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("bad.yml:4", errors[0])

    def test_release_workflow_hardening_catches_regressions(self) -> None:
        mod = _load_hygiene()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                ".github/workflows/stage.yml",
                'if not re.fullmatch(r"[0-9A-Za-z._-]+", stage_tag):\n    sys.exit(1)\n',
            )
            _write(
                root,
                ".github/workflows/release.yml",
                "env:\n"
                "  STAGE_TAG_REGEXP: '^[0-9A-Za-z._-]+$'\n"
                "jobs:\n"
                "  promote:\n"
                "    permissions:\n"
                "      attestations: write\n"
                "    steps:\n"
                "      - run: gh release download \"${STAGE_TAG}\" --repo \"${REPO}\"\n"
                "      - name: Cosign sign-blob tarballs\n"
                "        if: ${{ !github.event.repository.private }}\n"
                "        run: echo sign\n",
            )
            errors: list[str] = []
            mod.check_release_workflow_hardening(errors, root)
            self.assertTrue(any("stage.yml" in e for e in errors), errors)
            self.assertTrue(any("STAGE_TAG_REGEXP" in e for e in errors), errors)
            self.assertTrue(any("gh release download" in e for e in errors), errors)
            self.assertTrue(any("attestations: write" in e for e in errors), errors)
            self.assertTrue(any("inputs.dry_run != true" in e for e in errors), errors)

    def test_scripts_and_action_reject_unpinned_curl_pipe_bash(self) -> None:
        mod = _load_hygiene()
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write(
                root,
                "scripts/bad.sh",
                "#!/usr/bin/env bash\n"
                "curl -fsSL https://raw.githubusercontent.com/org/repo/main/install.sh \\\n"
                "  | bash\n",
            )
            _write(
                root,
                "action/action.yml",
                "run: |\n  curl -fsSL https://example.com/install.sh \\\n    | bash -s --\n",
            )
            s_errs: list[str] = []
            a_errs: list[str] = []
            mod.check_scripts_no_unpinned_curl_pipe_bash(s_errs, root)
            mod.check_action_yml_no_unverified_curl_pipe_bash(a_errs, root)
            self.assertTrue(any("/main/" in e for e in s_errs), s_errs)
            self.assertTrue(any("curl | bash" in e for e in s_errs), s_errs)
            self.assertEqual(len(a_errs), 1, a_errs)


if __name__ == "__main__":
    unittest.main()
