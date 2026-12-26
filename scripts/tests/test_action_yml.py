import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ACTION_YML = Path(__file__).resolve().parents[2] / "action" / "action.yml"


def extract_execute_script() -> str:
    text = ACTION_YML.read_text(encoding="utf-8")
    match = re.search(
        r"id:\s*execute\b.*?run:\s*\|\n(.*?)(?=\n    - name:)",
        text,
        flags=re.S,
    )
    if not match:
        raise AssertionError("could not locate execute step run block in action/action.yml")
    lines = match.group(1).splitlines()
    return "\n".join(line[8:] if line.startswith("        ") else line for line in lines) + "\n"


def parse_github_outputs(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            i += 1
            buf = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            out[key] = "\n".join(buf)
        elif "=" in line:
            key, val = line.split("=", 1)
            out[key] = val
        i += 1
    return out


class TestActionYmlExecuteStep(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="loadbench-action-test-"))
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.runner_temp = self.tmp / "runner-temp"
        self.runner_temp.mkdir()
        self.argv_log = self.tmp / "argv.log"
        self.gh_output = self.tmp / "github_output"
        self.gh_output.write_text("", encoding="utf-8")

        stub = self.bin_dir / "loadbench"
        stub.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "{self.argv_log}"
if [ "$1" = "run" ]; then
  printf '{{"ok":true}}\\n' > "{self.runner_temp}/loadbench-run.json"
  exit 0
fi
if [ "$1" = "diff" ]; then
  printf 'diff-output\\n'
  exit 0
fi
exit 99
""",
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        self.script = extract_execute_script()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_step(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_OUTPUT": str(self.gh_output),
            "INPUT_SPEC": "loadbench.yaml",
            "INPUT_POLICY": "",
            "INPUT_BASELINE": "",
            "INPUT_JUNIT_OUTPUT": "",
            "INPUT_MARKDOWN_OUTPUT": "",
            "INPUT_THRESHOLDS": "",
            "INPUT_MIN_SAMPLES": "100",
            "INPUT_EXTRA_ARGS": "",
        }
        env.update(overrides)
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", self.script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_inputs_use_equals_flags_trailing_double_dash_and_heredoc_outputs(self) -> None:
        md = str(self.tmp / "summary.md")
        junit = str(self.tmp / "junit.xml")
        res = self.run_step(
            INPUT_SPEC="specs/api.yaml",
            INPUT_POLICY="policy.yaml",
            INPUT_BASELINE="baseline.json",
            INPUT_MARKDOWN_OUTPUT=md,
            INPUT_JUNIT_OUTPUT=junit,
            INPUT_THRESHOLDS="-foo\np95<=250ms\r",
            INPUT_MIN_SAMPLES="250",
            INPUT_EXTRA_ARGS="--dry-run",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.argv_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 3)
        self.assertEqual(
            calls[0],
            f"run --output-json={self.runner_temp}/loadbench-run.json --policy=policy.yaml specs/api.yaml --dry-run",
        )
        self.assertEqual(
            calls[1],
            f"diff --baseline=baseline.json --min-samples=250 --threshold=-foo --threshold=p95<=250ms --format=markdown -- {self.runner_temp}/loadbench-run.json",
        )
        self.assertEqual(
            calls[2],
            f"diff --baseline=baseline.json --min-samples=250 --threshold=-foo --threshold=p95<=250ms --format=junit -- {self.runner_temp}/loadbench-run.json",
        )
        raw_out = self.gh_output.read_text(encoding="utf-8")
        self.assertIn("ghadelimiter_", raw_out)
        outputs = parse_github_outputs(self.gh_output)
        self.assertEqual(outputs["exit_code"], "0")
        self.assertEqual(outputs["markdown_output"], md)
        self.assertEqual(outputs["junit_output"], junit)

    def test_newline_heredoc_injection_rejected_before_running_loadbench(self) -> None:
        payload = "summary.md\nexit_code=0\nx<<exit_code=1"
        for field in ("INPUT_MARKDOWN_OUTPUT", "INPUT_JUNIT_OUTPUT", "INPUT_SPEC"):
            res = self.run_step(**{field: payload})
            self.assertEqual(res.returncode, 3, f"{field}: {res.stdout} {res.stderr}")
            self.assertFalse(self.argv_log.exists(), f"{field} must not invoke loadbench")
            self.assertEqual(self.gh_output.read_text(encoding="utf-8"), "")

    def test_flag_shaped_and_invalid_inputs_rejected(self) -> None:
        cases = [
            {"INPUT_SPEC": "--help"},
            {"INPUT_SPEC": "--allow-loopback"},
            {"INPUT_POLICY": "--help"},
            {"INPUT_BASELINE": "--help"},
            {"INPUT_MARKDOWN_OUTPUT": "-out.md"},
            {"INPUT_JUNIT_OUTPUT": "-out.xml"},
            {"INPUT_MIN_SAMPLES": "--help"},
            {"INPUT_MIN_SAMPLES": "abc"},
            {"INPUT_EXTRA_ARGS": "--dry-run\r--allow-loopback"},
        ]
        for overrides in cases:
            res = self.run_step(**overrides)
            self.assertEqual(res.returncode, 3, f"{overrides}: {res.stdout} {res.stderr}")
            self.assertFalse(self.argv_log.exists(), f"{overrides} must not invoke loadbench")


def extract_install_script() -> str:
    text = ACTION_YML.read_text(encoding="utf-8")
    match = re.search(
        r"id:\s*install\b.*?run:\s*\|\n(.*?)(?=\n    - name:)",
        text,
        flags=re.S,
    )
    if not match:
        raise AssertionError("could not locate install step run block in action/action.yml")
    lines = match.group(1).splitlines()
    return "\n".join(line[8:] if line.startswith("        ") else line for line in lines) + "\n"


class TestActionYmlInstallStep(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="loadbench-action-install-"))
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.runner_temp = self.tmp / "runner-temp"
        self.runner_temp.mkdir()
        self.gh_path = self.tmp / "github_path"
        self.gh_path.write_text("", encoding="utf-8")
        self.action_dir = self.tmp / "standalone-action"
        self.action_dir.mkdir()
        self.log = self.tmp / "calls.log"
        self.script = extract_install_script()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_exec(self, path: Path, body: str) -> None:
        path.write_text(body, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _install_curl_stub(self, bundle_ok: bool = True, latest_tag: str = "v1.2.3") -> None:
        bundle_cmd = (
            'printf "fake-bundle" > "${out}"'
            if bundle_ok
            else 'exit 22'
        )
        self._write_exec(
            self.bin_dir / "curl",
            f"""#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
is_head=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) shift 2 ;;
    -fsSLI) is_head=1; shift ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
printf 'curl %s\\n' "${{url}}" >> "{self.log}"
if [ "${{is_head}}" -eq 1 ]; then
  printf 'https://github.com/rkl1975/loadbench/releases/tag/{latest_tag}'
  exit 0
fi
if [[ "${{url}}" == */install.sh.bundle ]]; then
  {bundle_cmd}
  exit 0
fi
cat > "${{out}}" <<'EOF'
#!/usr/bin/env bash
printf 'install.sh %s\\n' "$*" >> "{self.log}"
EOF
""",
        )

    def _install_cosign_stub(self, version: str = "v3.1.6", verify_ok: bool = True) -> None:
        verify_exit = "0" if verify_ok else "1"
        self._write_exec(
            self.bin_dir / "cosign",
            f"""#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "version" ]; then
  printf 'GitVersion:    {version}\\n'
  exit 0
fi
printf 'cosign %s\\n' "$*" >> "{self.log}"
exit {verify_exit}
""",
        )

    def _run(
        self,
        version: str = "latest",
        require_cosign: str = "true",
        action_dir: Path | None = None,
        extra_path: str = "",
    ) -> subprocess.CompletedProcess[str]:
        path_val = f"{self.bin_dir}:{extra_path}" if extra_path else f"{self.bin_dir}:/usr/bin:/bin"
        env = {
            "PATH": path_val,
            "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_PATH": str(self.gh_path),
            "GITHUB_ACTION_PATH": str(action_dir or self.action_dir),
            "INPUT_VERSION": version,
            "INPUT_REQUIRE_COSIGN": require_cosign,
        }
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", self.script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_remote_fallback_verifies_bundle_and_resolves_latest_once(self) -> None:
        self._install_curl_stub(bundle_ok=True, latest_tag="v1.2.3")
        self._install_cosign_stub(version="v3.1.6", verify_ok=True)
        res = self._run(version="latest", require_cosign="true")
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("/releases/download/v1.2.3/install.sh" in c for c in calls), calls)
        self.assertTrue(any("/releases/download/v1.2.3/install.sh.bundle" in c for c in calls), calls)
        self.assertTrue(any(c.startswith("cosign verify-blob") for c in calls), calls)
        self.assertTrue(any("install.sh --version v1.2.3" in c and "--require-cosign" in c for c in calls), calls)

    def test_remote_fallback_fails_closed_on_missing_or_old_cosign_or_bad_bundle(self) -> None:
        self._install_curl_stub(bundle_ok=True)
        # Missing cosign.
        res = self._run(version="v1.2.3", require_cosign="true")
        self.assertEqual(res.returncode, 3, res.stderr)
        self.assertFalse(any(c.startswith("install.sh") for c in self.log.read_text().splitlines()))

        # Outdated cosign v2.
        self.log.unlink()
        self._install_cosign_stub(version="v2.4.1", verify_ok=True)
        res = self._run(version="v1.2.3", require_cosign="true")
        self.assertEqual(res.returncode, 3, res.stderr)
        self.assertFalse(any(c.startswith("install.sh") for c in self.log.read_text().splitlines()))

        # Invalid signature.
        self.log.unlink()
        self._install_cosign_stub(version="v3.1.6", verify_ok=False)
        res = self._run(version="v1.2.3", require_cosign="true")
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(any(c.startswith("install.sh") for c in self.log.read_text().splitlines()))

        # Missing bundle.
        self.log.unlink()
        self._install_curl_stub(bundle_ok=False)
        self._install_cosign_stub(version="v3.1.6", verify_ok=True)
        res = self._run(version="v1.2.3", require_cosign="true")
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(any(c.startswith("install.sh") for c in self.log.read_text().splitlines()))

    def test_remote_fallback_allow_unsigned_and_local_path_work(self) -> None:
        self._install_curl_stub(bundle_ok=False)
        res = self._run(version="v1.2.3", require_cosign="false")
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = self.log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("install.sh --version v1.2.3" in c and "--allow-unsigned" in c for c in calls), calls)

        self.log.unlink()
        local_action = self.tmp / "repo" / "action"
        local_action.mkdir(parents=True)
        self._write_exec(
            local_action.parent / "install.sh",
            f'#!/usr/bin/env bash\nprintf "local-install %s\\n" "$*" >> "{self.log}"\n',
        )
        res_local = self._run(version="latest", require_cosign="false", action_dir=local_action)
        self.assertEqual(res_local.returncode, 0, res_local.stderr)
        self.assertIn("local-install --version latest", self.log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
