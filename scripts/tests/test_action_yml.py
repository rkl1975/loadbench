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


if __name__ == "__main__":
    unittest.main()
