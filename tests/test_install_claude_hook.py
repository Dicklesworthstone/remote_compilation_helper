#!/usr/bin/env python3
"""Run install.sh's Claude hook step against stand-in rch binaries.

The installer is served from main and can be newer than the release it
installs. A release whose `hook install` has no `--dry-run` must not fail the
install, and must never get its older settings writer run. A binary with the
preview must preview first and write only after a clean preview.

Every stand-in, home directory and transcript lives in a temporary directory.
No real binary, settings file or service is touched.
"""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]

# Help text shaped like the released 2.1.45 binary (no --dry-run) and like main.
OLD_HELP = """Install the Claude Code hook

Usage: rch hook install [OPTIONS]

Options:
  -v, --verbose          Enable verbose output
      --json             Output JSON
      --no-self-healing  Disable self-healing for this invocation
  -h, --help             Print help
"""
NEW_HELP = OLD_HELP.replace(
    "  -h, --help",
    "      --dry-run          Validate and preview without writing files\n  -h, --help",
)

STUB = r'''#!/bin/bash
# Stand-in rch: records each call, prints the configured help, and exits with
# the configured status for a preview or a write.
printf '%s\n' "$*" >> "$RCH_TEST_CALLS"
case " $* " in
    *" --help "*) cat "$RCH_TEST_HELP"; exit 0 ;;
    *" --dry-run "*) exit "${RCH_TEST_PREVIEW_STATUS:-0}" ;;
    *" hook install "*) exit "${RCH_TEST_WRITE_STATUS:-0}" ;;
esac
exit 64
'''


class ClaudeHookStepTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="rch-hook-step-")
        root = Path(self._tmp.name)
        self.install_dir = root / "bin"
        self.home = root / "home"
        self.install_dir.mkdir()
        (self.home / ".claude").mkdir(parents=True)
        self.settings = self.home / ".claude" / "settings.json"
        self.settings.write_bytes(b'{"permissions":{"deny":["example"]}}')
        self.calls = root / "calls.txt"
        self.help = root / "help.txt"
        stub = self.install_dir / "rch"
        stub.write_text(STUB)
        stub.chmod(0o755)
        self.stub = stub

    def tearDown(self):
        self._tmp.cleanup()

    def run_step(self, help_text, preview_status=0, write_status=0, install_dir=None):
        self.help.write_text(help_text)
        env = {
            "HOME": str(self.home),
            "PATH": "/usr/bin:/bin",
            "RCH_INSTALLER_LIB": "1",
            "RCH_INSTALL_DIR": str(install_dir or self.install_dir),
            "RCH_TEST_CALLS": str(self.calls),
            "RCH_TEST_HELP": str(self.help),
            "RCH_TEST_PREVIEW_STATUS": str(preview_status),
            "RCH_TEST_WRITE_STATUS": str(write_status),
            "NO_COLOR": "1",
        }
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; USE_GUM=false; configure_claude_hook', "test",
             str(REPO / "install.sh")],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return result, calls

    def assert_settings_untouched(self):
        self.assertEqual(
            self.settings.read_bytes(), b'{"permissions":{"deny":["example"]}}'
        )

    def test_a_release_without_the_preview_skips_the_step_and_succeeds(self):
        result, calls = self.run_step(OLD_HELP)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ["--no-self-healing hook install --help"])
        self.assertIn("predates 'hook install --dry-run'", result.stdout + result.stderr)
        self.assertIn("run 'rch hook install'", result.stdout + result.stderr)
        self.assert_settings_untouched()

    def test_a_clean_preview_is_followed_by_the_write(self):
        result, calls = self.run_step(NEW_HELP)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            calls,
            [
                "--no-self-healing hook install --help",
                "--json --no-self-healing hook install --dry-run",
                "--json --no-self-healing hook install",
            ],
        )

    def test_a_failed_preview_stops_before_any_write(self):
        result, calls = self.run_step(NEW_HELP, preview_status=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(
            calls,
            [
                "--no-self-healing hook install --help",
                "--json --no-self-healing hook install --dry-run",
            ],
        )
        self.assertIn("the preview failed", result.stdout + result.stderr)

    def test_a_failed_write_fails_the_step(self):
        result, _ = self.run_step(NEW_HELP, write_status=1)
        self.assertNotEqual(result.returncode, 0)

    def test_a_binary_that_prints_no_help_fails_the_step(self):
        result, calls = self.run_step("")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, ["--no-self-healing hook install --help"])
        self.assert_settings_untouched()

    def test_a_missing_binary_fails_the_step(self):
        empty = Path(self._tmp.name) / "empty-bin"
        empty.mkdir()
        result, calls = self.run_step(NEW_HELP, install_dir=empty)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
