import argparse
import fcntl
import io
import os
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from otf import __main__ as cli
from otf import runtime
from otf.i18n import language, set_language


class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(set_language, language())
        set_language("de")
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.stderr = self.enterContext(redirect_stderr(io.StringIO()))
        self.root = Path(temp) / "cache"
        self.code = Path(temp) / "code"
        self.locks = (
            runtime.CONTROLLER_LOCK,
            runtime.COLLECTIONS_REQUIREMENTS,
            runtime.COLLECTIONS_LOCK,
            runtime.KERBEROS_BUILD_LOCK,
            runtime.KERBEROS_LOCK,
        )
        for name in self.locks:
            path = self.code / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)

    def fake_run(self, command, code, env):
        if command[3:4] == ["venv"]:
            bin_dir = Path(command[-1]) / "bin"
            bin_dir.mkdir()
            for name in ("python3", "ansible-galaxy", "ansible-playbook"):
                executable = bin_dir / name
                executable.touch()
                executable.chmod(0o700)

    def test_hash_reuses_runtime_and_tracks_only_relevant_locks(self):
        with patch.object(runtime, "_run", side_effect=self.fake_run) as run:
            plain = runtime.ensure(self.root, self.code, False)
            kerberos = runtime.ensure(self.root, self.code, True)
            self.assertNotEqual(plain, kerberos)
            self.assertEqual(plain.name, ".venv")
            run.reset_mock()

            other_code = self.code.with_name("another-release")
            for name in self.locks:
                target = other_code / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((self.code / name).read_bytes())
            self.assertEqual(runtime.ensure(self.root, other_code, False), plain)
            self.assertEqual(runtime.ensure(self.root, other_code, True), kerberos)
            run.assert_not_called()

            (other_code / runtime.KERBEROS_BUILD_LOCK).write_text("new build lock")
            self.assertEqual(runtime.ensure(self.root, other_code, False), plain)
            self.assertNotEqual(runtime.ensure(self.root, other_code, True), kerberos)

            for name in self.locks[:3]:
                with self.subTest(lock=name):
                    previous = runtime.ensure(self.root, other_code, False)
                    (other_code / name).write_text("new mandatory lock")
                    self.assertNotEqual(runtime.ensure(self.root, other_code, False), previous)

    def test_install_commands_use_verified_locks_and_private_destination(self):
        with (
            patch.dict(os.environ, {"PIP_TARGET": "/bad", "ANSIBLE_CONFIG": "/bad"}),
            patch.object(runtime, "_run", side_effect=self.fake_run) as run,
        ):
            venv = runtime.ensure(self.root, self.code, True)
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0][-2:], ["venv", str(venv)])
        self.assertEqual(
            [cmd[-1] for cmd in commands[1:4]],
            [runtime.CONTROLLER_LOCK, runtime.KERBEROS_BUILD_LOCK, runtime.KERBEROS_LOCK],
        )
        for command in commands[1:4]:
            self.assertIn("--require-hashes", command)
            self.assertIn("--only-binary=:all:", command)
        self.assertIn("--no-binary=pykerberos", commands[3])
        self.assertIn("--no-build-isolation", commands[3])
        self.assertEqual(commands[4][2:], [
            "tools/collection_lock.py", "--requirements", runtime.COLLECTIONS_REQUIREMENTS,
            "--lock", runtime.COLLECTIONS_LOCK, "install", "--galaxy", str(venv / "bin/ansible-galaxy"),
            "--destination", str(venv / "collections"),
        ])
        self.assertEqual(commands[5], [str(venv / "bin/ansible-playbook"), "--version"])
        for call in run.call_args_list:
            _, code, env = call.args
            self.assertEqual(code, self.code.resolve())
            self.assertNotIn("PIP_TARGET", env)
            self.assertEqual(env["ANSIBLE_CONFIG"], str(venv / "ansible.cfg"))
            self.assertEqual(Path(env["ANSIBLE_CONFIG"]).read_text(), "[defaults]\n")
            self.assertEqual(env["ANSIBLE_COLLECTIONS_PATH"], str(venv / "collections"))

    def test_install_failure_preserves_working_hash_and_retry_recovers(self):
        with patch.object(runtime, "_run", side_effect=self.fake_run):
            previous = runtime.ensure(self.root, self.code, False)
        (self.code / runtime.CONTROLLER_LOCK).write_text("new controller lock")
        for failing_command in ("pip", "tools/collection_lock.py"):
            with self.subTest(command=failing_command):
                self.stderr.seek(0)
                self.stderr.truncate()

                def fail(command, code, env, failing=failing_command):
                    if failing in command:
                        raise subprocess.CalledProcessError(1, command, stderr="private-value")
                    self.fake_run(command, code, env)

                with patch.object(runtime, "_run", side_effect=fail), self.assertRaises(subprocess.CalledProcessError):
                    runtime.ensure(self.root, self.code, False)
                self.assertEqual(list(self.root.resolve().glob("runtimes/*/.venv")), [previous])
                expected_phase = "Python-Pakete aus dem Lock" if failing_command == "pip" else "Galaxy-Collections"
                output = self.stderr.getvalue()
                self.assertIn(expected_phase, output)
                self.assertIn("fehlgeschlagen (Exitcode 1)", output)
                self.assertNotIn("private-value", output)

        with patch.object(runtime, "_run", side_effect=self.fake_run):
            current = runtime.ensure(self.root, self.code, False)
            self.assertNotEqual(current, previous)
            (current / ".ready").unlink()
            (current / "interrupted").touch()
            self.assertEqual(runtime.ensure(self.root, self.code, False), current)
            self.assertFalse((current / "interrupted").exists())

    def test_child_failure_is_called_process_error_with_no_output(self):
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            runtime._run(
                [sys.executable, "-c", "import sys; sys.exit('private value')"],
                self.code, os.environ.copy(),
            )
        self.assertEqual(caught.exception.returncode, 1)
        self.assertIsNone(caught.exception.stderr)

    def test_interrupted_child_stops_process_group_and_discards_build(self):
        process = MagicMock(pid=321)
        process.__enter__.return_value = process
        process.wait.side_effect = KeyboardInterrupt
        with (
            patch.object(subprocess, "Popen", return_value=process) as popen,
            patch.object(os, "killpg") as killpg,
            self.assertRaises(KeyboardInterrupt),
        ):
            runtime.ensure(self.root, self.code, False)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        killpg.assert_called_once_with(process.pid, signal.SIGKILL)
        self.assertFalse(list(self.root.glob("runtimes/*/.venv")))

    def test_long_running_step_reports_progress(self):
        for lang, expected in (("de", "Aktueller Schritt läuft noch"), ("en", "Current step is still running")):
            with self.subTest(lang=lang), redirect_stderr(io.StringIO()) as stderr:
                set_language(lang)
                process = MagicMock()
                process.__enter__.return_value = process
                process.wait.side_effect = [subprocess.TimeoutExpired("private-value", 30), 0]
                with patch.object(subprocess, "Popen", return_value=process):
                    runtime._run(["pip"], self.code, {})
                self.assertIn(expected, stderr.getvalue())
                self.assertNotIn("private-value", stderr.getvalue())

    def test_english_install_failure_displays_step_and_hint(self):
        set_language("en")
        with (
            patch.object(runtime, "_run", side_effect=subprocess.CalledProcessError(1, ["private-value"])),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            runtime.ensure(self.root, self.code, False)
        output = self.stderr.getvalue()
        self.assertIn("Runtime: Create the Python environment …", output)
        self.assertIn("Step failed (exit code 1)", output)
        self.assertIn("Check whether the Python installation includes venv and ensurepip.", output)
        self.assertNotIn("private-value", output)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.home / ".local/share/ansible-otf"
        self.code = self.root / "code"
        self.venv = self.root / ".venv"
        self.cache = types.ModuleType("otf.cache")
        self.wizard = types.ModuleType("otf.wizard")
        self.wizard.arguments = self.arguments
        self.cache.prepare = self.prepare
        self.wizard.run = self.wizard_run
        self.config = None
        self.wizard_args = None
        from otf import __dict__ as package
        self.enterContext(patch.dict(package, cache=self.cache, wizard=self.wizard))
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.ensure = self.enterContext(patch.object(runtime, "ensure", return_value=self.venv))
        self.enterContext(patch.dict(os.environ, CONTROLLER_LANG=""))

    @staticmethod
    def arguments(parser: argparse.ArgumentParser):
        for name in ("--local", "--check", "--become"):
            parser.add_argument(name, action="store_true")
        for name in ("--hosts", "--port", "--user", "--key"):
            parser.add_argument(name)

    def prepare(self, root, branch, addons, ensure):
        self.config = root, branch, addons
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)
        with (root / ".lock").open("rb") as lock:
            self.assertEqual(os.fstat(lock.fileno()).st_mode & 0o777, 0o600)
            with self.assertRaises(BlockingIOError):
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return self.code, ensure(self.code)

    def wizard_run(self, args, code, venv):
        self.wizard_args = args
        self.assertEqual(code, self.code)
        self.assertEqual(venv, self.venv)
        self.assertEqual(os.environ["ANSIBLE_CONFIG"], str(venv / "ansible.cfg"))
        self.assertEqual(os.environ["ANSIBLE_COLLECTIONS_PATH"], str(venv / "collections"))
        self.assertEqual(os.environ["CONTROLLER_LANG"], language())
        return 7

    def test_prepare_uses_main_and_skips_wizard(self):
        self.assertEqual(cli.main(["--prepare", "--addon", "CoreDC", "--addon", "CoreDC", "--kerberos"]), 0)
        self.assertEqual(self.config, (self.root, "main", ("CoreDC", "CoreDC")))
        self.ensure.assert_called_once_with(self.root, self.code, True)
        self.assertIsNone(self.wizard_args)

    def test_delegates_wizard_flags_and_status(self):
        with patch.dict(os.environ, ANSIBLE_CONFIG="before.cfg", ANSIBLE_COLLECTIONS_PATH="before", CONTROLLER_LANG="de"):
            self.assertEqual(cli.main(["--local", "--check", "--lang=en"]), 7)
            self.assertEqual(os.environ["ANSIBLE_CONFIG"], "before.cfg")
            self.assertEqual(os.environ["ANSIBLE_COLLECTIONS_PATH"], "before")
            self.assertEqual(os.environ["CONTROLLER_LANG"], "de")
        self.assertTrue(self.wizard_args.local)
        self.assertTrue(self.wizard_args.check)
        self.assertEqual(self.wizard_args.lang, "en")
        self.ensure.assert_called_once_with(self.root, self.code, False)

    def test_branch_options_are_rejected_without_using_cache(self):
        with redirect_stdout(io.StringIO()) as help_text:
            with self.assertRaises(SystemExit) as caught:
                cli.main(["--help"])
            self.assertEqual(caught.exception.code, 0)
        for switch in ("--staging", "--branch"):
            with self.subTest(switch=switch), redirect_stderr(io.StringIO()) as stderr:
                self.assertNotIn(switch, help_text.getvalue())
                with self.assertRaises(SystemExit) as caught:
                    cli.main([switch, "private-value"])
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn("private-value", stderr.getvalue())
        self.assertFalse(self.root.exists())

    def test_language_priority_for_help(self):
        for configured, argv, expected in (
            (None, ["--help"], "de"),
            ("en", ["--help"], "en"),
            ("EN", ["--help"], "en"),
            ("en", ["--lang", "de", "--help"], "de"),
            ("en", ["--lang", "DE", "--help"], "de"),
            ("de", ["--help", "--lang=en"], "en"),
            ("invalid", ["--help", "--lang", "en"], "en"),
        ):
            with (
                self.subTest(configured=configured, argv=argv),
                patch.dict(os.environ),
                redirect_stdout(io.StringIO()) as stdout,
                self.assertRaises(SystemExit) as caught,
            ):
                if configured is None:
                    os.environ.pop("CONTROLLER_LANG", None)
                else:
                    os.environ["CONTROLLER_LANG"] = configured
                cli.main(argv)
            self.assertEqual(caught.exception.code, 0)
            self.assertIn("--lang {de,en}", stdout.getvalue())
            if expected == "de":
                self.assertIn("Aufruf:", stdout.getvalue())
                self.assertIn("Optionen:", stdout.getvalue())
                self.assertIn("Nur den Cache vorbereiten", stdout.getvalue())
            else:
                self.assertIn("usage:", stdout.getvalue())
                self.assertIn("options:", stdout.getvalue())
                self.assertIn("Only prepare the cache", stdout.getvalue())
        self.assertFalse(self.root.exists())

    def test_invalid_language_and_cli_errors_do_not_echo_inputs(self):
        for configured, argv, expected in (
            ("private-value", ["--help"], "ist de oder en zulässig"),
            ("de", ["--help", "--lang=private-value"], "ist de oder en zulässig"),
            ("en", ["--lang"], "accept de or en"),
            ("en", ["--lang=en", "--lang", "de"], "only once"),
            ("en", ["--addon", "private-value"], "Invalid options."),
            ("de", ["--addon", "private-value"], "Ungültige Optionen."),
        ):
            with (
                self.subTest(configured=configured, argv=argv),
                patch.dict(os.environ, CONTROLLER_LANG=configured),
                redirect_stderr(io.StringIO()) as stderr,
                self.assertRaises(SystemExit) as caught,
            ):
                cli.main(argv)
            self.assertEqual(caught.exception.code, 2)
            self.assertIn(expected, stderr.getvalue())
            self.assertNotIn("private-value", stderr.getvalue())
        self.assertFalse(self.root.exists())

    def test_signal_aborts_and_releases_lock(self):
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=signum), redirect_stderr(io.StringIO()) as stderr:
                self.ensure.side_effect = lambda *args, sig=signum: os.kill(os.getpid(), sig)
                self.assertEqual(cli.main(["--prepare"]), 128 + signum)
                self.assertIn("Abgebrochen", stderr.getvalue())
                with (self.root / ".lock").open("rb") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_dependency_failure_does_not_expose_exception(self):
        self.ensure.side_effect = subprocess.CalledProcessError(1, ["pip", "private-value"])
        for lang, expected in (
            ("de", "Laufzeit-Vorbereitung fehlgeschlagen.\n"),
            ("en", "Runtime preparation failed.\n"),
        ):
            with self.subTest(lang=lang), redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(cli.main(["--prepare", "--lang", lang]), 1)
                self.assertEqual(stderr.getvalue(), expected)


if __name__ == "__main__":
    unittest.main()
