import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    def setUp(self):
        repository = tempfile.TemporaryDirectory()
        self.addCleanup(repository.cleanup)
        self.root = Path(repository.name)
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.name", "Manifest test")
        self.git("config", "user.email", "manifest@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.root / "file with spaces").write_bytes(b"staged\n")
        self.git("add", "file with spaces")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root)

    def manifest(self, *args):
        return subprocess.run(
            [sys.executable, PROJECT / "manifest.py", *args],
            cwd=self.root,
            capture_output=True,
            check=False,
        )

    def stage_manifest(self):
        generated = self.manifest("generate", "--index")
        self.assertEqual(generated.returncode, 0, generated.stderr)
        (self.root / "SHA256SUMS.json").write_bytes(generated.stdout)
        self.git("add", "SHA256SUMS.json")
        return json.loads(generated.stdout)

    def test_index_uses_staged_bytes_and_excludes_manifest_and_intent_to_add(self):
        (self.root / "file with spaces").write_bytes(b"uncommitted edit\n")
        (self.root / "untracked").touch()
        self.git("add", "-N", "untracked")

        manifest = self.stage_manifest()
        self.assertEqual(
            manifest,
            {
                "schema": 1,
                "profile": "OnTheFly",
                "files": {
                    "file with spaces": {
                        "sha256": hashlib.sha256(b"staged\n").hexdigest(),
                        "mode": "0644",
                    },
                },
            },
        )
        self.assertEqual(self.stage_manifest(), manifest)
        (self.root / "SHA256SUMS.json").unlink()
        checked = self.manifest("check", "--index")
        self.assertEqual(checked.returncode, 0, checked.stderr)

        self.git("add", "file with spaces")
        stale = self.manifest("check", "--index")
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn(b"missing or stale", stale.stderr)

    def test_mode_change_invalidates_manifest_without_changing_digest(self):
        before = self.stage_manifest()["files"]["file with spaces"]
        self.git("update-index", "--chmod=+x", "file with spaces")

        stale = self.manifest("check", "--index")
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn(b"missing or stale", stale.stderr)
        after = self.stage_manifest()["files"]["file with spaces"]
        self.assertEqual(before["mode"], "0644")
        self.assertEqual(after, {"sha256": before["sha256"], "mode": "0755"})

    @unittest.skipIf(os.name == "nt", "Git's shell hooks are tested on Linux and macOS")
    def test_hooks_check_each_git_snapshot_and_reject_other_branches(self):
        for path in ("manifest.py", ".githooks/pre-commit", ".githooks/pre-push"):
            target = self.root / path
            target.parent.mkdir(exist_ok=True)
            target.write_bytes((PROJECT / path).read_bytes())
        self.git("add", "manifest.py", ".githooks")
        self.git("config", "core.hooksPath", ".githooks")
        self.stage_manifest()

        def hook(name, *args, stdin=b""):
            return subprocess.run(
                ["sh", self.root / ".githooks" / name, *args],
                cwd=self.root,
                env={**os.environ, "PYTHON": sys.executable},
                input=stdin,
                capture_output=True,
                check=False,
            )

        self.assertEqual(hook("pre-commit").returncode, 0)
        good = self.git("commit-tree", self.git("write-tree").strip(), "-m", "valid")
        self.git("update-index", "--chmod=+x", "file with spaces")
        bad = self.git("commit-tree", self.git("write-tree").strip(), "-m", "stale")
        self.assertNotEqual(hook("pre-commit").returncode, 0)
        self.stage_manifest()

        def push_record(commit, remote_ref=b"refs/heads/main"):
            return b" ".join(
                (b"refs/heads/main", commit.strip(), remote_ref, b"0" * 40)
            ) + b"\n"

        self.assertEqual(hook("pre-push", stdin=push_record(good)).returncode, 0)
        self.assertNotEqual(
            hook("pre-push", stdin=push_record(good) + push_record(bad)).returncode, 0
        )
        wrong_branch = hook("pre-push", stdin=push_record(good, b"refs/heads/other"))
        self.assertIn(b"only main", wrong_branch.stderr)

        self.git("symbolic-ref", "HEAD", "refs/heads/other")
        wrong_branch = hook("pre-commit")
        self.assertIn(b"only on main", wrong_branch.stderr)
