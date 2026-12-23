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
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "PYTHON": sys.executable,
        }
        self.env.pop("GIT_CONFIG_PARAMETERS", None)
        self.env.pop("GIT_CONFIG_COUNT", None)
        self.env.pop("SSH_AUTH_SOCK", None)
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.name", "Manifest test")
        self.git("config", "user.email", "manifest@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.root / "file with spaces").write_bytes(b"staged\n")
        self.git("add", "file with spaces")

    def git(self, *args, stdin=None):
        return subprocess.check_output(["git", *args], cwd=self.root, env=self.env, input=stdin)

    def manifest(self, *args):
        return subprocess.run(
            [sys.executable, PROJECT / "manifest.py", *args],
            cwd=self.root,
            env=self.env,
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
                env=self.env,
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
            return b" ".join((b"refs/heads/main", commit.strip(), remote_ref, b"0" * 40)) + b"\n"

        self.assertEqual(hook("pre-push", stdin=push_record(good)).returncode, 0)
        self.assertNotEqual(hook("pre-push", stdin=push_record(good) + push_record(bad)).returncode, 0)
        wrong_branch = hook("pre-push", stdin=push_record(good, b"refs/heads/other"))
        self.assertIn(b"only main", wrong_branch.stderr)

        self.git("symbolic-ref", "HEAD", "refs/heads/other")
        wrong_branch = hook("pre-commit")
        self.assertIn(b"only on main", wrong_branch.stderr)

    @unittest.skipIf(os.name == "nt", "Git's shell hooks are tested on Linux and macOS")
    def test_staging_commits_refresh_manifest_and_push_only_fast_forward(self):
        for path in ("manifest.py", ".githooks/pre-commit", ".githooks/pre-push"):
            target = self.root / path
            target.parent.mkdir(exist_ok=True)
            target.write_bytes((PROJECT / path).read_bytes())
            target.chmod((PROJECT / path).stat().st_mode & 0o777)
        self.git("add", "manifest.py", ".githooks")
        self.git("config", "core.hooksPath", ".githooks")
        self.stage_manifest()
        self.git("commit", "-m", "valid main")
        main = self.git("rev-parse", "HEAD").strip()
        self.git("switch", "-c", "staging")
        (self.root / "file with spaces").write_bytes(b"stage this\n")
        self.git("add", "file with spaces")
        (self.root / "file with spaces").write_bytes(b"do not stage this\n")
        self.git("commit", "-m", "prepare staging")
        staging = self.git("rev-parse", "HEAD").strip()
        manifest = json.loads(self.git("show", "HEAD:SHA256SUMS.json"))
        self.assertEqual(manifest["files"]["file with spaces"]["sha256"], hashlib.sha256(b"stage this\n").hexdigest())
        self.assertEqual(self.git("rev-parse", "refs/heads/main").strip(), main)

        ref = b"refs/heads/staging"
        branch = b"refs/heads/main"
        zero = b"0" * len(main)

        def record(local, oid, remote, old):
            return b" ".join((local, oid, remote, old)) + b"\n"

        def push(records):
            return subprocess.run(
                [self.root / ".githooks/pre-push"],
                cwd=self.root,
                env=self.env,
                input=records,
                capture_output=True,
                check=False,
            )

        create = record(ref, staging, ref, zero)
        self.assertEqual(push(create).returncode, 0)
        self.assertEqual(push(record(ref, staging, ref, main)).returncode, 0)
        release = record(branch, main, branch, zero)
        for invalid in (
            record(ref, main, ref, staging),
            record(branch, main, ref, zero),
            record(ref, staging, branch, main),
            record(b"(delete)", zero, ref, staging),
            create + release,
            release + create,
        ):
            with self.subTest(invalid=invalid):
                self.assertNotEqual(push(invalid).returncode, 0)

    @unittest.skipIf(os.name == "nt", "Git's shell hooks are tested on Linux and macOS")
    def test_pre_push_accepts_only_new_trusted_stable_tags_on_current_main(self):
        (self.root / "manifest.py").write_bytes((PROJECT / "manifest.py").read_bytes())
        self.git("add", "manifest.py")
        self.stage_manifest()
        main = self.git("commit-tree", self.git("write-tree").strip(), "-m", "valid")
        self.git("update-ref", "refs/heads/main", main.strip())
        self.git("update-index", "--chmod=+x", "file with spaces")
        stale = self.git("commit-tree", self.git("write-tree").strip(), "-p", main.strip(), "-m", "stale")

        key = self.root / "test-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
            env=self.env,
            check=True,
        )
        public_key = (self.root / "test-key.pub").read_bytes()
        signers = self.root / "allowed signers"
        signers.write_bytes(b'test namespaces="git" ' + public_key)
        trust = f"gpg.ssh.allowedSignersFile={signers}"

        def signed_tag(name="v1.2.3", target=main, **metadata):
            message = {
                "schema": "ansible-controller-release-v1",
                "module": "OnTheFly",
                "origin": "https://github.com/v4z00/ansible-onthefly.git",
                "channel": "stable",
                "tag": name,
                **metadata,
            }
            self.git(
                "-c",
                "gpg.format=ssh",
                "-c",
                f"user.signingKey={key}",
                "tag",
                "--sign",
                "--force",
                "-m",
                json.dumps(message),
                name,
                target.strip(),
            )
            return self.git("rev-parse", f"refs/tags/{name}").strip()

        ref = b"refs/tags/v1.2.3"
        zero = b"0" * len(main.strip())

        def record(oid, local=ref, remote=ref, old=zero):
            return b" ".join((local, oid.strip(), remote, old)) + b"\n"

        def push(records, *config):
            options = [arg for value in config for arg in ("-c", value)]
            return subprocess.run(
                [
                    "git",
                    *options,
                    "-c",
                    f"alias.test-hook=!sh '{PROJECT / '.githooks/pre-push'}'",
                    "test-hook",
                ],
                cwd=self.root,
                env=self.env,
                input=records,
                capture_output=True,
                check=False,
            )

        tag = signed_tag()
        good = push(record(tag), trust)
        self.assertEqual(good.returncode, 0, good.stderr)

        branch = b"refs/heads/main"
        combined = push(record(tag) + record(main, branch, branch), trust)
        self.assertEqual(combined.returncode, 0, combined.stderr)
        later_stale = push(record(tag) + record(stale, branch, branch), trust)
        self.assertIn(b"missing or stale", later_stale.stderr)

        raw = self.git("cat-file", "tag", tag)
        tampered = self.git(
            "hash-object",
            "-t",
            "tag",
            "-w",
            "--stdin",
            stdin=raw.replace(b"tagger Manifest test ", b"tagger Altered test "),
        )
        self.assertNotEqual(push(record(tampered), trust).returncode, 0)
        unrelated_signers = self.root / "unrelated-signers"
        unrelated_signers.write_bytes(b'test namespaces="other" ' + public_key)
        self.assertNotEqual(
            push(record(tag), f"gpg.ssh.allowedSignersFile={unrelated_signers}").returncode,
            0,
        )
        self.assertIn(b"pass -c", push(record(tag)).stderr)
        self.git("config", "gpg.ssh.allowedSignersFile", signers)
        self.assertIn(b"pass -c", push(record(tag)).stderr)
        missing = push(record(tag), f"gpg.ssh.allowedSignersFile={self.root / 'missing'}")
        self.assertIn(b"missing or empty", missing.stderr)

        self.git("tag", "--annotate", "--no-sign", "--force", "-m", "unsigned", "v1.2.3")
        unsigned = self.git("rev-parse", ref)
        staging = b"refs/tags/staging/v1.2.3-test.1"
        wrong_name = b"refs/tags/v1.2.4"
        for records, error in (
            (record(main), b"cat-file"),
            (record(unsigned), b"must have an SSH signature"),
            (record(tag, staging, staging), b"must use vX.Y.Z"),
            (record(tag, ref, wrong_name), b"release refs must match"),
            (record(tag, wrong_name, wrong_name), b"match its ref"),
            (record(tag, old=tag), b"cannot be changed"),
            (record(zero, b"(delete)", ref, tag), b"only main"),
            (record(zero, b"(delete)", branch, main.strip()), b"only main"),
        ):
            with self.subTest(records=records):
                result = push(records, trust)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

        for field in ("schema", "module", "origin", "channel", "tag"):
            with self.subTest(field=field):
                result = push(record(signed_tag(**{field: "wrong"})), trust)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"unexpected signed release metadata", result.stderr)

        self.git("update-ref", "refs/heads/main", stale.strip())
        self.assertIn(b"current main commit", push(record(tag), trust).stderr)
        stale_tag = push(record(signed_tag(target=stale)), trust)
        self.assertNotEqual(stale_tag.returncode, 0)
        self.assertIn(b"missing or stale", stale_tag.stderr)
