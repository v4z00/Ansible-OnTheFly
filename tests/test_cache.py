import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

from otf import cache
from otf.i18n import language, set_language

_OWNER = "v4z00"
_BASE = "Ansible-Allgm"
_ADDON = "Windows-Core-DC"
_MANIFEST = "SHA256SUMS.json"


def _encoded(value):
    return json.dumps(value).encode()


def _source(repo, commit, version, *, mount="playbooks/windows/core_dc", export="bin/control.d/core-dc.json",
            extra=None, sealed=None, overrides=None, missing=()):
    if repo == _BASE:
        profile = "Allgm"
        deployed = {
            "bin/run.sh": b"#!/bin/sh\n",
            "playbooks/base.yml": b"---\n",
            "controller-base.json": _encoded({"schema": 1, "addon_contract": 1}),
        }
        outside = {"README.md": b"Not installed."}
    else:
        profile = "CoreDC"
        descriptor = {
            "schema": 1, "kind": "addon", "name": "CoreDC", "replaces": [],
            "mount_prefix": mount, "payload": ["deploy.yml", "roles/"],
            "exports": {"integration/item.json": export},
        }
        deployed = {
            "controller-addon.json": _encoded(descriptor),
            "deploy.yml": b"---\n",
            "roles/example/tasks/main.yml": b"---\n",
            "integration/item.json": b"{}\n",
            "README.md": b"Verified but not installed.",
        }
        outside = {}
    deployed["VERSION.txt"] = version.encode() + b"\n"
    deployed.update(sealed or {})
    manifest = {
        "schema": 1,
        "profile": profile,
        "files": {
            rel: {"sha256": hashlib.sha256(data).hexdigest(),
                  "mode": "0755" if rel.endswith(".sh") else "0644"}
            for rel, data in deployed.items()
        },
    }
    files = {**deployed, **outside, _MANIFEST: _encoded(manifest), **(extra or {}), **(overrides or {})}
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w:gz") as archive:
        for rel, data in files.items():
            if rel in missing:
                continue
            item = tarfile.TarInfo(f"{repo}-{commit}/{rel}")
            item.mode = 0o775 if rel.endswith(".sh") else 0o664
            if isinstance(data, bytes):
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            else:
                item.type = tarfile.SYMTYPE
                item.linkname = data
                archive.addfile(item)
    return blob.getvalue()


class CacheTests(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.root = Path(state.name) / "cache"
        self.venv = Path(state.name) / "venv"
        self.venv.mkdir()
        self.ready = Mock(return_value=self.venv)
        self.heads = {_BASE: "1" * 40, _ADDON: "2" * 40}
        self.archives = {
            repo: _source(repo, commit, "1.0") for repo, commit in self.heads.items()
        }
        self.offline = False
        hook = patch.object(cache, "_fetch", side_effect=self.fetch)
        self.fetch_mock = hook.start()
        self.addCleanup(hook.stop)

    def fetch(self, url, *, timeout, limit):
        if self.offline:
            raise cache._Unavailable("offline")
        for repo, commit in self.heads.items():
            if url == f"https://api.github.com/repos/{_OWNER}/{repo}/git/ref/heads/main":
                return _encoded({"ref": "refs/heads/main", "object": {"type": "commit", "sha": commit}})
            if url == f"https://codeload.github.com/{_OWNER}/{repo}/tar.gz/{commit}":
                return self.archives[repo]
        self.fail(f"Unexpected URL: {url}")

    def prepare(self, addons=()):
        return cache.prepare(self.root, "main", addons, self.ready)

    def update(self, repo=_BASE, **changes):
        self.heads[repo] = "3" * 40
        self.archives[repo] = _source(repo, self.heads[repo], "1.1", **changes)

    def test_only_main_is_accepted_before_any_access_even_offline(self):
        self.offline = True
        for branch in ("staging", "Main", "../main", ""):
            with self.subTest(branch=branch), self.assertRaisesRegex(RuntimeError, "ausschließlich main"):
                cache.prepare(self.root, branch, ("CoreDC",), self.ready)
        self.assertFalse(self.root.exists())
        self.fetch_mock.assert_not_called()
        self.ready.assert_not_called()
        self.offline = False
        self.prepare(("CoreDC",))
        self.fetch_mock.reset_mock()
        self.ready.reset_mock()
        self.offline = True
        with self.assertRaisesRegex(RuntimeError, "ausschließlich main"):
            cache.prepare(self.root, "staging", ("CoreDC",), self.ready)
        self.fetch_mock.assert_not_called()
        self.ready.assert_not_called()

    def test_installs_only_sealed_base_and_mapped_addon_files(self):
        code, venv = self.prepare(("CoreDC",))
        self.assertEqual(venv, self.venv)
        self.ready.assert_called_once_with(code)
        self.assertEqual((code / "playbooks/windows/core_dc/deploy.yml").read_bytes(), b"---\n")
        self.assertTrue((code / "playbooks/windows/core_dc/roles/example/tasks/main.yml").is_file())
        self.assertTrue((code / "bin/control.d/core-dc.json").is_file())
        self.assertTrue((code / "bin/run.sh").stat().st_mode & stat.S_IXUSR)
        self.assertFalse((code / "README.md").exists())
        self.assertFalse((code / _MANIFEST).exists())
        self.assertFalse((code / "controller-addon.json").exists())

    def test_refresh_of_same_commit_does_not_download_archive(self):
        code, _ = self.prepare()
        self.fetch_mock.reset_mock()
        self.assertEqual(self.prepare(), (code, self.venv))
        self.fetch_mock.assert_called_once_with(
            f"https://api.github.com/repos/{_OWNER}/{_BASE}/git/ref/heads/main",
            timeout=4, limit=16 * 1024,
        )

    def test_cache_statuses_are_translated_without_changing_generation(self):
        self.addCleanup(set_language, language())
        set_language("de")
        with redirect_stderr(io.StringIO()) as stderr:
            active = self.prepare()
        self.assertIn("aktiviert: Allgm 1.0 (111111111111)", stderr.getvalue())

        set_language("en")
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(self.prepare(), active)
            self.offline = True
            self.assertEqual(self.prepare(), active)
            self.offline = False
            self.update()
            self.ready.side_effect = [subprocess.CalledProcessError(1, ["runtime"]), self.venv]
            self.assertEqual(self.prepare(), active)

        for status in ("up to date and verified", "verified offline", "using verified code after a runtime failure"):
            self.assertIn(f"{status}: Allgm 1.0 (111111111111)", stderr.getvalue())

    def test_offline_cache_is_specific_to_addon_selection(self):
        code, _ = self.prepare()
        self.offline = True
        self.assertEqual(self.prepare(), (code, self.venv))
        with self.assertRaisesRegex(RuntimeError, "offline"):
            self.prepare(("CoreDC",))

    def test_offline_cache_rejects_modified_missing_extra_and_linked_paths(self):
        code, _ = self.prepare()
        self.offline = True
        playbook = code / "playbooks/base.yml"
        original = playbook.read_bytes()
        extra = code / "extra"
        self.ready.reset_mock()
        for label, damage, repair in (
            ("modified", lambda: playbook.write_bytes(b"bad"), lambda: playbook.write_bytes(original)),
            ("missing", playbook.unlink, lambda: playbook.write_bytes(original)),
            ("unexpected file", extra.touch, extra.unlink),
            ("unexpected directory", extra.mkdir, extra.rmdir),
            ("symlink", lambda: (playbook.unlink(), playbook.symlink_to(self.venv)),
             lambda: (playbook.unlink(), playbook.write_bytes(original))),
            ("hard link", lambda: os.link(playbook, self.root / "hardlink"),
             (self.root / "hardlink").unlink),
            ("executable mode changed", lambda: playbook.chmod(0o700), lambda: playbook.chmod(0o600)),
        ):
            with self.subTest(label=label):
                damage()
                try:
                    with self.assertRaises(RuntimeError):
                        self.prepare()
                finally:
                    repair()
        self.ready.assert_not_called()

    def test_corrupt_online_archive_never_falls_back(self):
        code, _ = self.prepare()
        self.ready.reset_mock()
        for changes in (
            {"overrides": {"playbooks/base.yml": b"invalid"}},
            {"missing": ("playbooks/base.yml",)},
            {"extra": {"../escape": b"unsafe"}},
            {"extra": {"symlink": "../../outside"}},
            {"extra": {"Playbooks/other.yml": b"case collision"}},
        ):
            with self.subTest(changes=changes):
                self.update(**changes)
                with self.assertRaises(RuntimeError):
                    self.prepare()
        self.ready.assert_not_called()
        self.offline = True
        self.assertEqual(self.prepare(), (code, self.venv))

    def test_addon_rejects_unsealed_archive_files(self):
        self.update(_ADDON, extra={"extra.txt": b"not sealed"})
        with self.assertRaisesRegex(RuntimeError, "Unerwartete Archivdateien"):
            self.prepare(("CoreDC",))
        self.ready.assert_not_called()

    def test_incompatible_sealed_allgm_contract_is_rejected_without_fallback(self):
        addons = ("CoreDC",)
        old, _ = self.prepare(addons)
        self.ready.reset_mock()
        for descriptor in (
            {"schema": 1, "addon_contract": 0},
            {"schema": 1, "addon_contract": True},
            {"schema": 2, "addon_contract": 1},
        ):
            with self.subTest(descriptor=descriptor):
                self.update(sealed={"controller-base.json": _encoded(descriptor)})
                with self.assertRaisesRegex(RuntimeError, "Inkompatibler Add-on-Vertrag"):
                    self.prepare(addons)
        self.ready.assert_not_called()
        self.offline = True
        self.assertEqual(self.prepare(addons), (old, self.venv))

    def test_incompatible_contract_in_preexisting_cache_is_rejected_offline(self):
        addons = ("CoreDC",)
        self.update(sealed={"controller-base.json": _encoded({"schema": 1, "addon_contract": 0})})
        # Produce an intact generation as it would have been accepted before the contract check.
        with patch.object(cache, "_verify_base_contract"):
            self.prepare(addons)
        self.offline = True
        self.ready.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "Inkompatibler Add-on-Vertrag"):
            self.prepare(addons)
        self.ready.assert_not_called()

    def test_allgm_addon_requirements_are_checked_when_present(self):
        addons = ("CoreDC",)
        filename = "controller-addons-v1.json"
        self.update(sealed={filename: _encoded({"schema": 1, "requires": {"addon_contract": 2}})})
        with self.assertRaisesRegex(RuntimeError, "Inkompatible Add-on-Anforderungen"):
            self.prepare(addons)
        self.ready.assert_not_called()
        self.update(sealed={filename: _encoded({"schema": 1, "requires": {"addon_contract": 1}})})
        self.prepare(addons)

    def test_addon_rejects_unsafe_mount_export_and_collisions(self):
        for changes in (
            {"mount": "playbooks/../elsewhere"},
            {"mount": "playbooks/base.yml"},
            {"mount": "playbooks/Base.yml"},
            {"export": "roles/core_dc/item.json"},
        ):
            with self.subTest(changes=changes):
                self.update(_ADDON, **changes)
                with self.assertRaises(RuntimeError):
                    self.prepare(("CoreDC",))
        self.ready.assert_not_called()

    def test_runtime_is_ready_before_active_pointer_changes(self):
        old, _ = self.prepare()
        self.update()
        pointer = old.parent.parent / "active"

        def finish(candidate):
            self.assertNotEqual(candidate, old)
            self.assertEqual(pointer.read_text().strip(), old.parent.name)
            return self.venv

        self.ready.side_effect = finish
        new, _ = self.prepare()
        self.assertEqual(pointer.read_text().strip(), new.parent.name)

    def test_runtime_network_failure_reuses_last_active_generation(self):
        old, _ = self.prepare()
        self.update()
        self.ready.side_effect = [subprocess.CalledProcessError(1, ["runtime"]), self.venv]
        self.assertEqual(self.prepare(), (old, self.venv))
        self.ready.side_effect = None
        self.offline = True
        self.assertEqual(self.prepare(), (old, self.venv))
        self.offline = False
        new, _ = self.prepare()
        self.assertNotEqual(new, old)

    def test_runtime_integrity_failure_does_not_fall_back(self):
        self.prepare()
        self.update()
        self.ready.reset_mock()
        self.ready.side_effect = RuntimeError("runtime integrity")
        with self.assertRaisesRegex(RuntimeError, "runtime integrity"):
            self.prepare()
        self.assertEqual(self.ready.call_count, 1)

    def test_runtime_failure_without_prior_active_cache_is_fatal(self):
        self.ready.side_effect = subprocess.CalledProcessError(1, ["runtime"])
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.offline = True
        with self.assertRaisesRegex(RuntimeError, "offline"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
