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

from otf import IntegrityError, cache
from otf.i18n import language, set_language

_OWNER = "v4z00"
_BASE = "Ansible-Allgm"
_ADDON = "Windows-Core-DC"
_REPOS = {"Allgm": _BASE, "CoreDC": _ADDON}
_MANIFEST = "SHA256SUMS.json"


def _encoded(value):
    return json.dumps(value).encode()


def _source(
    repo,
    commit,
    version,
    *,
    mount="playbooks/windows/core_dc",
    export="bin/control.d/core-dc.json",
    extra=None,
    sealed=None,
    overrides=None,
    missing=(),
    archive_root=None,
    pax_commit=True,
):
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
            "schema": 1,
            "kind": "addon",
            "name": "CoreDC",
            "replaces": [],
            "mount_prefix": mount,
            "payload": ["deploy.yml", "roles/"],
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
            rel: {"sha256": hashlib.sha256(data).hexdigest(), "mode": "0755" if rel.endswith(".sh") else "0644"}
            for rel, data in deployed.items()
        },
    }
    original = (json.dumps(manifest, indent=2) + "\n").encode()
    files = {**deployed, **outside, _MANIFEST: original, **(extra or {}), **(overrides or {})}
    blob = io.BytesIO()
    root = f"{repo}-{archive_root or commit}"
    pax = {"comment": commit if pax_commit is True else pax_commit} if pax_commit else {}
    with tarfile.open(fileobj=blob, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers=pax) as archive:
        directory = tarfile.TarInfo(root)
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        for rel, data in files.items():
            if rel in missing:
                continue
            item = tarfile.TarInfo(f"{root}/{rel}")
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
        self.tags = {_BASE: 1, _ADDON: 1}
        self.tag_oids = {_BASE: "a" * 40, _ADDON: "b" * 40}
        self.archives = {repo: _source(repo, commit, "1.0") for repo, commit in self.heads.items()}
        self.offline = False
        self.fetch_mock = self.mock(cache, "_fetch", self.fetch)
        self.latest_mock = self.mock(cache.trust, "latest", self.latest)
        self.trust_mock = self.mock(cache.trust, "verify", self.verify_release)
        self.prove_mock = self.mock(cache.binding, "prove", self.prove)
        self.binding_mock = self.mock(cache.binding, "verify", self.verify_binding)

    def mock(self, module, name, implementation):
        hook = patch.object(module, name, side_effect=implementation)
        mocked = hook.start()
        self.addCleanup(hook.stop)
        return mocked

    def latest(self, name, channel, fetch):
        self.assertIs(fetch, self.fetch_mock)
        if self.offline:
            raise cache._Unavailable("offline")
        repo = _REPOS[name]
        tag = f"v1.0.{self.tags[repo]}"
        return {
            "tag": tag if channel == "stable" else f"staging/{tag}-test.1",
            "commit": self.heads[repo],
            "tag_oid": self.tag_oids[repo],
            "fingerprint": "A" * 40,
            "payload": f"{name}:{channel}",
            "signature": "test signature",
        }

    def verify_release(self, name, channel, release):
        if release.get("payload") != f"{name}:{channel}" or release.get("signature") != "test signature":
            raise RuntimeError("invalid signature")

    def prove(self, repo, commit, original):
        self.assertIn(repo, (_BASE, _ADDON))
        return {"commit": commit, "digest": hashlib.sha256(original).hexdigest()}

    def verify_binding(self, commit, original, proof):
        if proof != {"commit": commit, "digest": hashlib.sha256(original).hexdigest()}:
            raise RuntimeError("invalid manifest binding")

    def fetch(self, url, *, timeout, limit):
        if self.offline:
            raise cache._Unavailable("offline")
        for repo, commit in self.heads.items():
            if url == f"https://api.github.com/repos/{_OWNER}/{repo}/git/ref/heads/main":
                return _encoded({"ref": "refs/heads/main", "object": {"type": "commit", "sha": commit}})
            if url == f"https://codeload.github.com/{_OWNER}/{repo}/tar.gz/{commit}":
                return self.archives[repo]
        self.fail(f"Unexpected URL: {url}")

    def prepare(self, addons=(), *, channel="stable"):
        return cache.prepare(self.root, channel, addons, self.ready)

    def update(self, repo=_BASE, **changes):
        self.heads[repo] = "3" * 40
        self.tags[repo] = 2
        self.tag_oids[repo] = "c" * 40
        self.archives[repo] = _source(repo, self.heads[repo], "1.1", **changes)

    def rewrite_receipt(self, code, mutate):
        generation = code.parent
        path = generation / "sources.json"
        sources = json.loads(path.read_bytes())
        mutate(sources["Allgm"])
        raw = _encoded(sources)
        path.write_bytes(raw)
        identifier = hashlib.sha256(raw).hexdigest()
        generation.rename(generation.with_name(identifier))
        state_path = generation.parents[1] / "state.json"
        state = json.loads(state_path.read_bytes())
        state["active"][generation.parent.name] = identifier
        state_path.write_bytes(_encoded(state))

    def test_invalid_channels_are_rejected_before_any_access(self):
        self.offline = True
        for channel in ("main", "Main", "../stable", ""):
            with self.subTest(channel=channel), self.assertRaises(RuntimeError):
                self.prepare(("CoreDC",), channel=channel)
        self.assertFalse(self.root.exists())
        self.fetch_mock.assert_not_called()
        self.latest_mock.assert_not_called()
        self.ready.assert_not_called()

    def test_unverified_main_is_isolated_and_never_works_offline(self):
        verified = self.prepare()
        state = self.root / "code/stable/state.json"
        original = state.read_bytes()
        self.latest_mock.reset_mock()
        self.prove_mock.reset_mock()
        self.trust_mock.reset_mock()
        self.binding_mock.reset_mock()
        development_root = self.root.parent / "temporary-development"
        development = cache.prepare(development_root, "unverified-main", (), self.ready)
        self.assertTrue(development[0].is_relative_to(development_root))
        self.assertNotEqual(development, verified)
        self.assertEqual(state.read_bytes(), original)
        self.latest_mock.assert_not_called()
        self.prove_mock.assert_not_called()
        self.trust_mock.assert_not_called()
        self.binding_mock.assert_not_called()
        self.offline = True
        self.ready.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "(?i)offline"):
            cache.prepare(development_root, "unverified-main", (), self.ready)
        self.ready.assert_not_called()

    def test_stable_and_staging_do_not_share_state_or_highwater(self):
        stable = self.prepare()
        self.tags[_BASE] = 0
        self.offline = True
        with self.assertRaisesRegex(RuntimeError, "(?i)offline"):
            self.prepare(channel="staging")
        self.offline = False
        staging = self.prepare(channel="staging")
        self.assertNotEqual(stable, staging)
        self.offline = True
        self.assertEqual(self.prepare(), stable)
        self.assertEqual(self.prepare(channel="staging"), staging)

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
        self.fetch_mock.assert_not_called()

    def test_cache_statuses_are_translated_without_changing_generation(self):
        self.addCleanup(set_language, language())
        set_language("de")
        with redirect_stderr(io.StringIO()) as stderr:
            active = self.prepare()
        provenance = f"Allgm v1.0.1 ({'1' * 40}, {'A' * 40})"
        self.assertIn(f"aktiviert: {provenance}", stderr.getvalue())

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
            self.assertIn(f"{status}: {provenance}", stderr.getvalue())

    def test_offline_cache_is_specific_to_addon_selection(self):
        code, _ = self.prepare()
        self.offline = True
        self.assertEqual(self.prepare(), (code, self.venv))
        with self.assertRaisesRegex(RuntimeError, "(?i)offline"):
            self.prepare(("CoreDC",))

    def test_offline_verifies_current_trust_and_original_manifest_bytes(self):
        code, _ = self.prepare()
        receipt = json.loads((code.parent / "sources.json").read_bytes())["Allgm"]
        original = receipt["manifest"].encode("utf-8")
        self.assertTrue(original.endswith(b"\n"))
        self.prove_mock.assert_called_once_with(_BASE, receipt["commit"], original)
        self.trust_mock.reset_mock()
        self.binding_mock.reset_mock()
        self.offline = True
        self.prepare()
        self.trust_mock.assert_called_once_with("Allgm", "stable", receipt["release"])
        self.binding_mock.assert_called_once_with(receipt["commit"], original, receipt["proof"])
        self.trust_mock.side_effect = RuntimeError("private verifier output")
        self.ready.reset_mock()
        with self.assertRaises(IntegrityError) as caught:
            self.prepare()
        self.assertNotIn("private verifier output", str(caught.exception))
        self.ready.assert_not_called()

    def test_reformatted_manifest_fails_offline_binding_even_with_same_seal(self):
        code, _ = self.prepare()
        self.rewrite_receipt(code, lambda source: source.update(manifest=json.dumps(source["seal"])))
        self.offline = True
        self.ready.reset_mock()
        with self.assertRaises(IntegrityError):
            self.prepare()
        self.ready.assert_not_called()

    def test_foreign_commit_in_cached_release_is_rejected(self):
        code, _ = self.prepare()
        self.rewrite_receipt(code, lambda source: source["release"].update(commit="9" * 40))
        self.offline = True
        self.ready.reset_mock()
        with self.assertRaises(IntegrityError):
            self.prepare()
        self.ready.assert_not_called()

    def test_unsigned_legacy_receipt_cannot_be_used_in_verified_channel(self):
        code, _ = self.prepare()
        self.rewrite_receipt(code, lambda source: source.pop("release"))
        self.offline = True
        self.ready.reset_mock()
        with self.assertRaises(IntegrityError):
            self.prepare()
        self.ready.assert_not_called()

    def test_legacy_main_slot_is_ignored(self):
        legacy = self.root / "code/main"
        legacy.mkdir(parents=True)
        (legacy / "active").write_text("1" * 64)
        self.offline = True
        with self.assertRaisesRegex(RuntimeError, "(?i)offline"):
            self.prepare()
        self.ready.assert_not_called()

    def test_binding_network_failure_falls_back_but_integrity_failure_does_not(self):
        active = self.prepare()
        self.update()
        self.prove_mock.side_effect = ConnectionError("network")
        self.assertEqual(self.prepare(), active)
        self.ready.reset_mock()
        self.prove_mock.side_effect = RuntimeError("private binding output")
        with self.assertRaises(IntegrityError) as caught:
            self.prepare()
        self.assertNotIn("private binding output", str(caught.exception))
        self.ready.assert_not_called()

    def test_shared_highwater_rejects_downgrade_across_addon_selections(self):
        self.prepare()
        original, _ = self.prepare(("CoreDC",))
        self.update()
        self.prepare()
        self.ready.reset_mock()
        self.offline = True
        with self.assertRaises(IntegrityError):
            self.prepare(("CoreDC",))
        self.ready.assert_not_called()
        self.offline = False
        self.tags[_BASE] = 1
        self.fetch_mock.reset_mock()
        with self.assertRaises(IntegrityError):
            self.prepare(("CoreDC",))
        self.fetch_mock.assert_not_called()
        self.tags[_BASE] = 2
        new, _ = self.prepare(("CoreDC",))
        self.assertNotEqual(original, new)

    def test_same_tag_cannot_change_commit_or_tag_object(self):
        self.prepare()
        self.ready.reset_mock()
        self.fetch_mock.reset_mock()
        for field in (self.heads, self.tag_oids):
            original = field[_BASE]
            with self.subTest(field=field):
                field[_BASE] = "9" * 40
                with self.assertRaises(IntegrityError):
                    self.prepare(("CoreDC",))
                field[_BASE] = original
        self.ready.assert_not_called()
        self.fetch_mock.assert_not_called()

    def test_coredc_highwater_survives_switch_to_allgm_only(self):
        self.update(_ADDON)
        self.prepare(("CoreDC",))
        self.prepare()
        self.tags[_ADDON] = 1
        self.fetch_mock.reset_mock()
        with self.assertRaises(IntegrityError):
            self.prepare(("CoreDC",))
        self.fetch_mock.assert_not_called()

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
            (
                "symlink",
                lambda: (playbook.unlink(), playbook.symlink_to(self.venv)),
                lambda: (playbook.unlink(), playbook.write_bytes(original)),
            ),
            ("hard link", lambda: os.link(playbook, self.root / "hardlink"), (self.root / "hardlink").unlink),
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
            {"archive_root": "7" * 40},
            {"pax_commit": "7" * 40},
            {"pax_commit": False},
        ):
            with self.subTest(changes=changes):
                self.update(**changes)
                with self.assertRaises(IntegrityError):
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
        state = self.root / "code/stable/state.json"

        def finish(candidate):
            self.assertNotEqual(candidate, old)
            saved = json.loads(state.read_bytes())
            self.assertEqual(saved["active"]["allgm"], old.parent.name)
            self.assertEqual(saved["highwater"]["Allgm"]["tag"], "v1.0.1")
            return self.venv

        self.ready.side_effect = finish
        new, _ = self.prepare()
        saved = json.loads(state.read_bytes())
        self.assertEqual(saved["active"]["allgm"], new.parent.name)
        self.assertEqual(saved["highwater"]["Allgm"]["tag"], "v1.0.2")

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
        self.ready.side_effect = IntegrityError("runtime integrity")
        with self.assertRaisesRegex(IntegrityError, "runtime integrity"):
            self.prepare()
        self.assertEqual(self.ready.call_count, 1)

    def test_runtime_failure_without_prior_active_cache_is_fatal(self):
        self.ready.side_effect = subprocess.CalledProcessError(1, ["runtime"])
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.offline = True
        with self.assertRaisesRegex(RuntimeError, "(?i)offline"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
