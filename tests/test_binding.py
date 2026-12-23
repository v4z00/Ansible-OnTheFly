import base64
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from otf import binding

_NAME = b"SHA256SUMS.json"
_MANIFEST = b'{"schema": 1, "profile": "Allgm", "files": {}}\n'


def _oid(kind, data):
    return hashlib.sha1(f"{kind} {len(data)}\0".encode() + data).digest()


def _entry(name=_NAME, data=_MANIFEST, mode=b"100644"):
    return mode + b" " + name + b"\0" + _oid("blob", data)


def _proof(tree):
    commit_data = (
        b"tree "
        + _oid("tree", tree).hex().encode()
        + (
            b"\nauthor Example <example@example.invalid> 0 +0000"
            b"\ncommitter Example <example@example.invalid> 0 +0000"
            b"\ngpgsig -----BEGIN SIGNATURE-----\n test\n -----END SIGNATURE-----"
            b"\n\nMessage\n"
        )
    )
    return _oid("commit", commit_data).hex(), {
        "commit": base64.b64encode(commit_data).decode(),
        "tree": base64.b64encode(tree).decode(),
    }


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.tree = _entry(b"README.md", b"test") + _entry()
        self.commit, self.proof = _proof(self.tree)

    def test_verify_offline_without_git(self):
        with (
            patch.object(binding.shutil, "which", side_effect=AssertionError("Git lookup")),
            patch.object(binding.subprocess, "Popen", side_effect=AssertionError("Git execution")),
        ):
            binding.verify(self.commit, _MANIFEST, json.loads(json.dumps(self.proof)))

    def test_foreign_manifest_with_correct_archive_prefix_and_pax_commit(self):
        foreign = _MANIFEST.replace(b'"files": {}', b'"files": {"foreign": {}}')
        archive_bytes = io.BytesIO()
        manifest_path = f"Ansible-Allgm-{self.commit}/SHA256SUMS.json"
        with tarfile.open(fileobj=archive_bytes, mode="w:gz", pax_headers={"comment": self.commit}) as archive:
            member = tarfile.TarInfo(manifest_path)
            member.size = len(foreign)
            archive.addfile(member, io.BytesIO(foreign))

        archive_bytes.seek(0)
        with tarfile.open(fileobj=archive_bytes, mode="r:gz") as archive:
            self.assertEqual(archive.pax_headers["comment"], self.commit)
            with self.assertRaisesRegex(RuntimeError, "Manifest-Bytes"):
                binding.verify(self.commit, archive.extractfile(manifest_path).read(), self.proof)

    def test_tampered_commit_or_tree(self):
        for key in ("commit", "tree"):
            with self.subTest(key=key):
                tampered = base64.b64encode(base64.b64decode(self.proof[key]) + b"\n").decode()
                with self.assertRaisesRegex(RuntimeError, "stimmt nicht überein"):
                    binding.verify(self.commit, _MANIFEST, {**self.proof, key: tampered})

    def test_manifest_must_have_one_exact_regular_root_entry(self):
        for tree in (
            _entry(b"sha256sums.json"),
            _entry(mode=b"100755"),
            _entry(mode=b"120000"),
            _entry(mode=b"40000"),
            _entry() + _entry(),
            _entry()[:-1],
            _entry() + b"malformed",
        ):
            with self.subTest(tree=tree):
                commit, proof = _proof(tree)
                with self.assertRaises(RuntimeError):
                    binding.verify(commit, _MANIFEST, proof)

    def test_invalid_commit_and_malformed_proofs(self):
        with self.assertRaises(RuntimeError):
            binding.verify("HEAD", _MANIFEST, self.proof)
        for proof in (None, {}, {**self.proof, "tree": "!!!!"}, {**self.proof, "tree": 3}):
            with self.subTest(proof=proof), self.assertRaises(RuntimeError):
                binding.verify(self.commit, _MANIFEST, proof)

    def test_prove_fetches_exact_commit_and_checks_manifest_before_return(self):
        commit_data = base64.b64decode(self.proof["commit"])
        for manifest in (_MANIFEST, _MANIFEST + b"\n"):
            with (
                self.subTest(manifest=manifest),
                patch.object(binding.shutil, "which", return_value="/usr/bin/git"),
                patch.object(binding, "_git", side_effect=[b"", b"", commit_data, self.tree]) as git,
            ):
                if manifest == _MANIFEST:
                    self.assertEqual(binding.prove("Ansible-Allgm", self.commit, manifest), self.proof)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Manifest-Bytes"):
                        binding.prove("Ansible-Allgm", self.commit, manifest)
                fetch = git.call_args_list[1]
                self.assertEqual(fetch.args[2][-2:], ["https://github.com/v4z00/Ansible-Allgm.git", self.commit])
                self.assertTrue(fetch.kwargs["fetch"])
                self.assertEqual(git.call_args_list[2].args[2], ["cat-file", "commit", self.commit])
                self.assertEqual(git.call_args_list[3].args[2], ["cat-file", "tree", _oid("tree", self.tree).hex()])

    def test_invalid_sources_do_not_start_git(self):
        with patch.object(binding.shutil, "which", side_effect=AssertionError("Git lookup")):
            for repo, commit in (("other", self.commit), ("Ansible-Allgm", "HEAD")):
                with self.subTest(repo=repo, commit=commit), self.assertRaises(RuntimeError):
                    binding.prove(repo, commit, _MANIFEST)

    def test_only_transport_failures_are_reported_as_connection_errors(self):
        prefix = b"fatal: unable to access 'https://github.com/v4z00/Ansible-Allgm.git/': "
        for detail, expected in (
            (b"Could not resolve host: github.com", binding.ManifestFetchUnavailable),
            (b"Could not resolve proxy: example.invalid", binding.ManifestFetchUnavailable),
            (b"The requested URL returned error: 503", binding.ManifestFetchUnavailable),
            (b"SSL certificate problem: unable to get local issuer certificate", RuntimeError),
            (b"The requested URL returned error: 302", RuntimeError),
            (b"The requested URL returned error: 403", RuntimeError),
        ):
            with (
                self.subTest(detail=detail),
                tempfile.TemporaryDirectory() as root,
                patch.object(binding.subprocess, "Popen") as popen,
                patch.dict(os.environ, {"GIT_CONFIG_COUNT": "9", "HTTPS_PROXY": "https://example.invalid"}),
            ):
                process = popen.return_value
                process.__enter__.return_value = process
                process.wait.return_value = 128

                def fail(*args, detail=detail, process=process, **kwargs):
                    kwargs["stderr"].write(prefix + detail + b"\n")
                    kwargs["stderr"].flush()
                    return process

                popen.side_effect = fail
                with self.assertRaises(expected) as failure:
                    binding._git("/usr/bin/git", Path(root), ["fetch"], fetch=True)
                self.assertNotIn(detail.decode(), str(failure.exception))
                env = popen.call_args.kwargs["env"]
                self.assertEqual(env["GIT_DIR"], root)
                self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
                self.assertNotIn("GIT_CONFIG_COUNT", env)
                self.assertNotIn("HTTPS_PROXY", env)

    def test_https_proxy_matches_download_selection_and_bypass_only_during_fetch(self):
        upper = "http://upper.example.invalid"
        lower = "http://lower.example.invalid"
        for fetch, settings, expected in (
            (True, {"HTTPS_PROXY": upper}, upper),
            (True, {"HTTPS_PROXY": upper, "https_proxy": lower}, lower),
            (True, {"HTTPS_PROXY": upper, "NO_PROXY": ".github.com"}, None),
            (True, {"HTTPS_PROXY": upper, "NO_PROXY": "example.invalid"}, upper),
            (True, {"HTTPS_PROXY": upper, "NO_PROXY": "example.invalid", "no_proxy": "*"}, None),
            (False, {"HTTPS_PROXY": upper}, None),
        ):
            with (
                self.subTest(fetch=fetch, settings=settings),
                tempfile.TemporaryDirectory() as root,
                patch.dict(os.environ, settings, clear=True),
                patch.object(binding.subprocess, "Popen") as popen,
            ):
                popen.return_value.__enter__.return_value.wait.return_value = 0
                binding._git("/usr/bin/git", Path(root), ["fetch" if fetch else "init"], fetch=fetch)
                self.assertEqual(popen.call_args.kwargs["env"].get("https_proxy"), expected)
