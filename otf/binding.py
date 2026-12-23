"""Bind the archive manifest to a commit already authenticated by the caller."""

import base64
import hashlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path
from urllib.request import getproxies, proxy_bypass

_REPOS = {"Ansible-Allgm", "Windows-Core-DC"}
_OID = re.compile(r"[0-9a-f]{40}")
_TREE_HEADER = re.compile(rb"tree ([0-9a-f]{40})")
_MANIFEST = b"SHA256SUMS.json"
_TREE_MODES = {b"40000", b"100644", b"100755", b"120000", b"160000"}
_MAX_OBJECT = 2 * 1024 * 1024
_NETWORK_FAILURE = re.compile(
    rb"^fatal: unable to access '[^']+': (?:"
    rb"Could not resolve (?:host|proxy): |Failed to connect to |Could not connect to server|"
    rb"Connection timed out|Connection reset by peer|Operation timed out|"
    rb"The requested URL returned error: (?:429|5[0-9]{2})\s*$)"
    rb"|^error: RPC failed; (?:HTTP (?:429|5[0-9]{2}) curl 22\b|curl (?:6|7|28|52|55|56)\b)",
    re.MULTILINE,
)


class ManifestFetchUnavailable(ConnectionError):
    """The public Git fetch could not reach its source."""


def _validate_input(commit: str, manifest_bytes: bytes) -> None:
    if not isinstance(commit, str) or not _OID.fullmatch(commit):
        raise RuntimeError("Ungültige Commit-SHA für den Manifest-Beleg")
    if not isinstance(manifest_bytes, bytes) or len(manifest_bytes) > _MAX_OBJECT:
        raise RuntimeError("Ungültige oder zu große Manifest-Datei")


def _object_oid(kind: bytes, data: bytes) -> str:
    header = kind + b" " + str(len(data)).encode("ascii") + b"\0"
    # Git's SHA-1 object format is required to match the authenticated commit.
    try:
        digest = hashlib.sha1(header)  # noqa: S324
    except ValueError as error:
        raise RuntimeError("Git-SHA-1-Objektformat nicht verfügbar") from error
    digest.update(data)
    return digest.hexdigest()


def _decode(value: object) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((_MAX_OBJECT + 2) // 3):
        raise RuntimeError("Ungültiger oder zu großer Manifest-Beleg")
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise RuntimeError("Ungültiger Base64-Manifest-Beleg") from error
    if len(data) > _MAX_OBJECT:
        raise RuntimeError("Git-Objekt für den Manifest-Beleg zu groß")
    return data


def _root_tree(commit_data: bytes) -> str:
    headers, separator, _ = commit_data.partition(b"\n\n")
    first, _, rest = headers.partition(b"\n")
    match = _TREE_HEADER.fullmatch(first)
    if not separator or match is None or any(line.startswith(b"tree ") for line in rest.split(b"\n")):
        raise RuntimeError("Ungültiger Root-Tree-Verweis im Git-Commit")
    return match[1].decode("ascii")


def _manifest_oid(tree: bytes) -> str:
    offset = 0
    manifest = None
    while offset < len(tree):
        end = tree.find(b"\0", offset)
        if end == -1 or end + 21 > len(tree):
            raise RuntimeError("Ungültiger binärer Git-Tree")
        mode, _, name = tree[offset:end].partition(b" ")
        if mode not in _TREE_MODES or not name or b"/" in name:
            raise RuntimeError("Ungültiger Eintrag im Git-Tree")
        oid = tree[end + 1 : end + 21]
        offset = end + 21
        if name == _MANIFEST:
            if mode != b"100644" or manifest is not None:
                raise RuntimeError("Manifest im Git-Tree nicht eindeutig als reguläre 100644-Datei vorhanden")
            manifest = oid.hex()
    if manifest is None:
        raise RuntimeError("Manifest fehlt im Git-Root-Tree")
    return manifest


def verify(commit: str, manifest_bytes: bytes, proof: dict) -> None:
    """Verify the original bytes with no Git executable or network connection."""
    _validate_input(commit, manifest_bytes)
    if not isinstance(proof, dict) or set(proof) != {"commit", "tree"}:
        raise RuntimeError("Ungültiges Format des Manifest-Belegs")
    commit_data = _decode(proof["commit"])
    if _object_oid(b"commit", commit_data) != commit:
        raise RuntimeError("Git-Commit des Manifest-Belegs stimmt nicht überein")
    tree = _decode(proof["tree"])
    if _object_oid(b"tree", tree) != _root_tree(commit_data):
        raise RuntimeError("Git-Root-Tree des Manifest-Belegs stimmt nicht überein")
    if _object_oid(b"blob", manifest_bytes) != _manifest_oid(tree):
        raise RuntimeError("Manifest-Bytes stimmen nicht mit dem Git-Commit überein")


def _git(git: str, root: Path, args: list[str], *, fetch: bool = False) -> bytes:
    env = {
        "PATH": os.defpath,
        "HOME": str(root),
        "XDG_CONFIG_HOME": str(root),
        "LC_ALL": "C",
        "GIT_DIR": str(root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "https" if fetch else "",
    }
    if fetch and (proxy := getproxies().get("https")) and not proxy_bypass("github.com"):
        env["https_proxy"] = proxy
    command = [
        git,
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.lowSpeedLimit=1",
        "-c",
        "http.lowSpeedTime=15",
        *args,
    ]
    # Bound pack files and command output, including writes by Git's helpers.
    with tempfile.TemporaryFile(dir=root) as stdout, tempfile.TemporaryFile(dir=root) as stderr:
        try:
            # The shell script is constant; Git and validated inputs are passed as argv.
            with subprocess.Popen(  # noqa: S603
                ["/bin/sh", "-c", 'ulimit -f 65536 && exec "$@"', "git-limit", *command],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
                umask=0o077,
            ) as process:
                try:
                    returncode = process.wait(timeout=60 if fetch else 10)
                except subprocess.TimeoutExpired as error:
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    failure = ManifestFetchUnavailable if fetch else RuntimeError
                    raise failure("Zeitlimit für Git-Manifest-Beleg überschritten") from error
        except ConnectionError:
            raise
        except OSError as error:
            raise RuntimeError("Git für Manifest-Beleg konnte nicht ausgeführt werden") from error
        if returncode:
            stderr.seek(0)
            details = stderr.read(4096)
            if fetch and _NETWORK_FAILURE.search(details):
                raise ManifestFetchUnavailable()
            raise RuntimeError("Git-Manifest-Beleg fehlgeschlagen")
        stdout.seek(0)
        result = stdout.read(_MAX_OBJECT + 1)
        if len(result) > _MAX_OBJECT:
            raise RuntimeError("Git-Objekt für den Manifest-Beleg zu groß")
        return result


def prove(repo: str, commit: str, manifest_bytes: bytes) -> dict[str, str]:
    """Fetch only the authenticated commit's metadata and prove its manifest."""
    _validate_input(commit, manifest_bytes)
    if not isinstance(repo, str) or repo not in _REPOS:
        raise RuntimeError("Unzulässiges GitHub-Repository für den Manifest-Beleg")
    git = shutil.which("git", path=os.defpath)
    if git is None:
        raise RuntimeError("Git fehlt für den Manifest-Beleg")
    try:
        with tempfile.TemporaryDirectory(prefix="otf-binding-") as directory:
            root = Path(directory)
            _git(git, root, ["init", "--bare", "--template=", "--object-format=sha1"])
            _git(
                git,
                root,
                [
                    "fetch",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--no-auto-gc",
                    "--depth=1",
                    "--filter=blob:none",
                    f"https://github.com/v4z00/{repo}.git",
                    commit,
                ],
                fetch=True,
            )
            commit_data = _git(git, root, ["cat-file", "commit", commit])
            tree = _git(git, root, ["cat-file", "tree", _root_tree(commit_data)])
    except ConnectionError:
        raise
    except OSError as error:
        raise RuntimeError("Temporäres Git-Repository für Manifest-Beleg fehlgeschlagen") from error
    proof = {"commit": base64.b64encode(commit_data).decode("ascii"), "tree": base64.b64encode(tree).decode("ascii")}
    verify(commit, manifest_bytes, proof)
    return proof
