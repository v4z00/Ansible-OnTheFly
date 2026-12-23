"""Verify and activate public controller code. The caller holds the cache lock."""

import gzip
import hashlib
import io
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Callable
from http.client import HTTPException, IncompleteRead
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, build_opener

from . import IntegrityError, binding, trust
from .i18n import tr

_REPOS = {"Allgm": "Ansible-Allgm", "CoreDC": "Windows-Core-DC"}
_CHANNELS = ("stable", "staging", "unverified-main")
_SELECTIONS = {"allgm": ("Allgm",), "allgm-core-dc": ("Allgm", "CoreDC")}
_MANIFEST = "SHA256SUMS.json"
_DESCRIPTOR = "controller-addon.json"
_BASE_CONTRACT = "controller-base.json"
_ADDON_REQUIREMENTS = "controller-addons-v1.json"
_VERSION = "VERSION.txt"
_PART = re.compile(r"[A-Za-z0-9_.+-]+")
_SHA = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_MAX_FILE = 32 * 1024 * 1024
_MAX_METADATA = 2 * 1024 * 1024
_BLOCKED = {
    ".git",
    "inventory",
    "inventories",
    "host_vars",
    "group_vars",
    "ansible.cfg",
    "inventory_config.yml",
    "inventory.yml",
    "settings.yml",
    "secrets.yml",
    "host_credentials.yml",
    "credentials.yml",
    "_local",
    "docs",
    "reports",
    "regeln.txt",
    "agents.md",
    "claude.md",
    "gemini.md",
    "logs",
    "state",
    "99_readme",
    "artifacts",
    "script-config",
    "script-configs",
    "collections",
    "versions.txt",
}
_BLOCKED_SUFFIXES = (
    "-hostvars.yml",
    "-hostvars.yaml",
    ".pem",
    ".key",
    ".token",
    ".p12",
    ".pfx",
    ".keytab",
    ".kdbx",
    ".bak",
    ".pyc",
    ".log",
)


class _Unavailable(ConnectionError):
    """A temporary HTTPS failure permits use of a verified active generation."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _require(condition, message):
    if not condition:
        raise IntegrityError(message)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _json(data):
    def unique(pairs):
        result = dict(pairs)
        _require(len(result) == len(pairs), "Doppelter JSON-Schlüssel im Code-Cache")
        return result

    return json.loads(data, object_pairs_hook=unique)


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def _is_schema_one(data):
    return isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1


def _path(value, *, public=False):
    _require(isinstance(value, str), "Ungültiger Dateipfad")
    parts = value.split("/")
    _require(
        all(_PART.fullmatch(part) and part not in {".", ".."} for part in parts)
        and all(part.casefold() != ".git" for part in parts)
        and (not public or all(not part.startswith(".") for part in parts)),
        f"Unsicherer Dateipfad: {value!r}",
    )
    return parts


def _public_target(path):
    _require(
        all(
            part.lower() not in _BLOCKED and not part.lower().endswith(_BLOCKED_SUFFIXES)
            for part in _path(path, public=True)
        ),
        f"Unzulässiges Add-on-Ziel: {path}",
    )


def _directories(files):
    """Return all implicit directories; reject aliases and file/directory collisions."""
    folded_files = {name.casefold() for name in files}
    _require(len(folded_files) == len(files), "Dateipfade kollidieren")
    directories = {}
    for name in files:
        parent = name.rpartition("/")[0]
        while parent:
            folded = parent.casefold()
            _require(
                folded not in folded_files and directories.setdefault(folded, parent) == parent,
                f"Verzeichnispfade kollidieren: {parent}",
            )
            parent = parent.rpartition("/")[0]
    return set(directories.values())


def _manifest(seal, name):
    _require(
        _is_schema_one(seal) and isinstance(seal.get("profile"), str) and seal["profile"].casefold() == name.casefold(),
        f"Ungültiges Manifest für {name}",
    )
    files = seal.get("files")
    _require(
        isinstance(files, dict) and _VERSION in files and _MANIFEST not in files, f"Unvollständiges Manifest für {name}"
    )
    for rel, item in files.items():
        _path(rel)
        _require(
            isinstance(item, dict)
            and set(item) == {"sha256", "mode"}
            and isinstance(item["sha256"], str)
            and _SHA.fullmatch(item["sha256"])
            and item["mode"] in ("0644", "0755"),
            f"Ungültiger Manifesteintrag: {rel}",
        )
    _directories([*files, _MANIFEST])
    return files


def _mapping(meta, files, name):
    _require(
        _is_schema_one(meta)
        and meta.get("kind") == "addon"
        and meta.get("name") == name
        and meta.get("replaces") == []
        and meta.get("authentication", "anonymous") == "anonymous",
        f"Ungültiger Add-on-Vertrag für {name}",
    )
    payload, exports = meta.get("payload"), meta.get("exports", {})
    _require(isinstance(payload, list) and isinstance(exports, dict), "Ungültige Add-on-Payload/Exports")
    prefix = meta.get("mount_prefix", "")
    _require(isinstance(prefix, str), "Ungültiger Add-on-Mount")
    if prefix:
        parts = _path(prefix, public=True)
        _require(len(parts) > 1 and parts[0] in {"playbooks", "roles"}, "Ungültiger Add-on-Mount")
    mapping = {}
    for value in payload:
        _require(isinstance(value, str), "Ungültige Add-on-Payload")
        path = value.removesuffix("/")
        _path(path, public=True)
        matches = [rel for rel in files if rel.startswith(value)] if value.endswith("/") else [path]
        _require(matches, f"Leeres Add-on-Verzeichnis: {path}")
        for rel in matches:
            _require(
                rel in files and rel not in mapping and rel not in {_DESCRIPTOR, _VERSION},
                f"Fehlende oder doppelte Add-on-Datei: {rel}",
            )
            target = f"{prefix}/{rel}" if prefix else rel
            _require(
                target.partition("/")[0] in {"playbooks", "roles"} and "/" in target,
                f"Ungültiger Add-on-Mount: {target}",
            )
            _public_target(target)
            mapping[rel] = target
    for source, target in exports.items():
        _path(source, public=True)
        _public_target(target)
        _require(
            source in files
            and source not in mapping
            and (
                re.fullmatch(r"bin/control\.d/[A-Za-z0-9_-]+\.(json|sh|py)", target)
                or re.fullmatch(r"descriptions/(commands|configurations|playbooks|roles)/[A-Za-z0-9_.-]+\.md", target)
            ),
            f"Ungültiger Add-on-Export: {source}",
        )
        mapping[source] = target
    _require(mapping, f"Leeres Add-on: {name}")
    return mapping


def _verify_base_contract(metadata):
    _require(_BASE_CONTRACT in metadata, f"Fehlender Add-on-Vertrag: {_BASE_CONTRACT}")
    base = _json(metadata[_BASE_CONTRACT])
    _require(
        _is_schema_one(base) and type(base.get("addon_contract")) is int and base["addon_contract"] == 1,
        f"Inkompatibler Add-on-Vertrag: {_BASE_CONTRACT}",
    )
    if _ADDON_REQUIREMENTS in metadata:
        descriptor = _json(metadata[_ADDON_REQUIREMENTS])
        requires = descriptor.get("requires") if _is_schema_one(descriptor) else None
        _require(
            isinstance(requires, dict)
            and set(requires) == {"addon_contract"}
            and type(requires["addon_contract"]) is int
            and requires["addon_contract"] == base["addon_contract"],
            f"Inkompatible Add-on-Anforderungen: {_ADDON_REQUIREMENTS}",
        )


def _fetch(url, *, timeout, limit):
    # URLs are constructed from fixed public sources, without credentials or redirects.
    try:
        with build_opener(_NoRedirect()).open(url, timeout=timeout) as response:
            data = response.read(limit + 1)
    except HTTPError as error:
        if (
            error.code == 429
            or 500 <= error.code < 600
            or (error.code == 403 and error.headers.get("X-RateLimit-Remaining") == "0")
        ):
            raise _Unavailable(f"GitHub vorübergehend nicht verfügbar (HTTP {error.code})") from error
        raise RuntimeError(f"GitHub verweigert {url} (HTTP {error.code})") from error
    except URLError as error:
        # A certificate error is an integrity failure, not a reason to fall back.
        if isinstance(error.reason, ssl.SSLError):
            raise IntegrityError(tr("HTTPS-Prüfung fehlgeschlagen", "HTTPS verification failed")) from None
        raise _Unavailable(f"GitHub nicht erreichbar: {url}") from error
    except ssl.SSLError:
        raise IntegrityError(tr("HTTPS-Prüfung fehlgeschlagen", "HTTPS verification failed")) from None
    except (TimeoutError, ConnectionError, IncompleteRead) as error:
        raise _Unavailable(f"GitHub nicht erreichbar: {url}") from error
    _require(len(data) <= limit, f"GitHub-Antwort zu groß: {url}")
    return data


def _head(name):
    url = f"https://api.github.com/repos/v4z00/{_REPOS[name]}/git/ref/heads/main"
    ref = _json(_fetch(url, timeout=4, limit=16 * 1024))
    obj = ref.get("object") if isinstance(ref, dict) else None
    _require(
        isinstance(obj, dict)
        and ref.get("ref") == "refs/heads/main"
        and obj.get("type") == "commit"
        and isinstance(obj.get("sha"), str)
        and _COMMIT.fullmatch(obj["sha"]),
        f"Ungültiger main-Stand für {name}",
    )
    return obj["sha"]


def _archive(name, commit, *, signed):
    repo = _REPOS[name]
    raw = _fetch(f"https://codeload.github.com/v4z00/{repo}/tar.gz/{commit}", timeout=15, limit=16 * 1024 * 1024)
    files, directories = {}, set()
    root = f"{repo}-{commit}"
    saw_root = False
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        total_size = 0
        for member in archive:
            anchor, _, rel = member.name.partition("/")
            _require(anchor == root and (rel or member.isdir()), f"Falsche Archivwurzel für {name}")
            if signed:
                _require(
                    archive.pax_headers.get("comment") == commit and member.pax_headers.get("comment") == commit,
                    f"Falscher Git-PAX-Commit für {name}",
                )
            if not rel:
                _require(not saw_root and member.size == 0, f"Ungültige Archivwurzel für {name}")
                saw_root = True
                continue
            _path(rel)
            _require(rel not in files and rel not in directories, f"Doppelter Archivpfad: {rel}")
            if member.isdir():
                _require(member.size == 0, f"Unzulässiges Archivverzeichnis: {rel}")
                directories.add(rel)
            else:
                total_size += member.size
                _require(
                    member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and member.sparse is None
                    and 0 <= member.size <= _MAX_FILE
                    and total_size <= 96 * 1024 * 1024,
                    f"Unzulässiger Archiveintrag: {rel}",
                )
                files[rel] = member
            _require(len(files) + len(directories) <= 12000, f"Zu viele Archiveinträge für {name}")
        _require(directories <= _directories(files), f"Unerwartete Archivverzeichnisse für {name}")
        if signed:
            _require(saw_root and archive.pax_headers.get("comment") == commit, f"Falscher Git-PAX-Commit für {name}")
        manifest = files.get(_MANIFEST)
        _require(manifest and manifest.size <= _MAX_METADATA, f"Fehlendes oder zu großes Manifest für {name}")
        manifest_bytes = archive.extractfile(manifest).read()
        seal = _json(manifest_bytes)
        entries = _manifest(seal, name)
        _require(entries.keys() <= files.keys(), f"Fehlende Archivdateien für {name}")
        # The base seal covers only the deployment subtree; add-ons seal the whole archive.
        if name != "Allgm":
            _require(set(files) == {*entries, _MANIFEST}, f"Unerwartete Archivdateien für {name}")
        content = {}
        for rel, entry in entries.items():
            member = files[rel]
            data = archive.extractfile(member).read()
            executable = 0o111 if entry["mode"] == "0755" else 0
            _require(
                _digest(data) == entry["sha256"] and member.mode & 0o7111 == executable,
                f"Archivdatei stimmt nicht mit Manifest überein: {rel}",
            )
            content[rel] = data
    source = {"commit": commit, "seal": seal, "version": content[_VERSION].decode("utf-8")}
    if name != "Allgm":
        _require(_DESCRIPTOR in content, f"Fehlender Add-on-Vertrag für {name}")
        source["descriptor"] = content[_DESCRIPTOR].decode("utf-8")
    return source, content, manifest_bytes


def _release_id(release):
    _require(
        isinstance(release, dict)
        and isinstance(release.get("tag"), str)
        and bool(release["tag"])
        and all(isinstance(release.get(key), str) and _COMMIT.fullmatch(release[key]) for key in ("commit", "tag_oid")),
        tr("Ungültiger Release-Beleg", "Invalid release receipt"),
    )
    return {key: release[key] for key in ("tag", "commit", "tag_oid")}


def _check_highwater(channel, name, release, highwater):
    current = _release_id(release)
    previous = highwater.get(name)
    if previous is None:
        return
    version = trust.version(channel, current["tag"])
    accepted = trust.version(channel, previous["tag"])
    _require(
        version >= accepted and (version != accepted or current == previous),
        tr(f"Downgrade oder geändertes Release für {name}", f"Downgrade or changed release for {name}"),
    )


def _verify_source(source, name, channel):
    release = source.get("release")
    identity = _release_id(release)
    raw = source.get("manifest")
    proof = source.get("proof")
    _require(
        identity["commit"] == source["commit"]
        and isinstance(raw, str)
        and isinstance(proof, dict)
        and isinstance(release.get("fingerprint"), str)
        and bool(re.fullmatch(r"[A-Za-z0-9:+/=_-]+", release["fingerprint"])),
        tr(f"Ungültige Provenienz für {name}", f"Invalid provenance for {name}"),
    )
    original = raw.encode("utf-8")
    _require(
        len(original) <= _MAX_METADATA and _encode(_json(original)) == _encode(source["seal"]),
        tr(f"Verändertes Manifest für {name}", f"Modified manifest for {name}"),
    )
    trust.verify(name, channel, release)
    binding.verify(identity["commit"], original, proof)


def _plan(sources, names):
    _require(isinstance(sources, dict) and set(sources) == set(names), "Falsche Cache-Quellen")
    plan = {}
    for name in names:
        source = sources[name]
        _require(
            isinstance(source, dict)
            and isinstance(source.get("commit"), str)
            and _COMMIT.fullmatch(source["commit"])
            and isinstance(source.get("version"), str),
            f"Ungültiger Cache-Stand für {name}",
        )
        files = _manifest(source.get("seal"), name)
        version = source["version"]
        _require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}", version.strip())
            and _digest(version.encode()) == files[_VERSION]["sha256"],
            f"Ungültige Version für {name}",
        )
        if name == "Allgm":
            mapping = {rel: rel for rel in files}
        else:
            raw = source.get("descriptor")
            _require(
                isinstance(raw, str) and _DESCRIPTOR in files and _digest(raw.encode()) == files[_DESCRIPTOR]["sha256"],
                f"Ungültiger gespeicherter Add-on-Vertrag für {name}",
            )
            mapping = _mapping(_json(raw), files, name)
        for rel, target in mapping.items():
            _require(target not in plan, f"Dateipfade kollidieren: {target}")
            plan[target] = (name, rel, files[rel])
    _directories(list(plan))
    return plan


def _info(path):
    try:
        info = path.lstat()
    except OSError:
        raise IntegrityError(tr("Cache-Datei nicht lesbar", "Cannot read cache file")) from None
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"Keine reguläre Cache-Datei: {path}")
    return info


def _read(path, limit):
    _require(_info(path).st_size <= limit, f"Cache-Datei zu groß: {path}")
    try:
        return path.read_bytes()
    except OSError:
        raise IntegrityError(tr("Cache-Datei nicht lesbar", "Cannot read cache file")) from None


def _directory(path):
    try:
        mode = path.lstat().st_mode
    except OSError:
        raise IntegrityError(tr("Cache-Verzeichnis nicht lesbar", "Cannot read cache directory")) from None
    _require(stat.S_ISDIR(mode), tr("Kein reguläres Cache-Verzeichnis", "Not a regular cache directory"))


def _verify(generation, names, channel):
    _directory(generation)
    _require(
        {path.name for path in generation.iterdir()} == {"sources.json", "tree"},
        f"Unerwartete Dateien im Cache-Stand: {generation}",
    )
    receipt = _read(generation / "sources.json", 16 * _MAX_METADATA)
    _require(_digest(receipt) == generation.name, f"Beschädigte Quellenliste: {generation}")
    sources = _json(receipt)
    plan = _plan(sources, names)
    if channel != "unverified-main":
        for name in names:
            _verify_source(sources[name], name, channel)
    code = generation / "tree"
    remaining = set(plan)
    directories = _directories(list(plan))
    metadata = {}
    contract_files = {_BASE_CONTRACT, _ADDON_REQUIREMENTS} if "CoreDC" in names else set()
    pending = [code]
    while pending:
        folder = pending.pop()
        _directory(folder)
        for path in folder.iterdir():
            rel = path.relative_to(code).as_posix()
            if rel in directories:
                pending.append(path)
                directories.remove(rel)
            else:
                _require(rel in remaining, f"Unerwartete Cache-Datei: {rel}")
                _, _, entry = plan[rel]
                mode = 0o700 if entry["mode"] == "0755" else 0o600
                data = _read(path, _MAX_FILE)
                _require(
                    _digest(data) == entry["sha256"] and stat.S_IMODE(_info(path).st_mode) == mode,
                    f"Cache-Datei stimmt nicht mit Manifest überein: {rel}",
                )
                if rel in contract_files:
                    metadata[rel] = data
                remaining.remove(rel)
    _require(not (remaining or directories), f"Unvollständiger Cache-Stand: {generation}")
    if contract_files:
        _verify_base_contract(metadata)
    return sources


def _write(path, data, mode=0o600):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)


def _save(slot, sources, payloads, names, channel):
    plan = _plan(sources, names)
    raw = _encode(sources)
    generation = slot / _digest(raw)
    if not os.path.lexists(generation):
        with tempfile.TemporaryDirectory(dir=slot) as temp:
            work = Path(temp) / "generation"
            tree = work / "tree"
            tree.mkdir(mode=0o700, parents=True, exist_ok=True)
            _write(work / "sources.json", raw)
            for target, (name, rel, entry) in plan.items():
                path = tree / target
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _write(path, payloads[name][rel], 0o700 if entry["mode"] == "0755" else 0o600)
            work.rename(generation)
    _verify(generation, names, channel)
    return generation


def _state(channel_dir, channel):
    target = channel_dir / "state.json"
    if not os.path.lexists(target):
        return {"schema": 1, "active": {}, "highwater": {}}
    state = _json(_read(target, 16 * 1024))
    _require(
        _is_schema_one(state)
        and set(state) == {"schema", "active", "highwater"}
        and isinstance(state["active"], dict)
        and isinstance(state["highwater"], dict)
        and state["active"].keys() <= _SELECTIONS.keys()
        and state["highwater"].keys() <= _REPOS.keys(),
        tr("Ungültiger Cache-Kanalzustand", "Invalid cache channel state"),
    )
    for selection, identifier in state["active"].items():
        _require(
            isinstance(identifier, str)
            and _SHA.fullmatch(identifier)
            and state["highwater"].keys() >= set(_SELECTIONS[selection]),
            tr("Ungültige aktive Cache-Generation", "Invalid active cache generation"),
        )
    for release in state["highwater"].values():
        _require(release == _release_id(release), tr("Ungültiger Highwater", "Invalid highwater"))
        trust.version(channel, release["tag"])
    return state


def _activate(channel_dir, state, selection, generation, sources):
    state["active"][selection] = generation.name
    state["highwater"].update({name: _release_id(source["release"]) for name, source in sources.items()})
    with tempfile.TemporaryDirectory(dir=channel_dir) as temp:
        path = Path(temp) / "state.json"
        _write(path, _encode(state))
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(path, channel_dir / path.name)
        descriptor = os.open(channel_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _result(generation, runtime, sources, channel, status):
    if channel == "unverified-main":
        versions = ", ".join(
            f"{name} {source['version'].strip()} ({source['commit']})" for name, source in sources.items()
        )
    else:
        versions = ", ".join(
            f"{name} {source['release']['tag']} ({source['commit']}, {source['release']['fingerprint']})"
            for name, source in sources.items()
        )
    print(f"Ansible On-The-Fly {channel} – {status}: {versions}", file=sys.stderr)
    return generation / "tree", runtime


def _offline(active, installed, highwater, channel, ready, status):
    for name, source in installed.items():
        _check_highwater(channel, name, source["release"], highwater)
        _require(
            _release_id(source["release"]) == highwater[name],
            tr("Cache-Generation stimmt nicht mit Highwater überein", "Cache generation does not match highwater"),
        )
    return _result(active, ready(active / "tree"), installed, channel, status)


def _development(root, names, ready):
    slot = Path(tempfile.mkdtemp(prefix="unverified-main-", dir=root))
    sources, payloads = {}, {}
    for name in names:
        sources[name], payloads[name], _ = _archive(name, _head(name), signed=False)
    candidate = _save(slot, sources, payloads, names, "unverified-main")
    status = tr("Entwicklung, nicht signaturgeprüft", "development, signature not verified")
    return _result(candidate, ready(candidate / "tree"), sources, "unverified-main", status)


def prepare(root: Path, channel: str, addons: tuple[str, ...], ready: Callable[[Path], Path]) -> tuple[Path, Path]:
    """Return code and its ready runtime; the caller holds an exclusive root lock.

    ``ready`` prepares the runtime outside the code tree and returns its venv path.
    It signals a transient runtime failure with ``CalledProcessError`` and an
    integrity failure with ``RuntimeError``.
    For ``unverified-main`` both the supplied root and the ready callback's
    runtime storage must belong to the same caller-owned temporary directory.
    """
    _require(channel in _CHANNELS, tr("Ungültiger Release-Kanal", "Invalid release channel"))
    _require(addons in ((), ("CoreDC",)), "Unterstützte Add-on-Auswahl: ohne Add-ons oder CoreDC")
    names = ("Allgm", *addons)
    try:
        root = root.expanduser()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _directory(root)
        if channel == "unverified-main":
            return _development(root, names, ready)
        selection = "allgm-core-dc" if addons else "allgm"
        channel_dir = root / "code" / channel
        slot = channel_dir / selection
        for directory in (channel_dir.parent, channel_dir, slot):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            _directory(directory)
        state = _state(channel_dir, channel)
        highwater = state["highwater"]
        identifier = state["active"].get(selection)
        active = slot / identifier if identifier is not None else None
        installed = _verify(active, names, channel) if active is not None else {}
        candidate, sources, payloads = active, {}, {}
        try:
            releases = {}
            for name in names:
                release = trust.latest(name, channel, _fetch)
                _check_highwater(channel, name, release, highwater)
                trust.verify(name, channel, release)
                releases[name] = release
            if releases != {name: source["release"] for name, source in installed.items()}:
                for name, release in releases.items():
                    commit = release["commit"]
                    source, payloads[name], raw = _archive(name, commit, signed=True)
                    source.update(
                        release=release, manifest=raw.decode("utf-8"), proof=binding.prove(_REPOS[name], commit, raw)
                    )
                    sources[name] = source
        except ConnectionError:
            if active is None:
                raise
            return _offline(
                active,
                installed,
                highwater,
                channel,
                ready,
                tr("offline geprüft", "verified offline"),
            )

        if sources:
            candidate = _save(slot, sources, payloads, names, channel)
        else:
            sources = installed
        try:
            runtime = ready(candidate / "tree")
        except subprocess.CalledProcessError:
            if active is None or candidate == active:
                raise
            _verify(candidate, names, channel)
            installed = _verify(active, names, channel)
            return _offline(
                active,
                installed,
                highwater,
                channel,
                ready,
                tr("geprüfter Stand nach Runtime-Fehler", "using verified code after a runtime failure"),
            )
        if candidate != active:
            _verify(candidate, names, channel)
            _activate(channel_dir, state, selection, candidate, sources)
            status = tr("aktiviert", "activated")
        else:
            status = tr("aktuell und geprüft", "up to date and verified")
        return _result(candidate, runtime, sources, channel, status)
    except (IntegrityError, binding.ManifestFetchUnavailable):
        raise
    except ConnectionError:
        raise RuntimeError(
            tr("Netzfehler ohne verfügbaren Offline-Stand", "Network failure with no offline cache")
        ) from None
    except (RuntimeError, ValueError, tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error, HTTPException):
        raise IntegrityError(
            tr(
                "Code- oder Release-Integrität konnte nicht bestätigt werden",
                "Code or release integrity could not be verified",
            )
        ) from None
    except (OSError, subprocess.CalledProcessError):
        raise RuntimeError(
            tr("Ansible-Code-Cache konnte nicht vorbereitet werden", "Could not prepare the Ansible code cache")
        ) from None
