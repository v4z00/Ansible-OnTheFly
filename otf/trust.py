"""Resolve and authenticate signed release tags with the bundled trust policy."""

import hashlib
import json
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

_TRUST = Path(__file__).resolve().parents[1] / "trust"
_REPOS = {"Allgm": "Ansible-Allgm", "CoreDC": "Windows-Core-DC"}
_REF_PREFIX = "refs/tags/"
_NUMBER = r"(0|[1-9][0-9]*)"
_SEMVER = r"\.".join([_NUMBER] * 3)
_TAGS = {
    "stable": re.compile("v" + _SEMVER),
    "staging": re.compile("staging/v" + _SEMVER + r"-test\.([1-9][0-9]*)"),
}
_OID = re.compile(r"[0-9a-f]{40}")
_TAGGER_ID = r"[^<>\r\n\x00]+ <[^<>\r\n\x00]*>"
_TAGGER = re.compile(r"tagger " + _TAGGER_ID + r" -?[0-9]+ [+-][0-9]{4}")
_ARMOR = re.compile(r"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END SSH SIGNATURE-----\n?\Z")
_FINGERPRINT = re.compile(rb" (SHA256:[A-Za-z0-9+/]{43})\r?$", re.M)
_RELEASE_FIELDS = {"tag", "commit", "fingerprint", "tag_oid", "payload", "signature"}
_TAG_LIMIT = 16 * 1024
_API_LIMIT = 128 * 1024
_REF_LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True)
class _Rule:
    origin: str
    principal: str
    minimum: tuple[int, ...]


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value)


def _tag_match(channel, tag):
    return isinstance(tag, str) and len(tag) < 70 and _TAGS[channel].fullmatch(tag)


def version(channel: str, tag: str) -> tuple[int, ...]:
    """Return the numeric ordering key for a canonical tag in this channel."""
    _require(channel in _TAGS, "Unbekannter Release-Kanal")
    match = _tag_match(channel, tag)
    if not match:
        raise RuntimeError("Ungültiger Release-Tag für den Kanal")
    return tuple(map(int, match.groups()))


def _json(data):
    def unique(pairs):
        result = dict(pairs)
        _require(len(result) == len(pairs), "Doppelter JSON-Schlüssel in Release-Daten")
        return result

    try:
        return json.loads(data, object_pairs_hook=unique)
    except (ValueError, RecursionError) as error:
        raise RuntimeError("Ungültiges JSON in Release-Daten") from error


def _rule(name, channel):
    _require(name in _REPOS and channel in _TAGS, "Unbekanntes Release-Modul oder unbekannter Kanal")
    try:
        policy = _json((_TRUST / "policy.json").read_bytes())
        _require(type(policy["schema"]) is int and policy["schema"] == 1, "Ungültiges Release-Trust-Schema")
        module = policy["modules"][name]
        origin = module["origin"]
        principal = module[channel]["principal"]
        _require(
            origin == f"https://github.com/v4z00/{_REPOS[name].lower()}.git",
            "Ungültige Herkunft in der lokalen Release-Trust-Policy",
        )
        _require(
            principal == f"{name.lower()}-{channel}",
            "Ungültiger Principal in der lokalen Release-Trust-Policy",
        )
        return _Rule(origin, principal, version(channel, module[channel]["minimum"]))
    except (OSError, KeyError, TypeError) as error:
        raise RuntimeError("Ungültige lokale Release-Trust-Policy") from error


def _payload_bytes(payload):
    _require(isinstance(payload, str) and len(payload) <= _TAG_LIMIT, "Ungültiger Release-Tag-Inhalt")
    try:
        return payload.encode("utf-8")
    except UnicodeError as error:
        raise RuntimeError("Ungültiges UTF-8 im Release-Tag") from error


def _tag_oid(payload, armor):
    body = payload + armor
    header = f"tag {len(body)}\0".encode("ascii")
    return hashlib.sha1(header + body).hexdigest()  # noqa: S324 - Git object ID; SSH authenticates the payload.


def _extract_tag(response, tag, tag_oid):
    try:
        commit = response["object"]["sha"]
        _require(
            response["sha"] == tag_oid
            and response["tag"] == tag
            and response["object"]["type"] == "commit"
            and _matches(_OID, commit),
            "GitHub-Tag-Objekt stimmt nicht mit der Release-Referenz überein",
        )
        verification = response["verification"]
        payload = verification["payload"]
        signature = verification["signature"]
        if payload is None and signature is None:
            # GitHub sometimes returns the armor in the message instead of verification.
            message = response["message"]
            _payload_bytes(message)
            armor = _ARMOR.search(message)
            _require(armor, "Keine SSH-Signatur im Release-Tag")
            return _recover_tag(response["tagger"], tag, commit, message[: armor.start()], armor[0], tag_oid)
    except (KeyError, TypeError) as error:
        raise RuntimeError("Ungültiges GitHub-Tag-Objekt") from error

    return payload, _match_armor(_payload_bytes(payload), signature, tag_oid), commit


def _match_armor(payload, signature, tag_oid):
    _require(
        isinstance(signature, str) and len(payload) + len(signature) <= _TAG_LIMIT and _ARMOR.fullmatch(signature),
        "Keine gültige SSH-Signatur im Release-Tag",
    )
    # GitHub can omit the last line break. Preserve the bytes selected by the Git object ID.
    candidates = (signature,) if signature.endswith("\n") else (signature, signature + "\n")
    for candidate in candidates:
        if len(payload) + len(candidate) <= _TAG_LIMIT and _tag_oid(payload, candidate.encode("ascii")) == tag_oid:
            return candidate
    raise RuntimeError("OID des signierten Release-Tags stimmt nicht überein")


def _recover_tag(tagger, tag, commit, message, signature, tag_oid):
    # GitHub's timestamp omits the Git timezone. Accept only the exact bytes matching the ref.
    try:
        identity = f"{tagger['name']} <{tagger['email']}>"
        _require(re.fullmatch(_TAGGER_ID, identity), "Ungültige Git-Tagger-Identität")
        date = datetime.fromisoformat(tagger["date"])
        _require(date.utcoffset() is not None and date.microsecond == 0, "Ungültiges Git-Tagger-Datum")
        epoch = int(date.timestamp())
    except (TypeError, ValueError, OverflowError, OSError) as error:
        raise RuntimeError("Ungültige Git-Tagger-Daten") from error
    header = _payload_bytes(f"object {commit}\ntype commit\ntag {tag}\ntagger {identity} {epoch} ")
    if not message.endswith("\n"):
        message += "\n"
    body = _payload_bytes("\n\n" + message)
    signatures = (signature,) if signature.endswith("\n") else (signature, signature + "\n")
    for candidate in signatures:
        armor = candidate.encode("ascii")
        if len(header) + 5 + len(body) + len(armor) > _TAG_LIMIT:
            continue
        for offset in range(24 * 60):
            digits = f"{offset // 60:02d}{offset % 60:02d}".encode("ascii")
            for sign in (b"+", b"-"):
                payload = header + sign + digits + body
                if _tag_oid(payload, armor) == tag_oid:
                    return payload.decode("utf-8"), candidate, commit
    raise RuntimeError("OID des rekonstruierten Release-Tags stimmt nicht überein")


def _verify_signature(principal, payload, signature):
    try:
        with tempfile.TemporaryDirectory(prefix="otf-release-") as directory:
            path = Path(directory) / "tag.sig"
            # The verifier accepts ASCII armor with a final newline, even if the Git object lacked it.
            path.write_bytes(signature.rstrip("\n").encode("ascii") + b"\n")
            command = [
                "/usr/bin/ssh-keygen",
                "-Y",
                "verify",
                "-n",
                "git",
                "-I",
                principal,
                "-f",
                str(_TRUST / "allowed_signers"),
                "-s",
                str(path),
            ]
            revoked = _TRUST / "revoked"
            if revoked.stat().st_size:
                command += ["-r", str(revoked)]
            result = subprocess.run(  # noqa: S603 - Fixed OpenSSH executable and separate arguments.
                command, input=payload, capture_output=True, timeout=4, check=False, env={"LC_ALL": "C"}
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("SSH-Release-Signatur konnte nicht geprüft werden") from error
    fingerprint = _FINGERPRINT.search(result.stdout)
    if result.returncode or fingerprint is None:
        raise RuntimeError("SSH-Release-Signatur ungültig, gesperrt oder für dieses Modul und diesen Kanal unvertraut")
    return fingerprint[1].decode("ascii")


def _validate(name, channel, release, rule):
    tag, commit = release["tag"], release["commit"]
    _require(version(channel, tag) >= rule.minimum, "Release liegt unter dem lokalen Mindeststand")
    tag_oid, payload, signature = release["tag_oid"], release["payload"], release["signature"]
    _require(_matches(_OID, tag_oid) and _matches(_OID, commit), "Ungültige Release- oder Commit-OID")
    data = _payload_bytes(payload)
    _require(
        isinstance(signature, str) and len(data) + len(signature) <= _TAG_LIMIT and _ARMOR.fullmatch(signature),
        "Keine gültige SSH-Signatur im Release-Tag",
    )
    _require(
        _tag_oid(data, signature.encode("ascii")) == tag_oid, "OID des signierten Release-Tags stimmt nicht überein"
    )
    header, separator, message = payload.partition("\n\n")
    fields = header.split("\n")
    _require(
        separator
        and len(fields) == 4
        and fields[:3] == [f"object {commit}", "type commit", f"tag {tag}"]
        and _TAGGER.fullmatch(fields[3])
        and message.endswith("\n"),
        "Signierte Git-Header oder Release-Nachricht stimmen nicht überein",
    )
    expected = {
        "schema": "ansible-controller-release-v1",
        "module": name,
        "origin": rule.origin,
        "channel": channel,
        "tag": tag,
    }
    _require(_json(message) == expected, "Signierte Release-Metadaten stimmen nicht überein")
    return _verify_signature(rule.principal, data, signature)


def latest(name: str, channel: str, fetch: Callable[..., bytes]) -> dict:
    """Authenticate the newest tag; transport errors propagate to the cache caller."""
    rule = _rule(name, channel)
    api = f"https://api.github.com/repos/v4z00/{_REPOS[name]}/git"
    refs = _json(fetch(f"{api}/matching-refs/tags/", timeout=4, limit=_REF_LIMIT))
    _require(isinstance(refs, list), "Ungültige Release-Referenzen von GitHub")
    candidates = {}
    for entry in refs:
        ref = entry.get("ref") if isinstance(entry, dict) else None
        _require(isinstance(ref, str) and ref.startswith(_REF_PREFIX), "Ungültige Release-Referenz von GitHub")
        tag = ref.removeprefix(_REF_PREFIX)
        if _tag_match(channel, tag):
            _require(tag not in candidates, "Doppelte Release-Referenz von GitHub")
            candidates[tag] = entry.get("object")
    _require(candidates, "Keine Release-Tags für den Kanal")
    tag = max(candidates, key=lambda tag: version(channel, tag))
    _require(version(channel, tag) >= rule.minimum, "Release liegt unter dem lokalen Mindeststand")
    ref = candidates[tag]
    _require(
        isinstance(ref, dict) and ref.get("type") == "tag" and _matches(_OID, ref.get("sha")),
        "Der neueste Release-Tag ist kein annotierter Git-Tag",
    )
    tag_oid = ref["sha"]
    response = _json(fetch(f"{api}/tags/{tag_oid}", timeout=4, limit=_API_LIMIT))
    payload, signature, commit = _extract_tag(response, tag, tag_oid)
    release = {"tag": tag, "commit": commit, "tag_oid": tag_oid, "payload": payload, "signature": signature}
    release["fingerprint"] = _validate(name, channel, release, rule)
    return release


def verify(name: str, channel: str, release: dict) -> None:
    """Authenticate a cached release with current local trust, without network access."""
    _require(isinstance(release, dict) and release.keys() == _RELEASE_FIELDS, "Ungültiger Release-Nachweis im Cache")
    fingerprint = _validate(name, channel, release, _rule(name, channel))
    _require(release["fingerprint"] == fingerprint, "SSH-Fingerprint des Release-Tags stimmt nicht überein")
