import hashlib
import json
import os
import subprocess
from unittest.mock import Mock

import pytest

from otf import cache, trust

_COMMIT = "a" * 40
_STABLE = "v1.1.10"
_STAGING = "staging/v1.1.9-test.4"
_STAMP = "1700000000 +0545"
_API = "https://api.github.com/repos/v4z00/Ansible-Allgm/git"
_REFS = f"{_API}/matching-refs/tags/"
_METADATA = {
    "schema": "ansible-controller-release-v1",
    "module": "Allgm",
    "origin": "https://github.com/v4z00/ansible-allgm.git",
    "channel": "stable",
    "tag": _STABLE,
}


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    directory = tmp_path_factory.mktemp("ssh-release-keys")
    keys = {}
    for role in ("stable", "staging", "foreign"):
        key = directory / role
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        keys[role] = key
    return keys


@pytest.fixture
def policy(tmp_path, keys, monkeypatch):
    (tmp_path / "policy.json").write_bytes((trust._TRUST / "policy.json").read_bytes())
    signers = []
    for name in ("allgm", "coredc"):
        for channel in ("stable", "staging"):
            public = " ".join(keys[channel].with_suffix(".pub").read_text().split()[:2])
            signers.append(f'{name}-{channel} namespaces="git" {public}\n')
    (tmp_path / "allowed_signers").write_text("".join(signers))
    (tmp_path / "revoked").touch()
    monkeypatch.setattr(trust, "_TRUST", tmp_path)
    return tmp_path


def _oid(payload, signature):
    data = (payload + signature).encode()
    return hashlib.sha1(f"tag {len(data)}\0".encode() + data).hexdigest()


@pytest.fixture
def signed(keys, policy):
    def release(tag=_STABLE, key="stable", *, channel="stable", message=None, final_newline=True, namespace="git"):
        if message is None:
            message = json.dumps(_METADATA | {"channel": channel, "tag": tag}) + "\n"
        payload = f"object {_COMMIT}\ntype commit\ntag {tag}\ntagger Synthetic <tagger@example.invalid> {_STAMP}\n\n"
        payload += message
        signature = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "sign", "-n", namespace, "-f", keys[key]],
            input=payload.encode(),
            capture_output=True,
            check=True,
        ).stdout.decode()
        if not final_newline:
            signature = signature.rstrip("\n")
        fingerprint = subprocess.check_output(
            ["/usr/bin/ssh-keygen", "-lf", keys[key].with_suffix(".pub")], text=True
        ).split()[1]
        return {
            "tag": tag,
            "commit": _COMMIT,
            "fingerprint": fingerprint,
            "payload": payload,
            "signature": signature,
            "tag_oid": _oid(payload, signature),
        }

    return release


def _ref(tag, oid, kind="tag"):
    return {"ref": f"refs/tags/{tag}", "object": {"type": kind, "sha": oid}}


def _api_tag(release):
    return {
        "sha": release["tag_oid"],
        "tag": release["tag"],
        "object": {"type": "commit", "sha": release["commit"]},
        "verification": {"verified": False, "signature": release["signature"], "payload": release["payload"]},
    }


def _fetch(release, *, refs=None, response=None):
    if refs is None:
        refs = [_ref(release["tag"], release["tag_oid"])]
    if response is None:
        response = _api_tag(release)
    replies = {_REFS: refs, f"{_API}/tags/{release['tag_oid']}": response}

    def fetch(url, *, timeout, limit):
        body = json.dumps(replies[url]).encode()
        assert timeout == 4 and len(body) <= limit
        return body

    return Mock(side_effect=fetch)


def test_version_numeric_and_strict():
    assert trust.version("stable", "v1.1.10") == (1, 1, 10)
    assert trust.version("stable", "v1.1.9") < trust.version("stable", "v1.1.10")
    assert trust.version("staging", "staging/v1.1.9-test.9") < trust.version("staging", "staging/v1.1.9-test.10")
    for channel, tag in [
        ("stable", "v1.01.10"),
        ("stable", "v１.1.10"),
        ("stable", "v1.1.10\n"),
        ("stable", _STAGING),
        ("staging", _STABLE),
        ("staging", "staging/v1.1.9-test.0"),
        ("staging", "staging/v1.1.9-test.04"),
        ("bad", _STABLE),
    ]:
        with pytest.raises(RuntimeError):
            trust.version(channel, tag)


@pytest.mark.parametrize(
    ("channel", "selected", "older", "other_channel"),
    [
        ("stable", _STABLE, "v1.1.9", "staging/v99.0.0-test.1"),
        ("staging", "staging/v1.1.9-test.10", "staging/v1.1.9-test.9", "v99.0.0"),
    ],
)
def test_latest_then_offline_verification(signed, channel, selected, older, other_channel):
    release = signed(selected, channel, channel=channel)
    fetch = _fetch(
        release, refs=[_ref(selected, release["tag_oid"]), _ref(older, _COMMIT), _ref(other_channel, _COMMIT)]
    )
    result = trust.latest("Allgm", channel, fetch)
    assert result == release
    assert trust.verify("Allgm", channel, json.loads(json.dumps(result))) is None
    assert [call.args[0] for call in fetch.call_args_list] == [_REFS, f"{_API}/tags/{release['tag_oid']}"]


@pytest.mark.parametrize("final_newline", [True, False])
def test_oid_handles_api_without_final_newline(signed, final_newline):
    release = signed(final_newline=final_newline)
    response = _api_tag(release)
    response["verification"]["signature"] = release["signature"].rstrip("\n")
    assert trust.latest("Allgm", "stable", _fetch(release, response=response)) == release
    trust.verify("Allgm", "stable", release)


def test_github_message_armor_and_timezone_recovery(signed):
    release = signed()
    response = _api_tag(release) | {
        "verification": {"verified": False, "signature": None, "payload": None},
        "message": release["payload"].split("\n\n", 1)[1] + release["signature"].rstrip("\n"),
        "tagger": {"name": "Synthetic", "email": "tagger@example.invalid", "date": "2023-11-14T22:13:20Z"},
    }
    assert trust.latest("Allgm", "stable", _fetch(release, response=response)) == release


@pytest.mark.parametrize("kind", ["commit", "tag"])
def test_latest_fails_closed_instead_of_selecting_older(signed, kind):
    older = signed()
    newest = signed("v1.1.11")
    refs = [_ref(older["tag"], older["tag_oid"]), _ref(newest["tag"], newest["tag_oid"], kind)]
    response = _api_tag(newest)
    response["verification"]["signature"] = None
    fetch = _fetch(newest, refs=refs, response=response)
    with pytest.raises(RuntimeError, match="annotierter|SSH-Signatur"):
        trust.latest("Allgm", "stable", fetch)
    expected = [_REFS] if kind == "commit" else [_REFS, f"{_API}/tags/{newest['tag_oid']}"]
    assert [call.args[0] for call in fetch.call_args_list] == expected


@pytest.mark.parametrize(
    "field,value", [("tag", "v1.1.11"), ("sha", _COMMIT), ("object", {"type": "tag", "sha": _COMMIT})]
)
def test_api_tag_binding(signed, field, value):
    release = signed()
    fetch = _fetch(release, response=_api_tag(release) | {field: value})
    with pytest.raises(RuntimeError, match="Tag-Objekt"):
        trust.latest("Allgm", "stable", fetch)


def test_api_commit_must_match_signed_commit(signed):
    release = signed()
    response = _api_tag(release) | {"object": {"type": "commit", "sha": "b" * 40}}
    with pytest.raises(RuntimeError, match="Git-Header"):
        trust.latest("Allgm", "stable", _fetch(release, response=response))


def test_transport_exception_is_not_reclassified(policy):
    failure = cache._Unavailable("Netzfehler")
    with pytest.raises(cache._Unavailable) as error:
        trust.latest("Allgm", "stable", Mock(side_effect=failure))
    assert error.value is failure


@pytest.mark.parametrize("field,value", [("commit", "b" * 40), ("tag_oid", "b" * 40), ("fingerprint", "SHA256:fake")])
def test_offline_tampered_bindings(signed, field, value):
    with pytest.raises(RuntimeError, match="Git-Header|OID|Fingerprint"):
        trust.verify("Allgm", "stable", signed() | {field: value})


def test_offline_rejects_modified_signature_even_with_matching_oid(signed):
    release = signed()
    payload = release["payload"].replace("Synthetic", "Altered", 1)
    release.update(payload=payload, tag_oid=_oid(payload, release["signature"]))
    with pytest.raises(RuntimeError, match="SSH-Release-Signatur"):
        trust.verify("Allgm", "stable", release)


@pytest.mark.parametrize(
    "message",
    [
        json.dumps(_METADATA | {"origin": "https://github.com/example/ansible-allgm.git"}) + "\n",
        json.dumps(_METADATA | {"module": "CoreDC"}) + "\n",
        json.dumps(_METADATA | {"channel": "staging"}) + "\n",
        json.dumps(_METADATA | {"extra": True}) + "\n",
        json.dumps(_METADATA)[:-1] + ', "tag": "v1.1.10"}\n',
    ],
)
def test_signed_metadata_must_match_exactly(signed, message):
    with pytest.raises(RuntimeError, match="Metadaten|Doppelter"):
        trust.verify("Allgm", "stable", signed(message=message))


@pytest.mark.parametrize(("key", "namespace"), [("foreign", "git"), ("staging", "git"), ("stable", "file")])
def test_untrusted_signature(signed, key, namespace):
    with pytest.raises(RuntimeError, match="SSH-Release-Signatur"):
        trust.verify("Allgm", "stable", signed(key=key, namespace=namespace))


def test_revoked_after_caching(signed, keys, policy):
    release = signed()
    trust.verify("Allgm", "stable", release)
    (policy / "revoked").write_bytes(keys["stable"].with_suffix(".pub").read_bytes())
    with pytest.raises(RuntimeError, match="gesperrt"):
        trust.verify("Allgm", "stable", release)
    with pytest.raises(RuntimeError, match="gesperrt"):
        trust.latest("Allgm", "stable", _fetch(release))


def test_minimum_online_and_offline(signed):
    release = signed("v1.1.9")
    fetch = _fetch(release)
    with pytest.raises(RuntimeError, match="Mindeststand"):
        trust.latest("Allgm", "stable", fetch)
    assert fetch.call_count == 1
    with pytest.raises(RuntimeError, match="Mindeststand"):
        trust.verify("Allgm", "stable", release)


@pytest.mark.parametrize(
    ("section", "field", "value", "error"),
    [
        (None, "origin", "https://github.com/v4z00/windows-core-dc.git", "Herkunft"),
        ("stable", "principal", "coredc-stable", "Principal"),
        ("stable", "principal", "allgm-staging", "Principal"),
    ],
)
def test_policy_rejects_wrong_origin_or_principal(signed, policy, section, field, value, error):
    release = signed()
    path = policy / "policy.json"
    data = json.loads(path.read_bytes())
    module = data["modules"]["Allgm"]
    entry = module if section is None else module[section]
    entry[field] = value
    path.write_text(json.dumps(data))
    fetch = Mock()
    with pytest.raises(RuntimeError, match=error):
        trust.latest("Allgm", "stable", fetch)
    fetch.assert_not_called()
    with pytest.raises(RuntimeError, match=error):
        trust.verify("Allgm", "stable", release)


@pytest.mark.skipif(os.environ.get("OTF_LIVE_TRUST") != "1", reason="requires live public GitHub API access")
@pytest.mark.parametrize(
    ("name", "channel", "minimum"),
    [
        ("Allgm", "stable", _STABLE),
        ("Allgm", "staging", _STAGING),
        ("CoreDC", "stable", "v0.1.15"),
        ("CoreDC", "staging", "staging/v0.1.13-test.3"),
    ],
)
def test_live_release(name, channel, minimum):
    release = trust.latest(name, channel, cache._fetch)
    assert trust.version(channel, release["tag"]) >= trust.version(channel, minimum)
    trust.verify(name, channel, release)
