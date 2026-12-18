import argparse
import json
import os
import signal
import sys
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest

from otf import runner, wizard
from otf.i18n import language, set_language


@pytest.fixture
def tree(tmp_path):
    code = tmp_path / "verified"
    venv = tmp_path / "venv"
    paths = (
        wizard._REFERENCE, wizard._CATALOG, wizard._CORE,
        "playbooks/base.yml", "playbooks/lynis.yml", "playbooks/windows/base.yml",
        "templates/windows/access.yml.example",
    )
    for relative in paths:
        path = code / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    (code / wizard._CATALOG).write_text(json.dumps({
        "fields": {"base_packages": {"default": ["htop", "sudo"]}},
    }))
    venv.mkdir()
    return code, venv


@pytest.fixture(autouse=True)
def private_umask():
    original = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(original)


@pytest.fixture(autouse=True)
def reset_language():
    original = language()
    set_language("de")
    try:
        yield
    finally:
        set_language(original)


def parse(*argv, addons=(), kerberos=False):
    parser = argparse.ArgumentParser()
    wizard.arguments(parser)
    parser.set_defaults(addon=list(addons), kerberos=kerberos)
    return parser.parse_args(argv)


def answer(monkeypatch, *replies):
    values = iter(replies)
    monkeypatch.setattr("builtins.input", lambda prompt: next(values))
    return values


def pretend_local_root(monkeypatch):
    monkeypatch.setattr(wizard.platform, "system", lambda: "Linux")
    monkeypatch.setattr(wizard.os, "geteuid", lambda: 0)


@pytest.mark.parametrize(("lang", "local_host", "preview"), [
    ("de", "dieses System", "Vorschau: Basispakete, MOTD, Audit / Accounting"),
    ("en", "this system", "Preview: Base packages, MOTD, Audit / accounting"),
])
def test_local_preview_separates_inventory_and_cleans_up(tree, monkeypatch, capsys, lang, local_host, preview):
    set_language(lang)
    pretend_local_root(monkeypatch)
    answer(monkeypatch, "lxc", "1 4 7", "sudo", "Nord Werk", "IT-Administration", "René")
    monkeypatch.setattr(wizard, "getpass", Mock(side_effect=AssertionError))
    invoked = []

    def play(work, env, venv, path, targets, *, check):
        invoked.append(work)
        assert check and path.name == "base.yml"
        assert targets == {"otf_1": local_host}
        inventory = json.loads((work / "inventory/hosts.yml").read_text())
        group = inventory["all"]["children"]["all_linux_systems"]
        assert inventory["all"]["children"]["opnsense_firewall"]["hosts"] == {}
        assert group["vars"]["ansible_connection"] == "local"
        assert group["vars"]["ansible_become"] is False
        assert group["hosts"] == {"otf_1": {}}
        assert env["ANSIBLE_REMOTE_TEMP"] == str(work / "tmp")
        files = work / "inventory/group_vars/all"
        settings = json.loads((files / "settings.yml").read_text())
        assert settings["proxmox_type"] == "lxc"
        assert settings["base_packages"] == ["sudo"]
        assert settings["controller_lang"] == lang
        assert settings["site_name"] == "Nord Werk"
        assert settings["site_managed_by"] == "IT-Administration"
        assert settings["motd_hap"] == "René"
        assert settings["features"]["accounting"]
        assert not settings["features"]["ssh_hardening"]
        assert (files / "secrets.yml").read_text() == "{}\n"
        assert work.stat().st_mode & 0o777 == 0o700
        assert (files / "secrets.yml").stat().st_mode & 0o777 == 0o600
        assert Path(env["ANSIBLE_CONFIG"]).read_text() == "[defaults]\n"
        return True

    monkeypatch.setattr(runner, "play", play)
    assert wizard.run(parse("--local", "--check"), *tree) == 0
    assert len(invoked) == 1 and not invoked[0].exists()
    output = capsys.readouterr().out
    assert "TANSS" in output and preview in output


@pytest.mark.parametrize("kerberos", [False, True])
@pytest.mark.parametrize(("lang", "yes", "no", "preview"), [
    ("de", "ja", "nein", "Vorschau: Windows-Basis"),
    ("en", "y", "n", "Preview: Windows baseline"),
])
def test_windows_uses_verified_resolver_and_isolated_credentials(
    tree, tmp_path, monkeypatch, capsys, kerberos, lang, yes, no, preview,
):
    set_language(lang)
    code, _ = tree
    resolver = code / "templates/windows/access.yml.example"
    resolver.write_text("# released Windows resolver\n")
    ca = tmp_path / "ca.pem"
    ca.write_text("test CA")
    krb = tmp_path / "krb5.conf"
    krb.write_text("[libdefaults]\n")
    replies = ["windows", str(ca)]
    if kerberos:
        replies.append(str(krb))
    answer(monkeypatch, *replies, "", "", no, no, yes)
    password = 'TestSecret"{{ literal }}'
    password_prompt = Mock(return_value=password)
    monkeypatch.setattr(wizard, "getpass", password_prompt)
    monkeypatch.setattr(wizard.shutil, "which", lambda *args, **kwargs: "/usr/bin/kinit")
    monkeypatch.setenv("KRB5CCNAME", "FILE:/external.ccache")
    monkeypatch.setenv("ANSIBLE_HOST_KEY_CHECKING", "False")
    monkeypatch.setenv("ANSIBLE_LOG_PATH", "/external.log")
    jobs = []

    def play(work, env, venv, path, targets, *, check):
        jobs.append((work, path.name))
        assert check and targets == {"otf_1": "dc.example.invalid"}
        inventory = json.loads((work / "inventory/hosts.yml").read_text())["all"]["children"]
        assert inventory["windows_domain_controllers"]["hosts"] == {"otf_1": {}}
        assert (work / "inventory/group_vars/all_windows_systems.yml").read_bytes() == resolver.read_bytes()
        group = work / "inventory/group_vars/all"
        settings = json.loads((group / "settings.yml").read_text())
        assert settings["controller_lang"] == lang
        assert settings["features"]["kerberos"] is kerberos
        assert settings["windows_connection"]["certificate_validation"] == "validate"
        assert settings["windows_connection"]["transport"] == ("kerberos" if kerberos else "ntlm")
        assert Path(settings["windows_connection"]["ca_trust_path"]).read_bytes() == ca.read_bytes()
        assert not settings["windows_base_script_library"]
        assert not settings["core_dc_integration"]
        assert not settings["core_dc_health_schedule_enabled"]
        assert password not in (group / "settings.yml").read_text()
        assert f"password: !unsafe {json.dumps(password)}" in (group / "secrets.yml").read_text()
        assert env["KRB5CCNAME"] == f"FILE:{work / 'krb5.ccache'}"
        assert env["ANSIBLE_HOST_KEY_CHECKING"] == "True"
        assert "ANSIBLE_LOG_PATH" not in env and "ANSIBLE_REMOTE_TEMP" not in env
        if kerberos:
            assert Path(env["KRB5_CONFIG"]).read_bytes() == krb.read_bytes()
            assert "KRB5_CONFIG" in inventory["all_windows_systems"]["vars"]["ansible_winrm_kinit_env_vars"]
        return True

    monkeypatch.setattr(runner, "play", play)
    args = parse("--hosts", "dc.example.invalid", "--port", "5986", "--user", "user@EXAMPLE.INVALID",
                 "--check", addons=["CoreDC"], kerberos=kerberos)
    assert wizard.run(args, *tree) == 0
    assert [name for _, name in jobs] == ["base.yml", "deploy.yml"]
    assert not jobs[0][0].exists()
    output = capsys.readouterr().out
    assert "TestSecret" not in output and preview in output
    password_prompt.assert_called_once_with("WinRM password: " if lang == "en" else "WinRM-Kennwort: ")


@pytest.mark.parametrize(("lang", "note"), [
    ("de", "Nur Ansible-Vorschau"),
    ("en", "Ansible preview only"),
])
def test_wizard_cli_help_uses_selected_language(lang, note):
    set_language(lang)
    parser = argparse.ArgumentParser(add_help=False)
    wizard.arguments(parser)
    assert note in parser.format_help()


@pytest.mark.parametrize(("lang", "replies", "yes_no"), [
    ("de", ("ja", "j", "nein", "n", "yes", ""), "ja/nein"),
    ("en", ("yes", "y", "no", "n", "ja", ""), "yes/no"),
])
def test_confirmation_uses_language_specific_answers(monkeypatch, lang, replies, yes_no):
    set_language(lang)
    pending = iter(replies)

    def respond(prompt):
        assert f"({yes_no})" in prompt
        return next(pending)

    monkeypatch.setattr("builtins.input", respond)
    assert [wizard._confirm("Confirm") for _ in range(4)] == [True, True, False, False]
    with pytest.raises(wizard.InvalidInput, match="Enter yes or no" if lang == "en" else "Bitte ja oder nein"):
        wizard._confirm("Confirm")
    assert wizard._confirm("Confirm", default=True)

def test_core_dc_requires_explicit_pilot_confirmation(tree, monkeypatch, capsys):
    answer(monkeypatch, "windows", "", "", "", "nein", "nein", "")
    play = Mock()
    monkeypatch.setattr(runner, "play", play)
    monkeypatch.setattr(wizard, "getpass", Mock(side_effect=AssertionError))
    args = parse("--hosts", "dc.example.invalid", "--port", "5986", "--user", "user", addons=["CoreDC"])
    assert wizard.run(args, *tree) == 0
    play.assert_not_called()
    assert "Abbruch vor der CoreDC-Vorschau" in capsys.readouterr().out


@pytest.mark.parametrize(("success", "confirmation", "expected"), [
    (False, None, [True]),
    (True, "no", [True]),
    (True, "yes", [True]),
    (True, "APPLY", [True, False]),
])
def test_preview_is_required_before_application(tree, monkeypatch, success, confirmation, expected):
    set_language("en")
    pretend_local_root(monkeypatch)
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    prompt = ["vm", "1", ""]
    if confirmation is not None:
        prompt.append(confirmation)
    answer(monkeypatch, *prompt)
    called = []

    def play(work, env, venv, path, targets, *, check):
        called.append((work, check))
        return success

    monkeypatch.setattr(runner, "play", play)
    assert wizard.run(parse("--local"), *tree) == (0 if success else 1)
    assert [check for _, check in called] == expected
    assert all(not work.exists() for work, _ in called)


def test_interruption_unwinds_workspace(tree, monkeypatch):
    pretend_local_root(monkeypatch)
    answer(monkeypatch, "vm", "1", "")
    parents = []

    class Interrupted(BaseException):
        pass

    def play(work, *args, **kwargs):
        parents.append(work)
        raise Interrupted

    monkeypatch.setattr(runner, "play", play)
    with pytest.raises(Interrupted):
        wizard.run(parse("--local", "--check"), *tree)
    assert not parents[0].exists()


def test_remote_ssh_pins_keys_and_disallows_password_hardening(tree, tmp_path, monkeypatch):
    trust = tmp_path / "verified_hosts"
    trust.write_text("test public host-key pin\n")
    secret = "local-tty-password"
    monkeypatch.setattr(wizard, "getpass", lambda prompt: secret)
    answer(monkeypatch, "linux", "vm", "ja", str(trust), "9")
    called = []

    def play(work, env, venv, path, targets, *, check):
        called.append(work)
        assert path.name == "lynis.yml" and check
        assert targets == {"otf_1": "192.0.2.20"}
        assert (work / "known_hosts").read_bytes() == trust.read_bytes()
        assert "StrictHostKeyChecking yes" in (work / "ssh.conf").read_text()
        assert "IdentityAgent none" in (work / "ssh.conf").read_text()
        settings = json.loads((work / "inventory/group_vars/all/settings.yml").read_text())
        assert not settings["features"]["ssh_hardening"]
        assert "SSH_AUTH_SOCK" not in env
        assert secret not in env.values()
        return True

    monkeypatch.setattr(runner, "play", play)
    assert wizard.run(parse("--hosts", "192.0.2.20", "--port", "22", "--user", "root", "--check"), *tree) == 0
    assert not called[0].exists()


@pytest.mark.parametrize("choose_key", [False, True])
def test_remote_ssh_offers_agent_or_key_path(tree, tmp_path, monkeypatch, choose_key):
    trust = tmp_path / "verified_hosts"
    trust.touch()
    key = tmp_path / "selected_key"
    key.touch()
    agent = str(tmp_path / "agent.sock")
    monkeypatch.setenv("SSH_AUTH_SOCK", agent)
    monkeypatch.setattr(Path, "is_socket", lambda path: str(path) == agent)
    answer(monkeypatch, "linux", "vm", "nein", str(key) if choose_key else "", str(trust), "9")
    monkeypatch.setattr(wizard, "getpass", Mock(side_effect=AssertionError))
    calls = []

    def play(work, env, venv, path, targets, *, check):
        calls.append(work)
        inventory = json.loads((work / "inventory/hosts.yml").read_text())
        settings = inventory["all"]["children"]["all_linux_systems"]["vars"]
        if choose_key:
            assert settings["ansible_ssh_private_key_file"] == str(key.resolve())
            assert "SSH_AUTH_SOCK" not in env
        else:
            assert "ansible_ssh_private_key_file" not in settings
            assert env["SSH_AUTH_SOCK"] == agent
        return True

    monkeypatch.setattr(runner, "play", play)
    assert wizard.run(parse("--hosts", "192.0.2.20", "--port", "22", "--user", "root", "--check"), *tree) == 0
    assert len(calls) == 1 and not calls[0].exists()


@pytest.mark.parametrize(("lang", "error"), [
    ("de", "Ungültige Adresse"),
    ("en", "Invalid address"),
])
def test_target_pattern_cannot_be_passed_to_ansible(tree, monkeypatch, capsys, lang, error):
    set_language(lang)
    answer(monkeypatch, "linux")
    play = Mock()
    monkeypatch.setattr(runner, "play", play)
    assert wizard.run(parse("--hosts", "ops:all"), *tree) == 2
    play.assert_not_called()
    assert error in capsys.readouterr().err


@pytest.mark.parametrize(("output", "result"), [
    ("otf_1 : ok=2 changed=1 unreachable=0 failed=0 skipped=3 rescued=0 ignored=0", True),
    ("otf_1 : ok=0 changed=0 unreachable=0 failed=0 skipped=3 rescued=0 ignored=0", False),
    ("otf_1 : ok=2 changed=1 unreachable=0 failed=0 skipped=3 rescued=1 ignored=0", False),
    ("otf_2 : ok=2 changed=1 unreachable=0 failed=0 skipped=3 rescued=0 ignored=0", False),
])
@pytest.mark.parametrize(("lang", "changed", "missing", "failure"), [
    ("de", "geändert", "kein Prüfergebnis", "nicht vollständig erfolgreich"),
    ("en", "changed", "no result", "did not fully succeed"),
])
def test_runner_only_displays_expected_recap(tree, tmp_path, capsys, output, result, lang, changed, missing, failure):
    set_language(lang)
    code, venv = tree
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    env = runner.environment(work, code, venv)
    binary = venv / "bin/ansible-playbook"
    binary.parent.mkdir()
    binary.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "assert sys.argv[sys.argv.index('--limit') + 1] == 'otf_1'\n"
        "assert '--check' in sys.argv and '--diff' in sys.argv\n"
        "print('private-content', file=sys.stderr)\n"
        "print('PLAY RECAP ' + '*' * 50)\n"
        f"print({output!r})\n"
    )
    binary.chmod(0o700)
    assert runner.play(work, env, venv, code / "playbooks/base.yml",
                       {"otf_1": "test.example.invalid"}, check=True) is result
    captured = capsys.readouterr()
    assert "private-content" not in (captured.out + captured.err)
    assert "test.example.invalid" in captured.out
    assert (changed if output.startswith("otf_1") else missing) in captured.out
    assert (failure in captured.out) is not result


@pytest.mark.parametrize(("lang", "summary", "missing"), [
    ("de", "Lynis-Index 72/100; Warnungen: 1.", "kein gültiger neuer Lynis-Bericht."),
    ("en", "Lynis index 72/100; warnings: 1.", "no valid new Lynis report."),
])
def test_lynis_summary_is_localized_without_report_contents(tmp_path, capsys, lang, summary, missing):
    set_language(lang)
    report = tmp_path / "reports" / "lynis" / "otf_1" / "report.dat"
    report.parent.mkdir(parents=True)
    report.write_text("hardening_index=72\nwarning[]=private-warning\n")
    assert not wizard._show_lynis(tmp_path, {"otf_1": "host-a", "otf_2": "host-b"})
    output = capsys.readouterr().out
    assert f"host-a: {summary}" in output
    assert f"host-b: {missing}" in output
    assert "private-warning" not in output


def test_runner_kills_process_group_on_interruption(tree, tmp_path, monkeypatch):
    code, venv = tree
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    env = runner.environment(work, code, venv)
    process = Mock(pid=1234)
    process.wait.side_effect = KeyboardInterrupt
    popen = MagicMock()
    popen.return_value.__enter__.return_value = process
    kill = Mock()
    monkeypatch.setattr(runner.subprocess, "Popen", popen)
    monkeypatch.setattr(runner.os, "killpg", kill)
    with pytest.raises(KeyboardInterrupt):
        runner.play(work, env, venv, code / "playbooks/base.yml", {"otf_1": "test"}, check=True)
    kill.assert_called_once_with(1234, signal.SIGKILL)
