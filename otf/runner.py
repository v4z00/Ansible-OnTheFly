"""Isolated subprocess execution and a fixed-format Ansible result."""

import os
import re
import signal
import subprocess
import tempfile
from pathlib import Path

from .i18n import tr

_RECAP = re.compile(
    r"(?P<host>otf_\d+)\s+:\s+ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)"
    r"\s+unreachable=(?P<unreachable>\d+)\s+failed=(?P<failed>\d+)"
    r"\s+skipped=(?P<skipped>\d+)\s+rescued=(?P<rescued>\d+)\s+ignored=(?P<ignored>\d+)\s*"
)


def environment(work: Path, code: Path, venv: Path) -> dict[str, str]:
    for name in ("home", "tmp", "cache", "config", "data", "ansible", "cp"):
        (work / name).mkdir(mode=0o700)
    config = work / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    return {
        "PATH": os.pathsep.join((str(venv / "bin"), "/usr/bin", "/bin", "/usr/sbin", "/sbin")),
        "LC_ALL": "C.UTF-8", "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
        "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"),
        "TEMP": str(work / "tmp"), "TMP": str(work / "tmp"),
        "XDG_CACHE_HOME": str(work / "cache"), "XDG_CONFIG_HOME": str(work / "config"),
        "XDG_DATA_HOME": str(work / "data"),
        "KRB5CCNAME": f"FILE:{work / 'krb5.ccache'}",
        "KRB5_CONFIG": str(work / "krb5.conf"),
        "ANSIBLE_CONFIG": str(config), "ANSIBLE_HOME": str(work / "ansible"),
        "ANSIBLE_COLLECTIONS_PATH": str(venv / "collections"),
        "ANSIBLE_ROLES_PATH": str(code / "roles"),
        "ANSIBLE_LOCAL_TEMP": str(work / "tmp"),
        "ANSIBLE_SSH_CONTROL_PATH_DIR": str(work / "cp"),
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_HOST_PATTERN_MISMATCH": "error",
        "ANSIBLE_INVENTORY_UNPARSED_FAILED": "True",
        "ANSIBLE_INVENTORY_ENABLED": "yaml",
        "ANSIBLE_STDOUT_CALLBACK": "default",
        "ANSIBLE_NOCOLOR": "True", "ANSIBLE_NO_LOG": "True",
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "NEEDRESTART_MODE": "l",
    }


def play(
    work: Path, env: dict[str, str], venv: Path, playbook: Path,
    targets: dict[str, str], *, check: bool,
) -> bool:
    command = [
        str(venv / "bin/ansible-playbook"),
        "-i", str(work / "inventory/hosts.yml"),
        "--limit", ",".join(targets),
    ]
    if check:
        command.extend(("--check", "--diff"))
    command.append(str(playbook))

    # Never render arbitrary task results, stderr or a diff to the terminal.
    # The unlinked capture is private and is also discarded on interruption.
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace", dir=work) as output:
        with subprocess.Popen(
            command, cwd=work, env=env, stdin=subprocess.DEVNULL,
            stdout=output, stderr=output, start_new_session=True,
        ) as process:
            try:
                status = process.wait()
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
        output.seek(0)
        recap = {}
        after_header = False
        for line in output:
            if line.startswith("PLAY RECAP "):
                recap.clear()
                after_header = True
            match = _RECAP.fullmatch(line)
            if after_header and match and match["host"] in targets:
                recap[match["host"]] = {key: int(value) for key, value in match.groupdict().items()
                                        if key != "host"}

    success = status == 0
    for alias, host in targets.items():
        counts = recap.get(alias)
        if not counts:
            print(tr("  {host}: kein Prüfergebnis.", "  {host}: no result.", host=host))
            success = False
            continue
        print(tr("  {host}: {ok} OK, {changed} geändert, {skipped} übersprungen, {failed} fehlgeschlagen, "
                 "{unreachable} unerreichbar, {rescued} gerettet, {ignored} ignoriert.",
                 "  {host}: {ok} OK, {changed} changed, {skipped} skipped, {failed} failed, "
                 "{unreachable} unreachable, {rescued} rescued, {ignored} ignored.",
                 host=host, **counts))
        if not counts["ok"] or any(counts[key] for key in ("failed", "unreachable", "rescued", "ignored")):
            success = False
    if not success:
        print(tr("  Ansible-Lauf nicht vollständig erfolgreich (Exit {status}).",
                 "  Ansible run did not fully succeed (exit {status}).", status=status))
    return success
