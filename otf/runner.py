"""Isolated subprocess execution and a fixed-format Ansible result."""

import os
import re
import signal
import stat
import subprocess
import sys
from contextlib import suppress
from pathlib import Path

from .i18n import tr

_RECAP = re.compile(
    r"(?P<host>otf_\d+)\s+:\s+ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)"
    r"\s+unreachable=(?P<unreachable>\d+)\s+failed=(?P<failed>\d+)"
    r"\s+skipped=(?P<skipped>\d+)\s+rescued=(?P<rescued>\d+)\s+ignored=(?P<ignored>\d+)\s*"
)
_RECAP_HEADER = re.compile(r"PLAY RECAP \*+\s*")


def _memory_backed(fd: int) -> bool:
    # Look up the opened directory's actual mount, including bind mounts.
    # A directory named /dev/shm need not be backed by memory.
    if sys.platform != "linux":
        return False
    try:
        fdinfo = Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii")
        mount_id = next(line.split()[1] for line in fdinfo.splitlines() if line.startswith("mnt_id:"))
        with Path("/proc/self/mountinfo").open("rb") as mounts:
            for entry in mounts:
                if entry.split(maxsplit=1)[0] == mount_id.encode("ascii"):
                    filesystem = entry.partition(b" - ")[2].split(maxsplit=1)[0]
                    return filesystem in {b"tmpfs", b"ramfs"}
    except (OSError, StopIteration, IndexError):
        pass
    return False


def _workspace_directory(path: Path, *, private: bool) -> bool | None:
    """Return whether a usable directory is in RAM, or None if it is unsafe."""
    if path.anchor != "/" or ".." in path.parts or path == Path("/") or len(os.fsencode(path)) > 64:
        return None
    uid = os.geteuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        fd = os.open("/", flags)
        try:
            for part in path.parts[1:]:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                info = os.fstat(fd)
                if info.st_uid not in {0, uid}:
                    return None
                # Only root-owned sticky directories may have untrusted writers.
                if info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
                    return None
            if private and (info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700):
                return None
            if not os.access(path, os.W_OK | os.X_OK):
                return None
            return _memory_backed(fd)
        finally:
            os.close(fd)
    except OSError:
        return None


def workspace_parent() -> tuple[Path, bool]:
    """Prefer a verified Linux memory mount; never follow directory symlinks."""
    linux = sys.platform == "linux"
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        path = Path(runtime)
        in_ram = _workspace_directory(path, private=True)
        if in_ram or (not linux and in_ram is False):
            return path, in_ram
    if linux:
        path = Path("/dev/shm")  # noqa: S108 - validate the parent and its mount before use.
        if _workspace_directory(path, private=False):
            return path, True
    elif sys.platform == "darwin" and (user_temp := os.environ.get("TMPDIR")):
        # Darwin normally publishes the private user directory via /var.
        # Check its physical pathname without traversing that system symlink.
        path = Path(f"/private{user_temp}" if user_temp.startswith("/var/folders/") else user_temp)
        if _workspace_directory(path, private=True) is not None:
            return path, False
    # Darwin's /tmp is a symlink; use the actual directory directly.
    path = Path("/private/tmp" if sys.platform == "darwin" else "/tmp")  # noqa: S108 - same parent validation.
    in_ram = _workspace_directory(path, private=False)
    if in_ram is None:
        raise OSError("No safe temporary directory is available")
    return path, in_ram


def environment(work: Path, code: Path, venv: Path) -> dict[str, str]:
    for name in ("home", "tmp", "cache", "config", "data", "ansible", "cp"):
        (work / name).mkdir(mode=0o700)
    config = work / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    return {
        "PATH": os.pathsep.join((str(venv / "bin"), "/usr/bin", "/bin", "/usr/sbin", "/sbin")),
        "LC_ALL": "C.UTF-8",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "HOME": str(work / "home"),
        "TMPDIR": str(work / "tmp"),
        "TEMP": str(work / "tmp"),
        "TMP": str(work / "tmp"),
        "XDG_CACHE_HOME": str(work / "cache"),
        "XDG_CONFIG_HOME": str(work / "config"),
        "XDG_DATA_HOME": str(work / "data"),
        "KRB5CCNAME": f"FILE:{work / 'krb5.ccache'}",
        "KRB5_CONFIG": str(work / "krb5.conf"),
        "ANSIBLE_CONFIG": str(config),
        "ANSIBLE_HOME": str(work / "ansible"),
        "ANSIBLE_COLLECTIONS_PATH": str(venv / "collections"),
        "ANSIBLE_ROLES_PATH": str(code / "roles"),
        "ANSIBLE_LOCAL_TEMP": str(work / "tmp"),
        "ANSIBLE_SSH_CONTROL_PATH_DIR": str(work / "cp"),
        "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_HOST_PATTERN_MISMATCH": "error",
        "ANSIBLE_INVENTORY_UNPARSED_FAILED": "True",
        "ANSIBLE_INVENTORY_ENABLED": "yaml",
        "ANSIBLE_STDOUT_CALLBACK": "default",
        "ANSIBLE_NOCOLOR": "True",
        "ANSIBLE_NO_LOG": "True",
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "NEEDRESTART_MODE": "l",
    }


def play(
    work: Path,
    env: dict[str, str],
    venv: Path,
    playbook: Path,
    targets: dict[str, str],
    *,
    check: bool,
    credentials: dict[str, str] | None = None,
) -> bool:
    command = [
        str(venv / "bin/ansible-playbook"),
        "-i",
        str(work / "inventory/hosts.yml"),
        "--limit",
        ",".join(targets),
    ]
    if check:
        command.extend(("--check", "--diff"))
    command.append(str(playbook))

    # Do not log raw output or spool it to storage, including on failure.
    recap = {}
    after_header = False
    with subprocess.Popen(  # noqa: S603 - verified venv entry point and playbook; no shell.
        command,
        cwd=work,
        env=env | (credentials or {}),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    ) as process:
        try:
            for line in process.stdout:
                if _RECAP_HEADER.fullmatch(line):
                    recap.clear()
                    after_header = True
                match = _RECAP.fullmatch(line) if after_header else None
                if match and match["host"] in targets:
                    recap[match["host"]] = {
                        key: int(value) for key, value in match.groupdict().items() if key != "host"
                    }
            status = process.wait()
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise

    success = status == 0
    for alias, host in targets.items():
        counts = recap.get(alias)
        if not counts:
            print(tr("  {host}: kein Prüfergebnis.", "  {host}: no result.", host=host))
            success = False
            continue
        print(
            tr(
                "  {host}: {ok} OK, {changed} geändert, {skipped} übersprungen, {failed} fehlgeschlagen, "
                "{unreachable} unerreichbar, {rescued} gerettet, {ignored} ignoriert.",
                "  {host}: {ok} OK, {changed} changed, {skipped} skipped, {failed} failed, "
                "{unreachable} unreachable, {rescued} rescued, {ignored} ignored.",
                host=host,
                **counts,
            )
        )
        if not counts["ok"] or any(counts[key] for key in ("failed", "unreachable", "rescued", "ignored")):
            success = False
    if not success:
        print(
            tr(
                "  Ansible-Lauf nicht vollständig erfolgreich (Exit {status}).",
                "  Ansible run did not fully succeed (exit {status}).",
                status=status,
            )
        )
    return success
