"""Build a private Ansible runtime from the verified controller source."""

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import sysconfig
from contextlib import suppress
from pathlib import Path

from . import IntegrityError
from .i18n import tr

CONTROLLER_LOCK = "requirements-controller.txt"
COLLECTIONS_REQUIREMENTS = "requirements-extra.yml"
COLLECTIONS_LOCK = "collections.lock.json"
KERBEROS_BUILD_LOCK = "templates/windows/requirements-kerberos-build.txt"
KERBEROS_LOCK = "templates/windows/requirements-kerberos.txt"
ANSIBLE_CONFIG = "ansible.cfg"


def _runtime_id(code, kerberos):
    locks = [CONTROLLER_LOCK, COLLECTIONS_REQUIREMENTS, COLLECTIONS_LOCK]
    if kerberos:
        locks.extend((KERBEROS_BUILD_LOCK, KERBEROS_LOCK))

    # The same wheels are not necessarily usable on a different Python ABI.
    digest = hashlib.sha256(f"{sysconfig.get_platform()}:{sys.implementation.cache_tag}".encode())
    for name in locks:
        digest.update(b"\0" + name.encode() + b"\0")
        try:
            digest.update(hashlib.sha256((code / name).read_bytes()).digest())
        except OSError as error:
            print(
                tr(
                    "Laufzeit: Lockdatei {name} fehlt oder ist nicht lesbar.",
                    "Runtime: Lock file {name} is missing or unreadable.",
                    name=name,
                ),
                file=sys.stderr,
            )
            raise IntegrityError("Runtime lock file missing or unreadable") from error
    return digest.hexdigest()


def _run(command, code, env):
    # Do not expose package index URLs, environment values or child tracebacks.
    # Callers pass argument lists made from fixed options and Python or cache paths.
    with subprocess.Popen(  # noqa: S603
        command,
        cwd=code,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        shell=False,
    ) as process:
        try:
            while True:
                try:
                    status = process.wait(timeout=30)
                    break
                except subprocess.TimeoutExpired:
                    print(
                        tr(
                            "Laufzeit: Aktueller Schritt läuft noch …",
                            "Runtime: Current step is still running …",
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
        except BaseException:
            # Stop builds and Galaxy's descendants before removing the runtime.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
    if status:
        raise subprocess.CalledProcessError(status, command)


def _step(command, code, env, phase, hint):
    print(tr("Laufzeit: {phase} …", "Runtime: {phase} …", phase=phase), file=sys.stderr, flush=True)
    try:
        _run(command, code, env)
    except subprocess.CalledProcessError as error:
        print(
            tr(
                "Laufzeit: {phase} fehlgeschlagen (Exitcode {code}). {hint}",
                "Runtime: Step failed (exit code {code}): {phase}. {hint}",
                phase=phase,
                code=error.returncode,
                hint=hint,
            ),
            file=sys.stderr,
        )
        raise
    except OSError:
        print(
            tr(
                "Laufzeit: {phase} konnte nicht starten. {hint}",
                "Runtime: Could not start this step: {phase}. {hint}",
                phase=phase,
                hint=hint,
            ),
            file=sys.stderr,
        )
        raise


def ensure(root: Path, code: Path, kerberos: bool, *, channel: str) -> Path:
    """Return the usable venv path. The caller must hold the cache lock."""
    if channel not in ("stable", "staging", "unverified-main"):
        raise ValueError("Invalid runtime channel")
    code = code.resolve()
    runtimes = root.resolve() / "runtimes"
    channel_dir = runtimes / channel
    generation = channel_dir / _runtime_id(code, kerberos)
    venv = generation / ".venv"
    if any(path.is_symlink() for path in (runtimes, channel_dir, generation, venv)):
        raise IntegrityError("Unexpected symlink at the runtime path")
    ready = venv / ".ready"
    python = venv / "bin" / "python3"
    galaxy = venv / "bin" / "ansible-galaxy"
    playbook = venv / "bin" / "ansible-playbook"
    collections = venv / "collections"
    config = venv / ANSIBLE_CONFIG
    if (
        ready.is_file()
        and config.is_file()
        and collections.is_dir()
        and all(path.is_file() and os.access(path, os.X_OK) for path in (python, galaxy, playbook))
    ):
        return venv

    # Console-script shebangs embed the venv path: create it at its final location.
    # An unmarked build (including one left by a crash) must never be reused.
    if venv.exists():
        shutil.rmtree(venv)

    env = {key: value for key, value in os.environ.items() if not key.startswith(("ANSIBLE_", "PIP_", "PYTHON"))}
    env.update(
        ANSIBLE_CONFIG=str(config),
        ANSIBLE_HOME=str(venv / ".ansible"),
        ANSIBLE_COLLECTIONS_PATH=str(collections),
        PIP_CONFIG_FILE=os.devnull,
        TMPDIR=str(venv),
    )
    try:
        venv.mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_text("[defaults]\n", encoding="utf-8")
        _step(
            [sys.executable, "-IB", "-m", "venv", str(venv)],
            code,
            env,
            tr("Python-Umgebung erstellen", "Create the Python environment"),
            tr(
                "Python-Installation auf venv und ensurepip prüfen.",
                "Check whether the Python installation includes venv and ensurepip.",
            ),
        )

        pip = [
            str(python),
            "-IB",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "--no-input",
            "--no-cache-dir",
            "install",
            "--require-hashes",
            "--only-binary=:all:",
        ]
        pip_hint = tr(
            "HTTPS-Zugriff auf den Paketindex und passende Wheels für Python und Plattform prüfen.",
            "Check HTTPS access to the package index and whether wheels are available for this Python and platform.",
        )
        _step(
            [*pip, "-r", CONTROLLER_LOCK],
            code,
            env,
            tr("Python-Pakete aus dem Lock installieren", "Install Python packages from the lock file"),
            pip_hint,
        )
        if kerberos:
            _step(
                [*pip, "-r", KERBEROS_BUILD_LOCK],
                code,
                env,
                tr("Kerberos-Build-Werkzeuge installieren", "Install Kerberos build tools"),
                pip_hint,
            )
            _step(
                [*pip, "--no-binary=pykerberos", "--no-build-isolation", "-r", KERBEROS_LOCK],
                code,
                env,
                tr("Kerberos-Unterstützung bauen", "Build Kerberos support"),
                tr(
                    "Compiler, Python- und Kerberos-Header sowie Zugriff auf den Paketindex prüfen.",
                    "Check the compiler, Python and Kerberos headers, and access to the package index.",
                ),
            )

        collections.mkdir(mode=0o700)
        install_collections = [
            str(python),
            "-IB",
            "tools/collection_lock.py",
            "--requirements",
            COLLECTIONS_REQUIREMENTS,
            "--lock",
            COLLECTIONS_LOCK,
            "install",
            "--galaxy",
            str(galaxy),
            "--destination",
            str(collections),
        ]
        _step(
            install_collections,
            code,
            env,
            tr("Gesperrte Galaxy-Collections prüfen und installieren", "Verify and install locked Galaxy collections"),
            tr(
                "HTTPS-Zugriff auf Galaxy und Übereinstimmung mit collections.lock.json prüfen.",
                "Check HTTPS access to Galaxy and verify that the collections match collections.lock.json.",
            ),
        )
        _step(
            [str(playbook), "--version"],
            code,
            env,
            tr("Ansible-Start prüfen", "Verify that Ansible starts"),
            tr(
                "Die private ansible.cfg und die installierte Python-Umgebung prüfen.",
                "Check the private ansible.cfg and the installed Python environment.",
            ),
        )
        ready.touch(exist_ok=False)
    except BaseException:
        shutil.rmtree(venv, ignore_errors=True)
        raise
    return venv
