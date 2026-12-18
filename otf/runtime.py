"""Build a private Ansible runtime from the verified controller source."""

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import sysconfig
from pathlib import Path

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
        except OSError:
            print(f"Laufzeit: Lockdatei {name} fehlt oder ist nicht lesbar.", file=sys.stderr)
            raise
    return digest.hexdigest()


def _run(command, code, env):
    # Do not expose package index URLs, environment values or child tracebacks.
    with subprocess.Popen(
        command, cwd=code, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    ) as process:
        try:
            while True:
                try:
                    status = process.wait(timeout=30)
                    break
                except subprocess.TimeoutExpired:
                    print("Laufzeit: Aktueller Schritt läuft noch …", file=sys.stderr, flush=True)
        except BaseException:
            # Stop builds and Galaxy's descendants before removing the runtime.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    if status:
        raise subprocess.CalledProcessError(status, command)


def _step(command, code, env, phase, hint):
    print(f"Laufzeit: {phase} …", file=sys.stderr, flush=True)
    try:
        _run(command, code, env)
    except subprocess.CalledProcessError as error:
        print(f"Laufzeit: {phase} fehlgeschlagen (Exitcode {error.returncode}). {hint}", file=sys.stderr)
        raise
    except OSError:
        print(f"Laufzeit: {phase} konnte nicht starten. {hint}", file=sys.stderr)
        raise


def ensure(root: Path, code: Path, kerberos: bool) -> Path:
    """Return the usable venv path. The caller must hold the cache lock."""
    code = code.resolve()
    venv = root.resolve() / "runtimes" / _runtime_id(code, kerberos) / ".venv"
    ready = venv / ".ready"
    python = venv / "bin" / "python3"
    galaxy = venv / "bin" / "ansible-galaxy"
    playbook = venv / "bin" / "ansible-playbook"
    collections = venv / "collections"
    config = venv / ANSIBLE_CONFIG
    if venv.is_symlink():
        raise ValueError("Unexpected symlink at the runtime path")
    if ready.is_file() and config.is_file() and collections.is_dir() and all(
        path.is_file() and os.access(path, os.X_OK) for path in (python, galaxy, playbook)
    ):
        return venv

    # Console-script shebangs embed the venv path: create it at its final location.
    # An unmarked build (including one left by a crash) must never be reused.
    if venv.exists():
        shutil.rmtree(venv)

    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("ANSIBLE_", "PIP_", "PYTHON"))
    }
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
            [sys.executable, "-IB", "-m", "venv", str(venv)], code, env,
            "Python-Umgebung erstellen", "Python-Installation auf venv und ensurepip prüfen.",
        )

        pip = [
            str(python), "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "--no-input", "--no-cache-dir", "install", "--require-hashes", "--only-binary=:all:",
        ]
        pip_hint = "HTTPS-Zugriff auf den Paketindex und passende Wheels für Python und Plattform prüfen."
        _step([*pip, "-r", CONTROLLER_LOCK], code, env, "Python-Pakete aus dem Lock installieren", pip_hint)
        if kerberos:
            _step([*pip, "-r", KERBEROS_BUILD_LOCK], code, env, "Kerberos-Build-Werkzeuge installieren", pip_hint)
            _step(
                [*pip, "--no-binary=pykerberos", "--no-build-isolation", "-r", KERBEROS_LOCK],
                code, env, "Kerberos-Unterstützung bauen",
                "Compiler, Python- und Kerberos-Header sowie Zugriff auf den Paketindex prüfen.",
            )

        collections.mkdir(mode=0o700)
        install_collections = [
            str(python), "-IB", "tools/collection_lock.py",
            "--requirements", COLLECTIONS_REQUIREMENTS, "--lock", COLLECTIONS_LOCK,
            "install", "--galaxy", str(galaxy), "--destination", str(collections),
        ]
        _step(
            install_collections, code, env, "Gesperrte Galaxy-Collections prüfen und installieren",
            "HTTPS-Zugriff auf Galaxy und Übereinstimmung mit collections.lock.json prüfen.",
        )
        _step(
            [str(playbook), "--version"], code, env, "Ansible-Start prüfen",
            "Die private ansible.cfg und die installierte Python-Umgebung prüfen.",
        )
        ready.touch(exist_ok=False)
    except BaseException:
        shutil.rmtree(venv, ignore_errors=True)
        raise
    return venv
