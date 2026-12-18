"""Command-line entry point for Ansible OnTheFly."""

import argparse
import fcntl
import os
import signal
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

from . import runtime


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse errors may contain arbitrary user-supplied values.
        super().error("Ungültige Optionen. Hilfe: python -B -m otf --help")


class _Interrupted(BaseException):
    def __init__(self, signum):
        self.signum = signum


@contextmanager
def _signals():
    previous = {}
    interrupted = False

    def stop(signum, frame):
        nonlocal interrupted
        # Let cleanup finish if another signal arrives during unwinding.
        if not interrupted:
            interrupted = True
            raise _Interrupted(signum)

    try:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.signal(signum, stop)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


@contextmanager
def _cache_lock(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Cache-Verzeichnis ist nicht privat")

    descriptor = os.open(root / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("Cache-Sperrdatei ist nicht privat")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def main(argv=None):
    previous_umask = os.umask(0o077)
    phase = "Start"
    try:
        with _signals():
            if not (3, 11) <= sys.version_info[:2] <= (3, 13):
                print("Python 3.11 bis 3.13 erforderlich.", file=sys.stderr)
                return 2
            from . import wizard

            parser = _Parser(prog="python -B -m otf", allow_abbrev=False)
            parser.add_argument("--addon", choices=("CoreDC",), action="append", default=[])
            parser.add_argument("--kerberos", action="store_true", help="Kerberos-Unterstützung installieren")
            parser.add_argument("--prepare", action="store_true", help="Nur den Cache vorbereiten")
            wizard.arguments(parser)
            args = parser.parse_args(argv)

            from . import cache

            phase = "Cache-Zugriff"
            root = Path.home() / ".local" / "share" / "ansible-otf"

            def ensure_runtime(code):
                nonlocal phase
                phase = "Laufzeit-Vorbereitung"
                venv = runtime.ensure(root, code, args.kerberos)
                phase = "Quellcode-Cache"
                return venv

            # Keep the verified code and runtime available until the wizard exits.
            with _cache_lock(root):
                phase = "Quellcode-Cache"
                code, venv = cache.prepare(root, "main", tuple(args.addon), ensure_runtime)
                if args.prepare:
                    return 0

                phase = "Wizard"
                ansible_env = {
                    "ANSIBLE_CONFIG": str(venv / runtime.ANSIBLE_CONFIG),
                    "ANSIBLE_COLLECTIONS_PATH": str(venv / "collections"),
                }
                previous = {name: os.environ.get(name) for name in ansible_env}
                try:
                    os.environ.update(ansible_env)
                    return wizard.run(args, code, venv)
                finally:
                    for name, value in previous.items():
                        if value is None:
                            os.environ.pop(name, None)
                        else:
                            os.environ[name] = value
    except _Interrupted as error:
        print("Abgebrochen.", file=sys.stderr)
        return 128 + error.signum
    except KeyboardInterrupt:
        print("Abgebrochen.", file=sys.stderr)
        return 130
    except EOFError:
        print("Eingabe beendet.", file=sys.stderr)
        return 1
    except Exception:  # noqa: BLE001 - CLI errors must not expose raw exception text.
        hint = {
            "Cache-Zugriff": "Eigentümer, private Berechtigungen und freien Speicher im Cache prüfen.",
            "Quellcode-Cache": "HTTPS-Zugriff auf GitHub, Add-on-Auswahl und Zustand des Code-Caches prüfen.",
        }.get(phase)
        message = f"{phase} fehlgeschlagen."
        print(f"{message} {hint}" if hint else message, file=sys.stderr)
        return 1
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())
