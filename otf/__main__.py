"""Command-line entry point for Ansible OnTheFly."""

import argparse
import fcntl
import os
import signal
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from . import IntegrityError, runtime
from .binding import ManifestFetchUnavailable
from .i18n import LANGUAGES, language, set_language, tr


class _HelpFormatter(argparse.HelpFormatter):
    def _format_usage(self, usage, actions, groups, prefix):
        if prefix is None:
            prefix = tr("Aufruf: ", "usage: ")
        return super()._format_usage(usage, actions, groups, prefix)


class _Parser(argparse.ArgumentParser):
    def __init__(self):
        super().__init__(
            prog="python -B -m otf",
            allow_abbrev=False,
            add_help=False,
            formatter_class=_HelpFormatter,
        )
        self._optionals.title = tr("Optionen", "options")

    def error(self, message):
        # argparse errors may contain arbitrary user-supplied values.
        self.fail(tr("Ungültige Optionen.", "Invalid options."))

    def fail(self, message):
        self.print_usage(sys.stderr)
        self.exit(
            2,
            tr(
                "{message} Hilfe: python -B -m otf --help\n",
                "{message} Help: python -B -m otf --help\n",
                message=message,
            ),
        )


def _language_options(argv):
    """Extract the language before argparse handles help or other options."""
    configured = (os.environ.get("CONTROLLER_LANG") or "de").lower()
    set_language(configured if configured in LANGUAGES else "de")
    explicit = None
    remaining = []
    arguments = iter(sys.argv[1:] if argv is None else argv)
    for arg in arguments:
        if arg == "--":
            remaining.extend([arg, *arguments])
            break
        if arg == "--lang" or arg.startswith("--lang="):
            value = (next(arguments, "") if arg == "--lang" else arg.partition("=")[2]).lower()
            if explicit is not None or value not in LANGUAGES:
                # Use the first valid explicit language for duplicate-option errors.
                return remaining, False
            explicit = value
            set_language(explicit)
        else:
            remaining.append(arg)
    return remaining, explicit is not None or configured in LANGUAGES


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


@contextmanager
def _cache_root(channel):
    if channel == "unverified-main":
        with tempfile.TemporaryDirectory(prefix="ansible-otf-dev-") as directory:
            yield Path(directory)
    else:
        yield Path.home() / ".local" / "share" / "ansible-otf"


def main(argv=None):
    previous_language = language()
    previous_umask = os.umask(0o077)
    phase = "start"
    try:
        with _signals():
            argv, valid_language = _language_options(argv)
            if not (3, 11) <= sys.version_info[:2] <= (3, 13):
                print(tr("Python 3.11 bis 3.13 erforderlich.", "Python 3.11 to 3.13 is required."), file=sys.stderr)
                return 2
            from . import wizard

            parser = _Parser()
            parser.add_argument(
                "-h",
                "--help",
                action="help",
                help=tr(
                    "Diese Hilfe anzeigen und beenden",
                    "Show this help message and exit",
                ),
            )
            parser.add_argument(
                "--lang",
                choices=LANGUAGES,
                help=tr(
                    "Sprache für Hilfe und Meldungen; überschreibt CONTROLLER_LANG (Standard: de)",
                    "Language for help and messages; overrides CONTROLLER_LANG (default: de)",
                ),
            )
            parser.add_argument(
                "--addon",
                choices=("CoreDC",),
                action="append",
                default=[],
                help=tr(
                    "Zusätzliches Paket laden",
                    "Load an add-on",
                ),
            )
            parser.add_argument(
                "--kerberos",
                action="store_true",
                help=tr(
                    "Kerberos-Unterstützung installieren",
                    "Install Kerberos support",
                ),
            )
            parser.add_argument(
                "--prepare",
                action="store_true",
                help=tr(
                    "Nur den Cache für einen signierten Kanal vorbereiten",
                    "Only prepare the cache for a signed channel",
                ),
            )
            source = parser.add_mutually_exclusive_group()
            source.add_argument(
                "--channel",
                choices=("stable", "staging"),
                help=tr(
                    "Signierten Release-Kanal auswählen (Standard: stable)",
                    "Select a signed release channel (default: stable)",
                ),
            )
            source.add_argument(
                "--unverified-main",
                action="store_const",
                const="unverified-main",
                dest="channel",
                help=tr(
                    "Nur für Entwicklung: unsigniertes main temporär verwenden",
                    "For development only: use unsigned main temporarily",
                ),
            )
            wizard.arguments(parser)
            if not valid_language:
                parser.fail(
                    tr(
                        "--lang nur einmal angeben; für --lang und CONTROLLER_LANG ist de oder en zulässig.",
                        "Specify --lang only once; --lang and CONTROLLER_LANG accept de or en.",
                    )
                )
            args = parser.parse_args(argv)
            args.lang = language()
            args.channel = args.channel or "stable"
            if args.channel == "unverified-main":
                if args.prepare:
                    parser.fail(
                        tr(
                            "--prepare ist für --unverified-main nicht verfügbar; Code und Laufzeit sind temporär.",
                            "--prepare is unavailable with --unverified-main; code and runtime are temporary.",
                        )
                    )
                print(
                    tr(
                        "WARNUNG: --unverified-main verwendet unsignierten Code, nur für Entwicklung. Kein Fallback.",
                        "WARNING: --unverified-main uses unsigned code, for development only. No fallback.",
                    ),
                    file=sys.stderr,
                )

            from . import cache

            phase = "cache_access"

            def ensure_runtime(code):
                nonlocal phase
                phase = "runtime"
                venv = runtime.ensure(root, code, args.kerberos, channel=args.channel)
                phase = "code_cache"
                return venv

            # Keep the selected code and runtime available until the wizard exits.
            with _cache_root(args.channel) as root, _cache_lock(root):
                phase = "code_cache"
                code, venv = cache.prepare(root, args.channel, tuple(args.addon), ensure_runtime)
                if args.prepare:
                    return 0

                phase = "wizard"
                ansible_env = {
                    "ANSIBLE_CONFIG": str(venv / runtime.ANSIBLE_CONFIG),
                    "ANSIBLE_COLLECTIONS_PATH": str(venv / "collections"),
                    "CONTROLLER_LANG": language(),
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
        print(tr("Abgebrochen.", "Cancelled."), file=sys.stderr)
        return 128 + error.signum
    except KeyboardInterrupt:
        print(tr("Abgebrochen.", "Cancelled."), file=sys.stderr)
        return 130
    except EOFError:
        print(tr("Eingabe beendet.", "Input closed."), file=sys.stderr)
        return 1
    except ManifestFetchUnavailable:
        print(
            tr(
                "GitHub-Manifestabruf nicht erreichbar; prüfe HTTPS_PROXY, NO_PROXY und die Freigabe für github.com.",
                "GitHub manifest fetch could not connect; check HTTPS_PROXY, NO_PROXY and access to github.com.",
            ),
            file=sys.stderr,
        )
        return 1
    except IntegrityError:
        print(
            tr(
                "Integritätsprüfung fehlgeschlagen: Quelle oder Laufzeit nicht verifiziert. Kein Fallback.",
                "Integrity check failed. The source or runtime could not be verified. No fallback.",
            ),
            file=sys.stderr,
        )
        return 1
    except Exception:  # noqa: BLE001 - CLI errors must not expose raw exception text.
        messages = {
            "start": tr("Start fehlgeschlagen.", "Startup failed."),
            "cache_access": tr(
                "Cache-Zugriff fehlgeschlagen. Eigentümer, private Berechtigungen und freien Speicher im Cache prüfen.",
                "Cache access failed. Check the cache owner, private permissions and free space.",
            ),
            "runtime": tr("Laufzeit-Vorbereitung fehlgeschlagen.", "Runtime preparation failed."),
            "code_cache": tr(
                "Quellcode-Cache fehlgeschlagen. HTTPS-Zugriff auf GitHub, Add-on-Auswahl und Code-Cache prüfen.",
                "Source code cache failed. Check HTTPS access to GitHub, the add-on selection and the code cache.",
            ),
            "wizard": tr("Wizard fehlgeschlagen.", "Wizard failed."),
        }
        print(messages[phase], file=sys.stderr)
        return 1
    finally:
        os.umask(previous_umask)
        set_language(previous_language)


if __name__ == "__main__":
    raise SystemExit(main())
