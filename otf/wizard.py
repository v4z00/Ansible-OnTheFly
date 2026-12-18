"""Select and run the verified Allgm playbooks with a run-local inventory."""

import argparse
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import warnings
from getpass import GetPassWarning, getpass
from ipaddress import ip_address, ip_network
from itertools import pairwise
from pathlib import Path

from . import runner
from .i18n import language, tr

_FEATURES = {
    "baseline": ("Basispakete", "Base packages"),
    "chrony": ("Zeitzone / Chrony", "Time zone / Chrony"),
    "fail2ban": ("Fail2ban", "Fail2ban"),
    "motd": ("MOTD", "MOTD"),
    "ssh_hardening": ("SSH-Hardening", "SSH hardening"),
    "security_base": ("Basis-Hardening", "Baseline hardening"),
    "accounting": ("Audit / Accounting", "Audit / accounting"),
    "security_tools": ("PAM- / Security-Werkzeuge", "PAM / security tools"),
    "lynis": ("Lynis-Audit mit Auswertung", "Lynis audit and summary"),
}
_CATALOG = "update_check/settings_catalog.json"
_CORE = "playbooks/windows/core_dc/deploy.yml"
_CORE_CODE = r"C:\CoreDCSuite"
_CORE_STATE = r"C:\ProgramData\CoreDCSuite"
_DNS = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_WINDOWS_PATH = r"[A-Za-z]:\\(?:[\w .-]+\\)*[\w .-]+"


class InvalidInput(ValueError):
    """A fixed, safe explanation for invalid input or unavailable prerequisites."""


def arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--local", action="store_true", help=tr("Nur dieses Linux-System (root)", "This Linux system only (root)")
    )
    parser.add_argument("--check", action="store_true", help=tr("Nur Ansible-Vorschau", "Ansible preview only"))
    parser.add_argument("--hosts", help=tr("Zielhosts, kommagetrennt", "Target hosts, comma-separated"))
    parser.add_argument("--port", help=tr("SSH- oder WinRM-HTTPS-Port", "SSH or WinRM HTTPS port"))
    parser.add_argument("--user", help=tr("Anmeldebenutzer", "Login user"))
    parser.add_argument(
        "--key", type=Path, help=tr("Privater SSH-Schlüssel (nur Dateipfad)", "Private SSH key (file path only)")
    )
    parser.add_argument(
        "--become",
        action="store_true",
        help=tr("sudo-Kennwort für SSH abfragen", "Prompt for the sudo password over SSH"),
    )


def _ask(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{label}{suffix}: ").strip() or default


def _confirm(label: str, default: bool = False) -> bool:
    yes, no = tr("ja", "yes"), tr("nein", "no")
    answer = _ask(f"{label} ({yes}/{no})", yes if default else no).lower()
    if answer not in {yes, no, yes[0], no[0]}:
        raise InvalidInput(tr("Bitte ja oder nein eingeben.", "Enter yes or no."))
    return answer in {yes, yes[0]}


def _password(label: str) -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            value = getpass(f"{label}: ")
    except GetPassWarning:
        raise InvalidInput(
            tr(
                "Kennworteingabe benötigt ein Terminal ohne Echo.",
                "Password entry requires a terminal with echo disabled.",
            )
        ) from None
    if not value or any(char in value for char in "\r\n\0"):
        raise InvalidInput(tr("Ein gültiges Kennwort ist erforderlich.", "A valid password is required."))
    return value


def _port(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise InvalidInput(tr("Port muss zwischen 1 und 65535 liegen.", "Port must be between 1 and 65535."))
    return int(value)


def _number(label: str, default: int, minimum: int, maximum: int) -> int:
    text = _ask(label, str(default))
    if not re.fullmatch(r"[0-9]{1,9}", text) or not minimum <= int(text) <= maximum:
        raise InvalidInput(
            tr(
                "Zahl muss zwischen {minimum} und {maximum} liegen.",
                "Number must be between {minimum} and {maximum}.",
                minimum=minimum,
                maximum=maximum,
            )
        )
    return int(text)


def _is_dns(name: str) -> bool:
    return len(name) <= 253 and all(_DNS.fullmatch(label) for label in name.split("."))


def _address(value: str, *, fqdn: bool = False) -> str:
    try:
        addr = ip_address(value)
    except ValueError:
        if _is_dns(value) and (not fqdn or "." in value):
            return value.lower()
    else:
        if not fqdn and not getattr(addr, "scope_id", None):
            return str(addr)
    raise InvalidInput(
        tr(
            "Ungültige Adresse; Kerberos benötigt einen DNS-FQDN.",
            "Invalid address; Kerberos requires a fully qualified DNS name.",
        )
    )


def _csv(value: str) -> list[str]:
    parts = [part.strip() for part in value.split(",")]
    if not all(parts):
        raise InvalidInput(
            tr(
                "Kommagetrennte Listen dürfen keine leeren Einträge enthalten.",
                "Comma-separated lists must not contain empty entries.",
            )
        )
    return parts


def _file(value: str | Path, description: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_file() or not os.access(path, os.R_OK):
        raise InvalidInput(
            tr(
                "{description}: lesbare lokale Datei erforderlich.",
                "{description}: a readable local file is required.",
                description=description,
            )
        )
    return path


def _json_file(path: Path, data: dict) -> None:
    # JSON is a YAML subset and preserves booleans, lists and numeric types.
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, ensure_ascii=False, indent=2)
        output.write("\n")


def _secrets(path: Path, values: dict[str, str], windows: bool) -> dict[str, str]:
    """Write environment references only; pass values to the Ansible child."""
    credentials = {}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        if values:
            if windows:
                output.write("windows_access:\n")
            for key, value in values.items():
                name = f"OTF_{key.upper()}"
                credentials[name] = value
                # The expression is trusted static YAML; env lookup data is not a template.
                lookup = "{{ lookup('ansible.builtin.env', '" + name + "', default=undef()) }}"
                output.write(f"{'  ' if windows else ''}{key}: {json.dumps(lookup)}\n")
        else:
            output.write("{}\n")
    return credentials


def _catalog_defaults(code: Path) -> dict:
    fields = json.loads((code / _CATALOG).read_text(encoding="utf-8"))["fields"]
    return {
        name: entry["default"] for name, entry in fields.items() if not entry.get("example_only") and "default" in entry
    }


def _feature_selection(*, local: bool, password: bool) -> set[str]:
    available = {}
    for number, (feature, labels) in enumerate(_FEATURES.items(), 1):
        label = tr(*labels)
        if feature == "ssh_hardening" and local:
            print(
                tr(
                    "  {number}. {label} entfällt lokal: Allgm benötigt eine echte OpenSSH-Verbindung.",
                    "  {number}. {label} is unavailable locally: Allgm requires an OpenSSH connection.",
                    number=number,
                    label=label,
                )
            )
        elif feature == "ssh_hardening" and password:
            print(
                tr(
                    "  {number}. {label} entfällt beim Passwort-Login: für diese Aktion bitte per Schlüssel anmelden.",
                    "  {number}. {label} is unavailable with password login: use an SSH key for this action.",
                    number=number,
                    label=label,
                )
            )
        else:
            print(f"  {number}. {label}")
            available[str(number)] = feature
    print(tr("  TANSS: Allgm enthält keinen TANSS-Export.", "  TANSS: Allgm does not include TANSS export."))
    choice = _ask(
        tr(
            "b Basis, l Lynis, a alles, oder Aktionsnummern mit Leerzeichen",
            "b baseline, l Lynis, a all, or action numbers separated by spaces",
        ),
        "b",
    ).lower()
    if choice == "b":
        return set(available.values()) - {"lynis"}
    if choice == "l":
        return {"lynis"}
    if choice == "a":
        return set(available.values())
    items = choice.split()
    if not items or len(set(items)) != len(items) or any(item not in available for item in items):
        raise InvalidInput(
            tr(
                "Bitte eindeutige, verfügbare Aktionsnummern verwenden.",
                "Enter available action numbers without duplicates.",
            )
        )
    return {available[item] for item in items}


def _linux_settings(defaults: dict, selected: set[str], target_type: str, port: int) -> dict:
    settings = {}
    if "baseline" in selected:
        packages = defaults["base_packages"]
        if not isinstance(packages, list) or not packages or not all(isinstance(item, str) for item in packages):
            raise InvalidInput(
                tr(
                    "Allgm-Katalog enthält keine gültige Basispaketliste.",
                    "The Allgm catalog does not contain a valid base package list.",
                )
            )
        chosen = _csv(_ask(tr("Basispakete, kommagetrennt", "Base packages, comma-separated"), ",".join(packages)))
        if len(set(chosen)) != len(chosen) or any(item not in packages for item in chosen):
            raise InvalidInput(
                tr(
                    "Nur eindeutige Pakete aus der geprüften Allgm-Liste auswählen.",
                    "Select packages from the verified Allgm list without duplicates.",
                )
            )
        settings["base_packages"] = chosen
    if "chrony" in selected:
        zone = _ask(tr("IANA-Zeitzone", "IANA time zone"), defaults["system_timezone"])
        if not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", zone):
            raise InvalidInput(tr("Ungültige Zeitzone.", "Invalid time zone."))
        settings["system_timezone"] = zone
        if target_type != "lxc":
            sources = [
                _address(item)
                for item in _csv(
                    _ask(
                        tr("NTP-Quellen, kommagetrennt", "NTP sources, comma-separated"),
                        ",".join(defaults["chrony_ntp_servers"]),
                    )
                )
            ]
            use_pool = _confirm(tr("Quellen als NTP-Pools verwenden?", "Use sources as NTP pools?"), default=True)
            settings.update(
                chrony_ntp_pools=sources if use_pool else [],
                chrony_ntp_servers=[] if use_pool else sources,
                chrony_prefer_default_gateway=False,
            )
    if "fail2ban" in selected:
        additional = _ask(
            tr(
                "Zusätzliche vertrauenswürdige IPs/Netze, kommagetrennt (optional)",
                "Additional trusted IP addresses or networks, comma-separated (optional)",
            )
        )
        exceptions = list(defaults["fail2ban_ignoreip"])
        if additional:
            try:
                exceptions.extend(
                    str(ip_network(item) if "/" in item else ip_address(item)) for item in _csv(additional)
                )
            except ValueError:
                raise InvalidInput(
                    tr(
                        "Ungültige oder nicht kanonische Fail2ban-IP/-Netzangabe.",
                        "Invalid or noncanonical Fail2ban IP address or network.",
                    )
                ) from None
        settings.update(
            fail2ban_ignoreip=list(dict.fromkeys(exceptions)),
            fail2ban_ssh_port=port,
            fail2ban_enable_notifications=False,
            fail2ban_enable_ticket_notifications=False,
            fail2ban_enable_postfix_jail=False,
            fail2ban_proxmox_ve_hosts=[],
            fail2ban_proxmox_backup_hosts=[],
        )
        for key, de, en in (
            ("fail2ban_bantime", "Ban-Dauer", "Ban duration"),
            ("fail2ban_findtime", "Zeitfenster", "Time window"),
        ):
            duration = _ask(tr(de, en), defaults[key])
            if not re.fullmatch(r"[1-9][0-9]{0,8}[smhdw]?", duration):
                raise InvalidInput(
                    tr("Zeitwert wie 600, 10m oder 1h erforderlich.", "Enter a duration such as 600, 10m or 1h.")
                )
            settings[key] = duration
        settings["fail2ban_maxretry"] = _number(
            tr("Fehlversuche", "Failed attempts"), defaults["fail2ban_maxretry"], 1, 1000
        )
    if "motd" in selected:
        settings.update(
            site_name=_ask(tr("MOTD: Umgebung", "MOTD: Environment"), "IT"),
            site_managed_by=_ask(tr("MOTD: Verwaltet durch", "MOTD: Managed by"), "IT-Administration"),
            motd_hap=_ask(tr("MOTD: Hauptansprechpartner (optional)", "MOTD: Primary contact (optional)")),
        )
        for text in settings["site_name"], settings["site_managed_by"], settings["motd_hap"]:
            if not re.fullmatch(r"[\w .,@()+/-]{0,120}", text):
                raise InvalidInput(
                    tr(
                        "MOTD erlaubt nur Text ohne Shell- oder Template-Sonderzeichen.",
                        "MOTD text must not contain shell or template metacharacters.",
                    )
                )
        settings["motd_show_hap"] = bool(settings["motd_hap"])
    if "ssh_hardening" in selected:
        for key in ("ssh_max_sessions", "ssh_client_alive_interval", "ssh_client_alive_count_max"):
            settings[key] = defaults[key]
        settings.update(
            ansible_auth_mode="key_only",
            ssh_permit_root_login="prohibit-password",
            ssh_breakglass_enabled=False,
            ssh_tcp_forwarding_hosts=[],
            ssh_max_auth_tries=_number("SSH: MaxAuthTries", defaults["ssh_max_auth_tries"], 1, 100),
            ssh_allow_tcp_forwarding=_confirm(tr("SSH: TCP-Forwarding erlauben?", "SSH: Allow TCP forwarding?")),
        )
    if "security_base" in selected:
        for key, de, en in (
            ("hardening_pass_max_days", "Maximales Passwortalter in Tagen", "Maximum password age in days"),
            ("hardening_pass_min_days", "Minimales Passwortalter in Tagen", "Minimum password age in days"),
            ("hardening_pass_warn_age", "Passwortwarnfrist in Tagen", "Password expiry warning in days"),
        ):
            settings[key] = _number(tr(de, en), defaults[key], 0, 99999)
        if settings["hardening_pass_min_days"] > settings["hardening_pass_max_days"]:
            raise InvalidInput(
                tr(
                    "Minimales Passwortalter darf das maximale nicht überschreiten.",
                    "Minimum password age must not exceed the maximum.",
                )
            )
        settings.update(
            hardening_umask=defaults["hardening_umask"],
            hardening_autoremove=_confirm(
                tr(
                    "APT: Verwaiste Pakete und alte Kernel mit Purge entfernen?",
                    "APT: Purge unused packages and old kernels?",
                )
            ),
        )
    return settings


def _windows_path(label: str, default: str) -> str:
    path = _ask(label, default).rstrip("\\")
    if not re.fullmatch(_WINDOWS_PATH, path) or any(
        part in {".", ".."} or part.endswith((".", " ")) for part in path[3:].split("\\")
    ):
        raise InvalidInput(
            tr(
                "Für Windows ist ein absolutes lokales Unterverzeichnis erforderlich.",
                "Windows requires an absolute path to a local subdirectory.",
            )
        )
    return path


def _windows_settings(work: Path, port: int, kerberos: bool, core: bool) -> dict:
    connection = {"port": port, "certificate_validation": "validate", "transport": "ntlm"}
    ca = _ask(
        tr(
            "CA-Datei für WinRM-HTTPS (leer = Standardvertrauen)",
            "CA file for WinRM HTTPS (blank = default trust store)",
        )
    )
    if ca:
        shutil.copyfile(_file(ca, "WinRM-CA"), work / "winrm-ca.pem")
        connection["ca_trust_path"] = str(work / "winrm-ca.pem")
    if kerberos:
        connection.update(transport="kerberos", kinit_mode="managed")
        label = tr("Kerberos-Konfiguration", "Kerberos configuration")
        config = _ask(label, "/etc/krb5.conf")
        shutil.copyfile(_file(config, label), work / "krb5.conf")
    script_root = _windows_path(tr("Windows-Codeverzeichnis", "Windows code directory"), r"C:\Scripte")
    state_root = _windows_path(
        tr("Windows-Zustandsverzeichnis", "Windows state directory"), r"C:\ProgramData\ScriptJobs"
    )
    roots = [script_root, state_root]
    if core:
        roots.extend((_CORE_CODE, _CORE_STATE))
    lowered = sorted(path.lower().split("\\") for path in roots)
    if any(left == right[: len(left)] for left, right in pairwise(lowered)):
        raise InvalidInput(
            tr(
                "Windows-Code- und Zustandsverzeichnisse müssen getrennt sein.",
                "Windows code and state directories must be separate.",
            )
        )
    settings = {
        "windows_connection": connection,
        "windows_script_root": script_root,
        "windows_state_root": state_root,
        "windows_base_script_library": False,
        "windows_fluent_bit_enabled": False,
        "winrm_gpo_enabled": False,
        "windows_telegraf_manage": False,
        "windows_firewall_rules": [],
    }
    if _confirm(tr("Windows-Zeitzone setzen?", "Set the Windows time zone?")):
        zone = _ask(tr("Windows-Zeitzone", "Windows time zone"), "W. Europe Standard Time")
        if not re.fullmatch(r"[\w .+-]{1,100}", zone):
            raise InvalidInput(tr("Ungültige Windows-Zeitzone.", "Invalid Windows time zone."))
        settings.update(windows_bootstrap_set_timezone=True, windows_timezone=zone)
    if core:
        settings.update(
            core_dc_root=_CORE_CODE,
            core_dc_state_root=_CORE_STATE,
            core_dc_integration=False,
            core_dc_health_schedule_enabled=False,
            core_dc_adopt_existing_task=False,
            core_dc_autostart=_confirm(
                tr(
                    "CoreDC: interaktiven Admin-Logon-Autostart einrichten?",
                    "CoreDC: Start automatically at interactive admin logon?",
                )
            ),
        )
    return settings


def _show_lynis(work: Path, targets: dict[str, str]) -> bool:
    success = True
    for alias, host in targets.items():
        report = work / "reports" / "lynis" / alias / "report.dat"
        score = None
        warnings_count = 0
        if report.is_file():
            with report.open(encoding="utf-8", errors="replace") as data:
                for line in data:
                    match = re.fullmatch(r"hardening_index=(\d{1,3})\s*", line, re.ASCII)
                    if match and int(match.group(1)) <= 100:
                        score = int(match.group(1))
                    warnings_count += line.startswith("warning[]=")
        if score is None:
            print(tr("  {host}: kein gültiger neuer Lynis-Bericht.", "  {host}: no valid new Lynis report.", host=host))
            success = False
        else:
            print(
                tr(
                    "  {host}: Lynis-Index {score}/100; Warnungen: {count}.",
                    "  {host}: Lynis index {score}/100; warnings: {count}.",
                    host=host,
                    score=score,
                    count=warnings_count,
                )
            )
    return success


def _configure_ssh(work: Path, env: dict[str, str], key: Path | None, password: bool) -> None:
    known_hosts = _ask(
        tr("Geprüfte SSH-known_hosts-Datei", "Verified SSH known_hosts file"), str(Path.home() / ".ssh/known_hosts")
    )
    shutil.copyfile(_file(known_hosts, tr("SSH-Hostschlüssel", "SSH host keys")), work / "known_hosts")
    config = [
        "Host *",
        "  StrictHostKeyChecking yes",
        f"  UserKnownHostsFile {work / 'known_hosts'}",
        "  GlobalKnownHostsFile none",
        "  UpdateHostKeys no",
        "  ForwardAgent no",
        "  NumberOfPasswordPrompts 1",
        "  IdentityFile none",
        "  KbdInteractiveAuthentication no",
        f"  PasswordAuthentication {'yes' if password else 'no'}",
        f"  PubkeyAuthentication {'no' if password else 'yes'}",
    ]
    if key or password:
        config.append("  IdentityAgent none")
    else:
        agent = os.environ.get("SSH_AUTH_SOCK")
        if not agent or not Path(agent).is_socket():
            raise InvalidInput(
                tr(
                    "Aktiver SSH-Agent oder expliziter SSH-Schlüssel erforderlich.",
                    "An active SSH agent or an explicit SSH key is required.",
                )
            )
        env["SSH_AUTH_SOCK"] = agent
    if key:
        config.append("  IdentitiesOnly yes")
    (work / "ssh.conf").write_text("\n".join(config) + "\n", encoding="utf-8")
    # Do not leave an SSH multiplexing process behind after Ansible exits.
    env["ANSIBLE_SSH_ARGS"] = f"-F {work / 'ssh.conf'} -o ControlMaster=no -o ControlPath=none"
    env["ANSIBLE_REMOTE_TEMP"] = "/tmp"  # noqa: S108 - Ansible creates a private per-task directory here.


def _run(args: argparse.Namespace, code: Path, venv: Path, work: Path) -> int:
    local = args.local
    if local and (platform.system() != "Linux" or os.geteuid() != 0):
        raise InvalidInput(
            tr("Der lokale Modus benötigt eine Linux-root-Konsole.", "Local mode requires a Linux root shell.")
        )
    if local and (args.hosts or args.user or args.key or args.become or args.addon):
        raise InvalidInput(
            tr(
                "Lokaler Modus akzeptiert keine Remote-Ziele, Anmeldedaten oder Windows-Add-ons.",
                "Local mode does not accept remote targets, credentials or Windows add-ons.",
            )
        )
    family = (
        "linux"
        if local
        else _ask(tr("Zielplattform (linux/windows)", "Target platform (linux/windows)"), "linux").lower()
    )
    if family not in {"linux", "windows"}:
        raise InvalidInput(
            tr("Zielplattform muss linux oder windows sein.", "Target platform must be linux or windows.")
        )
    windows = family == "windows"
    kerberos = windows and args.kerberos
    if windows and (args.key or args.become):
        raise InvalidInput(
            tr("WinRM akzeptiert weder einen SSH-Schlüssel noch sudo.", "WinRM does not accept an SSH key or sudo.")
        )
    if args.addon and (not windows or set(args.addon) != {"CoreDC"}):
        raise InvalidInput(
            tr(
                "CoreDC ist nur für Windows-Domänencontroller verfügbar.",
                "CoreDC is available only for Windows domain controllers.",
            )
        )
    core = windows and "CoreDC" in args.addon
    if core and not (code / _CORE).is_file():
        raise InvalidInput(
            tr("Das geprüfte CoreDC-Add-on ist nicht eingehängt.", "The verified CoreDC add-on is not mounted.")
        )
    if not (code / _CATALOG).is_file():
        raise InvalidInput(
            tr("Der geprüfte Allgm-Settings-Katalog fehlt.", "The verified Allgm settings catalog is missing.")
        )

    addresses = (
        [tr("dieses System", "this system")]
        if local
        else [
            _address(value, fqdn=kerberos)
            for value in _csv(args.hosts or _ask(tr("Zielhosts, kommagetrennt", "Target hosts, comma-separated")))
        ]
    )
    if len(set(addresses)) != len(addresses) or (core and len(addresses) != 1):
        raise InvalidInput(
            tr(
                "Eindeutige Ziele erforderlich; CoreDC setzt genau einen Pilot-DC voraus.",
                "Targets must be unique; CoreDC requires exactly one pilot domain controller.",
            )
        )
    hosts = {f"otf_{number}": host for number, host in enumerate(addresses, 1)}
    port = _port(args.port or ("5986" if windows else "22"))
    if not local and not args.port:
        label = tr("WinRM-HTTPS-Port", "WinRM HTTPS port") if windows else tr("SSH-Port", "SSH port")
        port = _port(_ask(label, str(port)))

    env = runner.environment(work, code, venv)
    secrets = {}
    settings = {"controller_lang": language(), "features": dict.fromkeys(_FEATURES, False)}
    settings["features"].update(rsyslog=False, checkmk=False, kerberos=kerberos, telegraf=False)
    jobs = []
    connection = {}
    group = "all_windows_systems" if windows else "all_linux_systems"
    if windows:
        label = (
            tr("WinRM-Benutzer (Kerberos: Benutzer@REALM)", "WinRM user (Kerberos: user@REALM)")
            if kerberos
            else tr("WinRM-Benutzer", "WinRM user")
        )
        user = args.user or _ask(label)
        valid_user = re.fullmatch(r"[\w.$-]+(?:[@\\][\w.$-]+)?", user)
        if not valid_user or (kerberos and "@" not in user):
            raise InvalidInput(
                tr(
                    "WinRM benötigt einen gültigen Benutzer; Kerberos benötigt einen UPN.",
                    "WinRM requires a valid user; Kerberos requires a UPN.",
                )
            )
        if kerberos and not shutil.which("kinit", path=env["PATH"]):
            raise InvalidInput(tr("Für WinRM mit Kerberos wird kinit benötigt.", "WinRM with Kerberos requires kinit."))
        settings.update(_windows_settings(work, port, kerberos, core))
        if kerberos:
            connection["ansible_winrm_kinit_env_vars"] = ["KRB5_CONFIG", "HOME", "TMPDIR", "XDG_CONFIG_HOME"]
        secrets["user"] = user
        if core:
            print(
                tr(
                    "CoreDC-Erstinstallation auf {host}: {code_path} und {state_path}.",
                    "First CoreDC installation on {host}: {code_path} and {state_path}.",
                    host=addresses[0],
                    code_path=_CORE_CODE,
                    state_path=_CORE_STATE,
                )
            )
            if not _confirm(
                tr(
                    "Pilot-DC und freie Erstinstallationspfade geprüft?",
                    "Have you verified the pilot DC and that the installation paths are unused?",
                )
            ):
                print(tr("Abbruch vor der CoreDC-Vorschau.", "Stopped before the CoreDC preview."))
                return 0
        jobs.append((tr("Windows-Basis", "Windows baseline"), code / "playbooks/windows/base.yml"))
        if core:
            jobs.append(("CoreDC", code / _CORE))
    else:
        target_type = _ask(tr("Zieltyp (vm/lxc)", "Target type (vm/lxc)"), "vm").lower()
        if target_type not in {"vm", "lxc"}:
            raise InvalidInput(tr("Zieltyp muss vm oder lxc sein.", "Target type must be vm or lxc."))
        use_password = False
        if local:
            connection.update(
                ansible_connection="local", ansible_become=False, ansible_python_interpreter="/usr/bin/python3"
            )
            env["ANSIBLE_REMOTE_TEMP"] = str(work / "tmp")
        else:
            user = args.user or _ask(tr("SSH-Benutzer", "SSH user"), "root")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user):
                raise InvalidInput(tr("Ungültiger SSH-Benutzer.", "Invalid SSH user."))
            key_label = tr("SSH-Schlüssel", "SSH key")
            key = _file(args.key, key_label) if args.key else None
            use_password = key is None and _confirm(
                tr("SSH: Passwort statt SSH-Agent verwenden?", "SSH: Use a password instead of the SSH agent?")
            )
            if not use_password and key is None:
                key_path = _ask(tr("SSH-Schlüsseldatei (leer = SSH-Agent)", "SSH key file (blank = SSH agent)"))
                if key_path:
                    key = _file(key_path, key_label)
            _configure_ssh(work, env, key, use_password)
            connection.update(ansible_connection="ssh", ansible_port=port, ansible_user=user)
            if key:
                if "{{" in str(key) or "{%" in str(key) or "{#" in str(key):
                    raise InvalidInput(
                        tr(
                            "SSH-Schlüsselpfad enthält Template-Sonderzeichen.",
                            "The SSH key path contains template metacharacters.",
                        )
                    )
                connection["ansible_ssh_private_key_file"] = str(key)
        selected = _feature_selection(local=local, password=use_password)
        if local and "fail2ban" in selected and not args.port:
            port = _port(
                _ask(tr("Port des lokalen SSH-Dienstes für Fail2ban", "Local SSH service port for Fail2ban"), str(port))
            )
        settings["features"].update(dict.fromkeys(selected, True))
        settings.update(_linux_settings(_catalog_defaults(code), selected, target_type, port))
        if target_type == "lxc":
            settings["proxmox_type"] = "lxc"
        settings["controller_report_dir"] = str(work / "reports")
        if selected - {"lynis"}:
            labels = ", ".join(tr(*pair) for feature, pair in _FEATURES.items() if feature in selected - {"lynis"})
            jobs.append((labels, code / "playbooks/base.yml"))
        if "lynis" in selected:
            jobs.append((tr("Lynis-Audit", "Lynis audit"), code / "playbooks/lynis.yml"))
        if use_password:
            secrets["ansible_password"] = _password(tr("SSH-Kennwort", "SSH password"))
        if not local and (
            args.become or (user != "root" and _confirm(tr("sudo-Kennwort abfragen?", "Prompt for the sudo password?")))
        ):
            secrets["ansible_become_password"] = _password(tr("sudo-Kennwort", "sudo password"))
    if any(not path.is_file() for _, path in jobs):
        raise InvalidInput(
            tr(
                "Ein ausgewähltes Playbook fehlt im geprüften Quellstand.",
                "A selected playbook is missing from the verified source.",
            )
        )
    if windows:
        secrets["password"] = _password(tr("WinRM-Kennwort", "WinRM password"))

    inventory = work / "inventory"
    group_vars = inventory / "group_vars" / "all"
    group_vars.mkdir(parents=True, mode=0o700)
    children = {
        group: {
            "hosts": {alias: {"ansible_host": address} if not local else {} for alias, address in hosts.items()},
            "vars": connection,
        },
    }
    if windows:
        resolver = inventory / "group_vars" / "all_windows_systems.yml"
        shutil.copyfile(code / "templates/windows/access.yml.example", resolver)
    else:
        # Allgm's Linux baseline explicitly subtracts this inventory group.
        children["opnsense_firewall"] = {"hosts": {}}
    if core:
        children["windows_domain_controllers"] = {"hosts": {alias: {} for alias in hosts}}
    _json_file(inventory / "hosts.yml", {"all": {"children": children}})
    _json_file(group_vars / "settings.yml", settings)
    credentials = _secrets(group_vars / "secrets.yml", secrets, windows)
    secrets.clear()

    transport = tr("lokal", "local") if local else "SSH"
    if windows:
        transport = "WinRM HTTPS " + ("Kerberos" if kerberos else "NTLM")
    endpoint = (
        transport
        if local
        else tr("{transport}, Port {port}", "{transport}, port {port}", transport=transport, port=port)
    )
    print(
        tr(
            "Ziele: {targets}. Verbindung: {endpoint}.",
            "Targets: {targets}. Connection: {endpoint}.",
            targets=", ".join(hosts.values()),
            endpoint=endpoint,
        )
    )
    print(tr("Aktionen: {actions}.", "Actions: {actions}.", actions="; ".join(label for label, _ in jobs)))
    if windows:
        print(
            tr(
                "Windows-Code: {code_path}; Status: {state_path}.",
                "Windows code: {code_path}; state: {state_path}.",
                code_path=settings["windows_script_root"],
                state_path=settings["windows_state_root"],
            )
        )
        if settings.get("windows_bootstrap_set_timezone"):
            print(tr("Windows-Zeitzone: {zone}.", "Windows time zone: {zone}.", zone=settings["windows_timezone"]))
    else:
        if settings.get("features", {}).get("ssh_hardening"):
            print(tr("SSH-Hardening setzt Schlüsselanmeldung ohne Passwort.", "SSH hardening sets key-only login."))
        if settings.get("hardening_autoremove"):
            print(tr("APT-Autoremove mit Purge ist aktiviert.", "APT autoremove with purge is enabled."))
        print(
            tr(
                "Bei Basisänderungen können Dienste neu gestartet werden. Kein Systemneustart im Ablauf.",
                "Baseline changes may restart services. The workflow does not reboot the system.",
            )
        )
    if core:
        print(
            tr(
                "CoreDC nur als Erstinstallation; AllSigned bleibt wirksam. Keine Library-/SQLite-Integration.",
                "CoreDC is for first-time installation only. AllSigned remains in effect. "
                "Library and SQLite integration are disabled.",
            )
        )
    print(
        tr(
            "Vorschau kontaktiert die ausgewählten Ziele; Rohdaten und Diffs werden nicht angezeigt.",
            "The preview contacts the selected targets; raw output and diffs are hidden.",
        )
    )
    for label, path in jobs:
        print(tr("Vorschau: {label}", "Preview: {label}", label=label), flush=True)
        if not runner.play(work, env, venv, path, hosts, check=True, credentials=credentials):
            print(tr("Keine Anwendung: Vorschau fehlgeschlagen.", "No changes applied: the preview failed."))
            return 1
    if args.check:
        return 0
    if (
        not sys.stdin.isatty()
        or input(tr("Zum Anwenden exakt APPLY eingeben: ", "Type APPLY exactly to apply the changes: ")) != "APPLY"
    ):
        print(tr("Keine Anwendung.", "No changes applied."))
        return 0
    for label, path in jobs:
        print(tr("Anwendung: {label}", "Applying: {label}", label=label), flush=True)
        if not runner.play(work, env, venv, path, hosts, check=False, credentials=credentials):
            print(
                tr(
                    "Anwendung gestoppt; frühere Änderungen können bereits wirksam sein.",
                    "Stopped applying changes; earlier changes may already be in effect.",
                )
            )
            return 1
        if path.name == "lynis.yml" and not _show_lynis(work, hosts):
            return 1
    return 0


def run(args: argparse.Namespace, code: Path, venv: Path) -> int:
    """Run an interactive plan and discard all temporary controller state."""
    try:
        parent, in_ram = runner.workspace_parent()
        if not in_ram:
            print(
                tr(
                    "Kein RAM-Arbeitsbereich verfügbar: Temporäre Dateien können auf dem Datenträger liegen. "
                    "Kennwörter werden nur an den Ansible-Prozess übergeben.",
                    "No RAM workspace is available: temporary files may be stored on disk. "
                    "Passwords are passed only to the Ansible process.",
                ),
                file=sys.stderr,
            )
        with tempfile.TemporaryDirectory(prefix="otf-", dir=parent) as directory:
            return _run(args, code.resolve(), venv.resolve(), Path(directory))
    except InvalidInput as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, KeyError, TypeError, json.JSONDecodeError):
        print(
            tr(
                "Der isolierte Wizard-Arbeitsbereich oder die geprüften Quellen konnten nicht benutzt werden.",
                "Could not use the isolated wizard workspace or the verified sources.",
            ),
            file=sys.stderr,
        )
        return 1
