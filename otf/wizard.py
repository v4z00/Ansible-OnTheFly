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

_FEATURES = (
    ("baseline", "Basispakete"),
    ("chrony", "Zeitzone / Chrony"),
    ("fail2ban", "Fail2ban"),
    ("motd", "MOTD"),
    ("ssh_hardening", "SSH-Hardening"),
    ("security_base", "Basis-Hardening"),
    ("accounting", "Audit / Accounting"),
    ("security_tools", "PAM- / Security-Werkzeuge"),
    ("lynis", "Lynis-Audit mit Auswertung"),
)
_REFERENCE = "descriptions/reference/settings/all_settings.example.yml"
_CATALOG = "update_check/settings_catalog.json"
_CORE = "playbooks/windows/core_dc/deploy.yml"
_CORE_CODE = r"C:\CoreDCSuite"
_CORE_STATE = r"C:\ProgramData\CoreDCSuite"
_DNS = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_WINDOWS_PATH = r"[A-Za-z]:\\(?:[\w .-]+\\)*[\w .-]+"


class InvalidInput(ValueError):
    """A fixed, safe explanation for invalid input or unavailable prerequisites."""


def arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--local", action="store_true", help="Nur dieses Linux-System (root)")
    parser.add_argument("--check", action="store_true", help="Nur Ansible-Vorschau")
    parser.add_argument("--hosts", help="Zielhosts, kommagetrennt")
    parser.add_argument("--port", help="SSH- oder WinRM-HTTPS-Port")
    parser.add_argument("--user", help="Anmeldebenutzer")
    parser.add_argument("--key", type=Path, help="Privater SSH-Schlüssel (nur Dateipfad)")
    parser.add_argument("--become", action="store_true", help="sudo-Kennwort für SSH abfragen")


def _ask(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{label}{suffix}: ").strip() or default


def _confirm(label: str, default: bool = False) -> bool:
    answer = _ask(f"{label} (ja/nein)", "ja" if default else "nein").lower()
    if answer not in {"ja", "nein", "j", "n"}:
        raise InvalidInput("Bitte ja oder nein eingeben.")
    return answer in {"ja", "j"}


def _password(label: str) -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            value = getpass(f"{label}: ")
    except GetPassWarning:
        raise InvalidInput("Kennworteingabe benötigt ein Terminal ohne Echo.") from None
    if not value or any(char in value for char in "\r\n\0"):
        raise InvalidInput("Ein gültiges Kennwort ist erforderlich.")
    return value


def _port(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= 65535:
        raise InvalidInput("Port muss zwischen 1 und 65535 liegen.")
    return int(value)


def _number(label: str, default: int, minimum: int, maximum: int) -> int:
    text = _ask(label, str(default))
    if not re.fullmatch(r"[0-9]{1,9}", text) or not minimum <= int(text) <= maximum:
        raise InvalidInput(f"Zahl muss zwischen {minimum} und {maximum} liegen.")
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
    raise InvalidInput("Ungültige Adresse; Kerberos benötigt einen DNS-FQDN.")


def _csv(value: str) -> list[str]:
    parts = [part.strip() for part in value.split(",")]
    if not all(parts):
        raise InvalidInput("Kommagetrennte Listen dürfen keine leeren Einträge enthalten.")
    return parts


def _file(value: str | Path, description: str) -> Path:
    path = Path(value).expanduser().resolve()
    if not path.is_file() or not os.access(path, os.R_OK):
        raise InvalidInput(f"{description}: lesbare lokale Datei erforderlich.")
    return path


def _json_file(path: Path, data: dict) -> None:
    # JSON is a YAML subset and preserves booleans, lists and numeric types.
    with path.open("x", encoding="utf-8") as output:
        json.dump(data, output, ensure_ascii=False, indent=2)
        output.write("\n")


def _secrets(path: Path, values: dict[str, str], windows: bool) -> None:
    with path.open("x", encoding="utf-8") as output:
        if values:
            if windows:
                output.write("windows_access:\n")
            for key, value in values.items():
                # The verified Ansible loader preserves explicitly unsafe strings
                # as untrusted data instead of interpreting any Jinja in them.
                output.write(f"{'  ' if windows else ''}{key}: !unsafe {json.dumps(value, ensure_ascii=False)}\n")
        else:
            output.write("{}\n")


def _catalog_defaults(code: Path) -> dict:
    fields = json.loads((code / _CATALOG).read_text(encoding="utf-8"))["fields"]
    return {
        name: entry["default"] for name, entry in fields.items()
        if not entry.get("example_only") and "default" in entry
    }


def _feature_selection(*, local: bool, password: bool) -> set[str]:
    available = {}
    for number, (feature, label) in enumerate(_FEATURES, 1):
        if feature == "ssh_hardening" and local:
            print(f"  {number}. {label} entfällt lokal: Allgm benötigt eine echte OpenSSH-Verbindung.")
        elif feature == "ssh_hardening" and password:
            print(f"  {number}. {label} entfällt beim Passwort-Login: für diese Aktion bitte per Schlüssel anmelden.")
        else:
            print(f"  {number}. {label}")
            available[str(number)] = feature
    print("  TANSS: Allgm enthält keinen TANSS-Export.")
    choice = _ask("b Basis, l Lynis, a alles, oder Aktionsnummern mit Leerzeichen", "b").lower()
    if choice == "b":
        return set(available.values()) - {"lynis"}
    if choice == "l":
        return {"lynis"}
    if choice == "a":
        return set(available.values())
    items = choice.split()
    if not items or len(set(items)) != len(items) or any(item not in available for item in items):
        raise InvalidInput("Bitte eindeutige, verfügbare Aktionsnummern verwenden.")
    return {available[item] for item in items}


def _linux_settings(defaults: dict, selected: set[str], target_type: str, port: int) -> dict:
    settings = {}
    if "baseline" in selected:
        packages = defaults["base_packages"]
        if not isinstance(packages, list) or not packages or not all(isinstance(item, str) for item in packages):
            raise InvalidInput("Allgm-Katalog enthält keine gültige Basispaketliste.")
        chosen = _csv(_ask("Basispakete, kommagetrennt", ",".join(packages)))
        if len(set(chosen)) != len(chosen) or any(item not in packages for item in chosen):
            raise InvalidInput("Nur eindeutige Pakete aus der geprüften Allgm-Liste auswählen.")
        settings["base_packages"] = chosen
    if "chrony" in selected:
        zone = _ask("IANA-Zeitzone", defaults["system_timezone"])
        if not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", zone):
            raise InvalidInput("Ungültige Zeitzone.")
        settings["system_timezone"] = zone
        if target_type != "lxc":
            sources = [_address(item) for item in _csv(
                _ask("NTP-Quellen, kommagetrennt", ",".join(defaults["chrony_ntp_servers"]))
            )]
            use_pool = _confirm("Quellen als NTP-Pools verwenden?", default=True)
            settings.update(chrony_ntp_pools=sources if use_pool else [],
                            chrony_ntp_servers=[] if use_pool else sources,
                            chrony_prefer_default_gateway=False)
    if "fail2ban" in selected:
        additional = _ask("Zusätzliche vertrauenswürdige IPs/Netze, kommagetrennt (optional)")
        exceptions = list(defaults["fail2ban_ignoreip"])
        if additional:
            try:
                exceptions.extend(str(ip_network(item) if "/" in item else ip_address(item))
                                  for item in _csv(additional))
            except ValueError:
                raise InvalidInput("Ungültige oder nicht kanonische Fail2ban-IP/-Netzangabe.") from None
        settings.update(fail2ban_ignoreip=list(dict.fromkeys(exceptions)), fail2ban_ssh_port=port,
                        fail2ban_enable_notifications=False, fail2ban_enable_ticket_notifications=False,
                        fail2ban_enable_postfix_jail=False, fail2ban_proxmox_ve_hosts=[],
                        fail2ban_proxmox_backup_hosts=[])
        for key, label in (("fail2ban_bantime", "Ban-Dauer"), ("fail2ban_findtime", "Zeitfenster")):
            duration = _ask(label, defaults[key])
            if not re.fullmatch(r"[1-9][0-9]{0,8}[smhdw]?", duration):
                raise InvalidInput("Zeitwert wie 600, 10m oder 1h erforderlich.")
            settings[key] = duration
        settings["fail2ban_maxretry"] = _number("Fehlversuche", defaults["fail2ban_maxretry"], 1, 1000)
    if "motd" in selected:
        settings.update(site_name=_ask("MOTD: Umgebung", "IT"),
                        site_managed_by=_ask("MOTD: Verwaltet durch", "IT-Administration"),
                        motd_hap=_ask("MOTD: Hauptansprechpartner (optional)"))
        for text in settings["site_name"], settings["site_managed_by"], settings["motd_hap"]:
            if not re.fullmatch(r"[\w .,@()+/-]{0,120}", text):
                raise InvalidInput("MOTD erlaubt nur Text ohne Shell- oder Template-Sonderzeichen.")
        settings["motd_show_hap"] = bool(settings["motd_hap"])
    if "ssh_hardening" in selected:
        for key in ("ssh_max_sessions", "ssh_client_alive_interval", "ssh_client_alive_count_max",
                    "ssh_rollback_timeout_seconds"):
            settings[key] = defaults[key]
        settings.update(
            ansible_auth_mode="key_only", ssh_permit_root_login="prohibit-password",
            ssh_breakglass_enabled=False, ssh_tcp_forwarding_hosts=[],
            ssh_max_auth_tries=_number("SSH: MaxAuthTries", defaults["ssh_max_auth_tries"], 1, 100),
            ssh_allow_tcp_forwarding=_confirm("SSH: TCP-Forwarding erlauben?"),
        )
    if "security_base" in selected:
        for key, label in (("hardening_pass_max_days", "Maximales Passwortalter in Tagen"),
                           ("hardening_pass_min_days", "Minimales Passwortalter in Tagen"),
                           ("hardening_pass_warn_age", "Passwortwarnfrist in Tagen")):
            settings[key] = _number(label, defaults[key], 0, 99999)
        if settings["hardening_pass_min_days"] > settings["hardening_pass_max_days"]:
            raise InvalidInput("Minimales Passwortalter darf das maximale nicht überschreiten.")
        settings.update(hardening_umask=defaults["hardening_umask"],
                        hardening_autoremove=_confirm("APT: Verwaiste Pakete und alte Kernel mit Purge entfernen?"))
    return settings


def _windows_path(label: str, default: str) -> str:
    path = _ask(label, default).rstrip("\\")
    if not re.fullmatch(_WINDOWS_PATH, path) or any(
        part in {".", ".."} or part.endswith((".", " ")) for part in path[3:].split("\\")
    ):
        raise InvalidInput("Für Windows ist ein absolutes lokales Unterverzeichnis erforderlich.")
    return path


def _windows_settings(work: Path, port: int, kerberos: bool, core: bool) -> dict:
    connection = {"port": port, "certificate_validation": "validate", "transport": "ntlm"}
    ca = _ask("CA-Datei für WinRM-HTTPS (leer = Standardvertrauen)")
    if ca:
        shutil.copyfile(_file(ca, "WinRM-CA"), work / "winrm-ca.pem")
        connection["ca_trust_path"] = str(work / "winrm-ca.pem")
    if kerberos:
        connection.update(transport="kerberos", kinit_mode="managed")
        config = _ask("Kerberos-Konfiguration", "/etc/krb5.conf")
        shutil.copyfile(_file(config, "Kerberos-Konfiguration"), work / "krb5.conf")
    script_root = _windows_path("Windows-Codeverzeichnis", r"C:\Scripte")
    state_root = _windows_path("Windows-Zustandsverzeichnis", r"C:\ProgramData\ScriptJobs")
    roots = [script_root, state_root]
    if core:
        roots.extend((_CORE_CODE, _CORE_STATE))
    lowered = sorted(path.lower().split("\\") for path in roots)
    if any(left == right[:len(left)] for left, right in pairwise(lowered)):
        raise InvalidInput("Windows-Code- und Zustandsverzeichnisse müssen getrennt sein.")
    settings = {
        "windows_connection": connection, "windows_script_root": script_root,
        "windows_state_root": state_root, "windows_base_script_library": False,
        "windows_fluent_bit_enabled": False, "winrm_gpo_enabled": False,
        "windows_telegraf_manage": False, "windows_firewall_rules": [],
    }
    if _confirm("Windows-Zeitzone setzen?"):
        zone = _ask("Windows-Zeitzone", "W. Europe Standard Time")
        if not re.fullmatch(r"[\w .+-]{1,100}", zone):
            raise InvalidInput("Ungültige Windows-Zeitzone.")
        settings.update(windows_bootstrap_set_timezone=True, windows_timezone=zone)
    if core:
        settings.update(core_dc_root=_CORE_CODE, core_dc_state_root=_CORE_STATE,
                        core_dc_integration=False, core_dc_health_schedule_enabled=False,
                        core_dc_adopt_existing_task=False,
                        core_dc_autostart=_confirm("CoreDC: interaktiven Admin-Logon-Autostart einrichten?"))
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
            print(f"  {host}: kein gültiger neuer Lynis-Bericht.")
            success = False
        else:
            print(f"  {host}: Lynis-Index {score}/100; {warnings_count} Warnung(en).")
    return success


def _configure_ssh(work: Path, env: dict[str, str], key: Path | None, password: bool) -> None:
    known_hosts = _ask("Geprüfte SSH-known_hosts-Datei", str(Path.home() / ".ssh/known_hosts"))
    shutil.copyfile(_file(known_hosts, "SSH-Hostschlüssel"), work / "known_hosts")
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
            raise InvalidInput("Aktiver SSH-Agent oder expliziter SSH-Schlüssel erforderlich.")
        env["SSH_AUTH_SOCK"] = agent
    if key:
        config.append("  IdentitiesOnly yes")
    (work / "ssh.conf").write_text("\n".join(config) + "\n", encoding="utf-8")
    # Do not leave an SSH multiplexing process behind after Ansible exits.
    env["ANSIBLE_SSH_ARGS"] = f"-F {work / 'ssh.conf'} -o ControlMaster=no -o ControlPath=none"
    env["ANSIBLE_REMOTE_TEMP"] = "/tmp"


def _run(args: argparse.Namespace, code: Path, venv: Path, work: Path) -> int:
    local = args.local
    if local and (platform.system() != "Linux" or os.geteuid() != 0):
        raise InvalidInput("Der lokale Modus benötigt eine Linux-root-Konsole.")
    if local and (args.hosts or args.user or args.key or args.become or args.addon):
        raise InvalidInput("Lokaler Modus akzeptiert keine Remote-Ziele, Anmeldedaten oder Windows-Add-ons.")
    family = "linux" if local else _ask("Zielplattform (linux/windows)", "linux").lower()
    if family not in {"linux", "windows"}:
        raise InvalidInput("Zielplattform muss linux oder windows sein.")
    windows = family == "windows"
    kerberos = windows and args.kerberos
    if windows and (args.key or args.become):
        raise InvalidInput("WinRM akzeptiert weder einen SSH-Schlüssel noch sudo.")
    if args.addon and (not windows or set(args.addon) != {"CoreDC"}):
        raise InvalidInput("CoreDC ist nur für Windows-Domänencontroller verfügbar.")
    core = windows and "CoreDC" in args.addon
    if core and not (code / _CORE).is_file():
        raise InvalidInput("Das geprüfte CoreDC-Add-on ist nicht eingehängt.")
    if not (code / _REFERENCE).is_file() or not (code / _CATALOG).is_file():
        raise InvalidInput("Die geprüfte Allgm-Settings-Referenz und der Katalog fehlen.")

    addresses = ["dieses System"] if local else [
        _address(value, fqdn=kerberos) for value in _csv(args.hosts or _ask("Zielhosts, kommagetrennt"))
    ]
    if len(set(addresses)) != len(addresses) or (core and len(addresses) != 1):
        raise InvalidInput("Eindeutige Ziele erforderlich; CoreDC setzt genau einen Pilot-DC voraus.")
    hosts = {f"otf_{number}": host for number, host in enumerate(addresses, 1)}
    port = _port(args.port or ("5986" if windows else "22"))
    if not local and not args.port:
        port = _port(_ask("WinRM-HTTPS-Port" if windows else "SSH-Port", str(port)))

    env = runner.environment(work, code, venv)
    secrets = {}
    settings = {"features": dict.fromkeys((feature for feature, _ in _FEATURES), False)}
    settings["features"].update(rsyslog=False, checkmk=False, kerberos=kerberos, telegraf=False)
    jobs = []
    connection = {}
    group = "all_windows_systems" if windows else "all_linux_systems"
    if windows:
        user = args.user or _ask("WinRM-Benutzer (Kerberos: Benutzer@REALM)" if kerberos else "WinRM-Benutzer")
        valid_user = re.fullmatch(r"[\w.$-]+(?:[@\\][\w.$-]+)?", user)
        if not valid_user or (kerberos and "@" not in user):
            raise InvalidInput("WinRM benötigt einen gültigen Benutzer; Kerberos benötigt einen UPN.")
        if kerberos and not shutil.which("kinit", path=env["PATH"]):
            raise InvalidInput("Für WinRM mit Kerberos wird kinit benötigt.")
        settings.update(_windows_settings(work, port, kerberos, core))
        if kerberos:
            connection["ansible_winrm_kinit_env_vars"] = ["KRB5_CONFIG", "HOME", "TMPDIR", "XDG_CONFIG_HOME"]
        secrets["user"] = user
        if core:
            print(f"CoreDC-Erstinstallation auf {addresses[0]}: {_CORE_CODE} und {_CORE_STATE}.")
            if not _confirm("Pilot-DC und freie Erstinstallationspfade geprüft?"):
                print("Abbruch vor der CoreDC-Vorschau.")
                return 0
        jobs.append(("Windows-Basis", code / "playbooks/windows/base.yml"))
        if core:
            jobs.append(("CoreDC", code / _CORE))
    else:
        target_type = _ask("Zieltyp (vm/lxc)", "vm").lower()
        if target_type not in {"vm", "lxc"}:
            raise InvalidInput("Zieltyp muss vm oder lxc sein.")
        use_password = False
        if local:
            connection.update(ansible_connection="local", ansible_become=False,
                              ansible_python_interpreter="/usr/bin/python3")
            env["ANSIBLE_REMOTE_TEMP"] = str(work / "tmp")
        else:
            user = args.user or _ask("SSH-Benutzer", "root")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user):
                raise InvalidInput("Ungültiger SSH-Benutzer.")
            key = _file(args.key, "SSH-Schlüssel") if args.key else None
            use_password = key is None and _confirm("SSH: Passwort statt SSH-Agent verwenden?")
            if not use_password and key is None:
                key_path = _ask("SSH-Schlüsseldatei (leer = SSH-Agent)")
                if key_path:
                    key = _file(key_path, "SSH-Schlüssel")
            _configure_ssh(work, env, key, use_password)
            connection.update(ansible_connection="ssh", ansible_port=port, ansible_user=user)
            if key:
                if "{{" in str(key) or "{%" in str(key) or "{#" in str(key):
                    raise InvalidInput("SSH-Schlüsselpfad enthält Template-Sonderzeichen.")
                connection["ansible_ssh_private_key_file"] = str(key)
        selected = _feature_selection(local=local, password=use_password)
        if local and "fail2ban" in selected and not args.port:
            port = _port(_ask("Port des lokalen SSH-Dienstes für Fail2ban", str(port)))
        settings["features"].update(dict.fromkeys(selected, True))
        settings.update(_linux_settings(_catalog_defaults(code), selected, target_type, port))
        if target_type == "lxc":
            settings["proxmox_type"] = "lxc"
        settings["controller_report_dir"] = str(work / "reports")
        if selected - {"lynis"}:
            labels = ", ".join(label for feature, label in _FEATURES if feature in selected - {"lynis"})
            jobs.append((labels, code / "playbooks/base.yml"))
        if "lynis" in selected:
            jobs.append(("Lynis-Audit", code / "playbooks/lynis.yml"))
        if use_password:
            secrets["ansible_password"] = _password("SSH-Kennwort")
        if not local and (args.become or (user != "root" and _confirm("sudo-Kennwort abfragen?"))):
            secrets["ansible_become_password"] = _password("sudo-Kennwort")
    if any(not path.is_file() for _, path in jobs):
        raise InvalidInput("Ein ausgewähltes Playbook fehlt im geprüften Quellstand.")
    if windows:
        secrets["password"] = _password("WinRM-Kennwort")

    inventory = work / "inventory"
    group_vars = inventory / "group_vars" / "all"
    group_vars.mkdir(parents=True, mode=0o700)
    children = {
        group: {"hosts": {alias: {"ansible_host": address} if not local else {}
                          for alias, address in hosts.items()}, "vars": connection},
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
    _secrets(group_vars / "secrets.yml", secrets, windows)

    transport = "lokal" if local else "SSH"
    if windows:
        transport = "WinRM HTTPS " + ("Kerberos" if kerberos else "NTLM")
    endpoint = transport if local else f"{transport}, Port {port}"
    print(f"Ziele: {', '.join(hosts.values())}. Verbindung: {endpoint}.")
    print(f"Aktionen: {'; '.join(label for label, _ in jobs)}.")
    if windows:
        print(f"Windows-Code: {settings['windows_script_root']}; Status: {settings['windows_state_root']}.")
        if settings.get("windows_bootstrap_set_timezone"):
            print(f"Windows-Zeitzone: {settings['windows_timezone']}.")
    else:
        if settings.get("features", {}).get("ssh_hardening"):
            print("SSH-Hardening setzt Schlüsselanmeldung ohne Passwort.")
        if settings.get("hardening_autoremove"):
            print("APT-Autoremove mit Purge ist aktiviert.")
        print("Bei Basisänderungen können Dienste neu gestartet werden. Kein Systemneustart im Ablauf.")
    if core:
        print("CoreDC nur als Erstinstallation; AllSigned bleibt wirksam. Keine Library-/SQLite-Integration.")
    print("Vorschau kontaktiert die ausgewählten Ziele; Rohdaten und Diffs werden nicht angezeigt.")
    for label, path in jobs:
        print(f"Vorschau: {label}", flush=True)
        if not runner.play(work, env, venv, path, hosts, check=True):
            print("Keine Anwendung: Vorschau fehlgeschlagen.")
            return 1
    if args.check:
        return 0
    if not sys.stdin.isatty() or input("Zum Anwenden exakt APPLY eingeben: ") != "APPLY":
        print("Keine Anwendung.")
        return 0
    for label, path in jobs:
        print(f"Anwendung: {label}", flush=True)
        if not runner.play(work, env, venv, path, hosts, check=False):
            print("Anwendung gestoppt; frühere Änderungen können bereits wirksam sein.")
            return 1
        if path.name == "lynis.yml" and not _show_lynis(work, hosts):
            return 1
    return 0


def run(args: argparse.Namespace, code: Path, venv: Path) -> int:
    """Run an interactive plan and discard all temporary controller state."""
    try:
        # A short path leaves room for OpenSSH's Unix control socket.
        with tempfile.TemporaryDirectory(prefix="otf-", dir="/tmp") as directory:
            return _run(args, code.resolve(), venv.resolve(), Path(directory))
    except InvalidInput as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, KeyError, TypeError, json.JSONDecodeError):
        print("Der isolierte Wizard-Arbeitsbereich oder die geprüften Quellen konnten nicht benutzt werden.",
              file=sys.stderr)
        return 1
