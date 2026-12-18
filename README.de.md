# Ansible On The Fly

[English](README.md) | [Deutsch](README.de.md)

Ansible-Läufe ohne dauerhaft eingerichteten Controller. Lizenz: [MIT](LICENSE).

## Start

Auf [GitHub](https://github.com/v4z00/Ansible-OnTheFly/tree/main) den Branch `main` öffnen, **Code → Download ZIP** wählen und das Archiv entpacken. Zum Herunterladen ist kein Git nötig. Die Befehle im entpackten Projektordner ausführen.

- **macOS:** `Ansible-OnTheFly.command` im Finder doppelklicken oder `./start.sh` im Terminal ausführen. Fehlen die Ausführungsrechte, im Terminal `chmod +x Ansible-OnTheFly.command start.sh` ausführen.
- **Debian:** `./start.sh` im Terminal ausführen. Die Pakete `python3`, `python3-venv` und `openssh-client` bereitstellen.
- **Windows 10/11:** `.\start.ps1` in PowerShell ab 5.1 ausführen. Der Starter nutzt Debian unter WSL. Die WSL-Einrichtung kann eine UAC-Bestätigung erfordern. Falls Windows einen Neustart verlangt, nach ausdrücklicher Freigabe manuell neu starten und den Starter erneut aufrufen. Bei der Debian-Ersteinrichtung (OOBE) einen regulären Linux-Benutzer anlegen und mit `exit` zum Starter zurückkehren. Fehlen Debian-Pakete, aktualisiert der Starter online die Paketlisten (`apt-get update`), simuliert die Installation und führt `apt-get install` nur aus, wenn keine bereits installierten Pakete geändert oder entfernt würden. Sind alle benötigten Pakete vorhanden, braucht APT keinen Netzzugriff.

Die Shell-Starter benötigen Python 3.11–3.13 mit `venv` und OpenSSH.

## Sprache

Deutsch (`de`) ist der Standard. `--lang en` wählt Englisch, `--lang de` Deutsch. Alternativ `CONTROLLER_LANG=en` setzen. Eine explizite Kommandozeilenoption hat Vorrang vor der Umgebungsvariable. Beispiele:

| Startweg | Beispiel |
|---|---|
| Shell, Englisch | `./start.sh --lang en` |
| Shell, Deutsch | `./start.sh --lang de` |
| Shell, Englisch über die Umgebung | `CONTROLLER_LANG=en ./start.sh` |
| macOS-`.command` im Terminal, Englisch | `./Ansible-OnTheFly.command --lang en` |
| PowerShell, Englisch | `.\start.ps1 -Lang en` |

Im englischen Dialog mit `yes` oder `no` antworten, im deutschen mit `ja` oder `nein`. Die Ausführungsbestätigung lautet in beiden Sprachen exakt `APPLY`. Kundendaten wie Hostnamen, Benutzernamen und Kennwörter interaktiv eingeben. Keine Kundendaten als Befehlsargumente übergeben oder im Shell-Verlauf hinterlegen. Kennwörter fragt der Wizard ohne Echo ab.

## Vorbereiten und offline starten

Mit Internetzugang Code und Runtime für die gewünschte Auswahl vorbereiten. `--prepare` bzw. `-Prepare` beendet den Starter ohne Wizard:

| Plattform | Vorbereiten mit CoreDC | Offline starten mit CoreDC |
|---|---|---|
| macOS / Debian | `./start.sh --prepare --addon CoreDC` | `./start.sh --addon CoreDC` |
| Windows | `.\start.ps1 -Prepare -Addon CoreDC` | `.\start.ps1 -Addon CoreDC` |

Ohne CoreDC die Add-on-Option bei beiden Aufrufen weglassen. Für Kerberos bei **beiden** Aufrufen `--kerberos` bzw. `-Kerberos` ergänzen. Zum Offline-Einsatz dieselbe Quellen- und Runtime-Auswahl verwenden und `--prepare` bzw. `-Prepare` weglassen.

Live wird ausschließlich `main` aus `v4z00/Ansible-Allgm` verwendet, optional ergänzt um `main` aus `v4z00/Windows-Core-DC`. `SHA256SUMS.json` prüft die Integrität des geladenen Stands. Das Manifest stammt aus derselben Quelle und bietet keine unabhängige Signatur.

Ist GitHub nicht erreichbar, verwendet der Starter je Auswahl den zuletzt geprüften Stand mit passender Runtime aus `~/.local/share/ansible-otf`. Vorbereitung und Lauf brauchen denselben Benutzer-Cache; unter Windows gilt das Home-Verzeichnis in WSL. Offline muss die Verbindung zu den Zielhosts weiterhin verfügbar sein.

## Ziele und Verbindungen

- **Linux per SSH:** Mehrere Hosts (VMs oder LXC), Features 1–8 und Lynis. Hostkey-Fingerprints vorab über einen vertrauenswürdigen Weg prüfen und im Wizard die passende `known_hosts`-Datei angeben (Standard: `~/.ssh/known_hosts`). Der Wizard kopiert sie für den Lauf; unbekannte oder abweichende Hostschlüssel werden abgewiesen. SSH-Hardening erfordert Schlüsselanmeldung; der SSH-Rollback setzt eine echte OpenSSH-Verbindung voraus.
- **Linux lokal:** `--local` benötigt Linux und Root-Rechte. Unter Windows führt `-Local` den Lauf als Root in Debian unter WSL aus und verändert diese Distribution. Der lokale Modus bietet kein SSH-Hardening und akzeptiert keine Remote-Ziele oder Windows-Add-ons.
- **Windows per WinRM:** WinRM über HTTPS mit Zertifikatsprüfung und NTLM oder optional Kerberos. Bei eigener Zertifizierungsstelle im Wizard die CA-Datei angeben. Für Kerberos sind ein DNS-FQDN als Ziel, `Benutzer@REALM`, eine passende `krb5.conf` und `kinit` nötig. Zum Aufbau der Kerberos-Runtime werden außerdem ein Compiler, Python- und Kerberos-Header benötigt (Debian: `build-essential`, `python3-dev`, `libkrb5-dev`, `krb5-user` für `kinit`).
- **CoreDC:** Nur als Erstinstallation auf genau einem Pilot-Domänencontroller. Vorab prüfen, ob der Zielhost der vorgesehene Pilot-DC ist und die angezeigten Installationspfade frei sind. Beides im Wizard bestätigen. `AllSigned` bleibt wirksam; keine SQLite-Integration.
- **Weitere Grenzen:** Allgm `main` enthält keinen TANSS-Export. Ein Selfrunner ist nicht eingebettet.

## Vorschau und Grenzen

Die Vorschau kontaktiert die Zielhosts im Ansible-Check-Modus. `--check` bzw. `-Check` beendet den Lauf nach der Vorschau; ihre Aussagekraft hängt von der Check-Mode-Unterstützung der Tasks ab. Zum Anwenden im interaktiven Lauf nach erfolgreicher Vorschau exakt `APPLY` eingeben.

Inventar, Laufdaten und Reports sind temporär; Lynis-Ergebnisse werden im Terminal zusammengefasst. Änderungen können bei einem Fehler teilweise wirksam bleiben. Bei `SIGKILL` oder Stromausfall ist das Aufräumen nicht garantiert.

## Entwicklung

Im Projektverzeichnis die Hooks konfigurieren. Für die Manifestgenerierung zuerst die vorgesehenen Änderungen stagen; `--index` liest diesen Stand. Danach das erzeugte Manifest stagen und die Tests mit installiertem `pytest` ausführen:

```sh
git config core.hooksPath .githooks
python3 manifest.py generate --index > SHA256SUMS.json
git add SHA256SUMS.json
python -m pytest
```
