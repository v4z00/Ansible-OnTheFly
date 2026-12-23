# Ansible On The Fly

[Deutsch](README.md) | [English](README.en.md)

Ansible-Läufe ohne dauerhaft eingerichteten Controller. Lizenz: [MIT](LICENSE).

## Start

Auf [GitHub](https://github.com/v4z00/Ansible-OnTheFly/tree/main) den Branch `main` öffnen, **Code → Download ZIP** wählen und das Archiv entpacken. Zum Herunterladen ist kein Git nötig. Die Befehle im entpackten Projektordner ausführen.

- **macOS:** `Ansible-OnTheFly.command` im Finder doppelklicken oder `./start.sh` im Terminal ausführen. Fehlen die Ausführungsrechte, im Terminal `chmod +x Ansible-OnTheFly.command start.sh` ausführen.
- **Debian:** `./start.sh` im Terminal ausführen. Die Pakete `python3`, `python3-venv`, `openssh-client` und `git` bereitstellen.
- **Windows 10/11:** `.\start.ps1` in PowerShell ab 5.1 ausführen. Der Starter nutzt Debian unter WSL. Die WSL-Einrichtung kann eine UAC-Bestätigung erfordern. Falls Windows einen Neustart verlangt, nach ausdrücklicher Freigabe manuell neu starten und den Starter erneut aufrufen. Bei der Debian-Ersteinrichtung (OOBE) einen regulären Linux-Benutzer anlegen und mit `exit` zum Starter zurückkehren. Fehlen Debian-Pakete, aktualisiert der Starter online die Paketlisten (`apt-get update`), simuliert die Installation und führt `apt-get install` nur aus, wenn keine bereits installierten Pakete geändert oder entfernt würden. Sind alle benötigten Pakete vorhanden, braucht APT keinen Netzzugriff.

Die Shell-Starter benötigen Python 3.11–3.13 mit `venv` und OpenSSH. Für signierte Quellen sind `ssh-keygen` mit Unterstützung für `-Y verify` und Git erforderlich. Git bindet das Manifest an den signierten Commit; zum ZIP-Download des Starters ist es weiterhin nicht nötig.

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

Zuerst mit Internetzugang Code und Runtime für die gewünschte Auswahl vorbereiten. `--prepare` bzw. `-Prepare` muss mit Exitcode 0 enden; es öffnet den Wizard nicht. Erst danach den Starter ohne diese Option offline aufrufen. Beispiel für Stable ohne Add-ons oder Kerberos:

```sh
# Online vorbereiten:
./start.sh --prepare --channel stable --lang de
# Offline erstmals starten:
./start.sh --channel stable --lang de
```

Mit CoreDC:

| Plattform | Vorbereiten mit CoreDC | Offline starten mit CoreDC |
|---|---|---|
| macOS / Debian | `./start.sh --prepare --addon CoreDC` | `./start.sh --addon CoreDC` |
| Windows | `.\start.ps1 -Prepare -Addon CoreDC` | `.\start.ps1 -Addon CoreDC` |

Für Kerberos bei **beiden** Aufrufen `--kerberos` bzw. `-Kerberos` ergänzen.

Für Offline-Läufe denselben signierten Kanal, dieselbe Add-on-Auswahl und denselben Benutzer-Cache unter `~/.local/share/ansible-otf` verwenden. Die Runtime liegt getrennt nach Kanal unter `runtimes/stable` bzw. `runtimes/staging`; der Entwicklungsmodus verwendet ein temporäres Verzeichnis. Unter Windows gilt das Home-Verzeichnis in WSL. Ein Alt-Cache aus dem bisherigen `main`-Verfahren gilt nicht als verifizierter Stand. Den gewünschten Kanal mit Internetzugang neu vorbereiten. Die Zielhosts müssen beim Offline-Lauf weiterhin erreichbar sein.

### HTTPS-Ziele für die Vorbereitung

Für den Starter `https_proxy` oder `HTTPS_PROXY` setzen, falls der Zugang
über einen Proxy läuft. Für den Stable-Lauf ohne Add-ons oder Kerberos
werden diese HTTPS-Ziele (TCP 443) verwendet:

| Schritt | Ziele und Zweck |
|---|---|
| Starter-ZIP, falls noch nicht vorhanden | `github.com` und `codeload.github.com` für den Download über GitHub; nicht Teil von `--prepare`. |
| Signiertes Quellrelease | `api.github.com` für Tag- und Commit-Daten, `codeload.github.com` für das Quellarchiv. Die Signatur wird lokal geprüft. |
| Manifestnachweis | Separater Git-HTTPS-Fetch an `github.com`, der das Manifest an den signierten Commit bindet. |
| Python-Runtime | `pypi.org` für den Index, `files.pythonhosted.org` für die Wheels aus `requirements-controller.txt`. |
| Galaxy-Collections | `galaxy.ansible.com` und das jeweilige Auslieferungsziel für die Archive aus `collections.lock.json`. Beispiel vom 24.12.2026: `checkmk.general` 8.5.1 wurde auf `ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com` weitergeleitet. Das Ziel kann sich ändern. |

Der separate Git-Fetch verwendet dieselbe HTTPS-Proxy-Auswahl und
`no_proxy`/`NO_PROXY`-Ausnahmen wie die Python-HTTPS-Abrufe. Wenn der
Manifestabruf scheitert, Proxy, Ausnahmen und Erreichbarkeit von
`github.com` prüfen; globale Git-Einstellungen sind dafür nicht nötig.
Bei `CONNECT 403` für ein Galaxy-Archiv kann der Proxy das Weiterleitungsziel
ablehnen: das konkrete Ziel ermitteln, gegen den gelockten Artefaktabruf
prüfen und nur den einzelnen benötigten Host freigeben lassen. TLS-,
Signatur- und Hashprüfungen bleiben aktiv.

## Vertrauen

Das Vertrauen beginnt bei der OnTheFly-Installation selbst. Vor dem ersten Start die Herkunft und Integrität des Starters einschließlich der mitgelieferten `trust/`-Dateien separat prüfen. Diese Dateien legen fest, welchen Signaturschlüsseln der Starter vertraut.

| Auswahl | Quelle | Beispiele |
|---|---|---|
| Stable (Standard) | Jeweils jüngstes passendes Tag `vX.Y.Z` aus `v4z00/Ansible-Allgm` und bei gewähltem CoreDC aus `v4z00/Windows-Core-DC`, sofern die erwartete Stable-Signatur gültig ist. | `./start.sh` · `.\start.ps1` |
| Staging | Jeweils jüngstes passendes Test-Tag `staging/vX.Y.Z-test.N`; zugelassen ist dafür der Staging-Schlüssel. | `./start.sh --channel staging` · `.\start.ps1 -Channel staging` |
| Entwicklung | `main` ohne Signaturprüfung, nur für Entwicklung. Code und Runtime sind temporär; kein persistenter Cache, kein Offline-Fallback und keine Vorbereitung mit `--prepare` bzw. `-Prepare`. | `./start.sh --unverified-main` · `.\start.ps1 -UnverifiedMain` |

Die Kanäle betreffen die geladenen Quellpakete. Der Entwicklungsbranch
`staging` des OnTheFly-Starters ändert den gewählten Quellkanal nicht und
erzeugt keine Release-Tags.

### Online- und Offline-Prüfung

1. Über die GitHub-Tag-API je Quellpaket das jüngste zum Kanal passende Tag ermitteln. Die SSH-Signatur seines Tag-Objekts mit `ssh-keygen -Y verify -n git` gegen die für den Kanal freigegebenen Schlüssel und die Sperrliste prüfen. Fehlt die erwartete Signatur, ist sie ungültig oder stammt sie von einem nicht zugelassenen oder gesperrten Schlüssel, bricht der Starter ab. Er weicht weder auf ein älteres Tag noch auf den Offline-Cache aus.
2. Erst nach gültiger Signatur den im Tag referenzierten Commit prüfen. Mit Git sicherstellen, dass `SHA256SUMS.json` genau zu diesem Commit gehört; anschließend die geladenen Dateien anhand des Manifests prüfen.
3. Mindestversion und Rückrollschutz pro Kanal anwenden. Ein gültig signierter älterer Stand darf den für diesen Kanal bereits akzeptierten Stand nicht zurücksetzen.
4. Offline den gespeicherten Stand erneut verifizieren: signiertes Tag, Commit, Signaturschlüssel-Fingerprint und Manifestbindung gegen die aktuelle Vertrauensregel prüfen. Nur einen weiterhin zulässigen Stand mit passender Runtime verwenden.

### Vertrauensdaten pflegen

- `trust/allowed_signers`: Nur freigegebene öffentliche Signaturschlüssel eintragen. Schlüssel dem jeweiligen Paket und Kanal nach der Vertrauensregel zuordnen. Fingerprints vor Übernahme über einen unabhängigen, vertrauenswürdigen Weg bestätigen.
- `trust/policy.json`: Pro Quellpaket steht `origin` für die erwartete Git-Repository-URL. Je Kanal benennt `principal` die erwartete SSH-Signaturidentität in `allowed_signers` (z. B. `allgm-stable`), und `minimum` legt das älteste zulässige Tag fest. Bei Schlüsselrotation den neuen Fingerprint unabhängig prüfen, die Vertrauensregel abgestimmt aktualisieren und festlegen, ab wann der alte Schlüssel nicht mehr zugelassen ist.
- `trust/revoked`: Gesperrte Schlüssel als öffentliche OpenSSH-Schlüssel oder in einer OpenSSH Key Revocation List (KRL) hinterlegen. Gesperrte Schlüssel dürfen auch bei erneuter Offline-Prüfung nicht akzeptiert werden.
- Nach Änderungen an den Vertrauensdateien das Projektmanifest `SHA256SUMS.json` wie unter [Entwicklung](#entwicklung) neu erzeugen. Private Schlüssel gehören weder ins Repository noch in das Manifest.

## Ziele und Verbindungen

- **Linux per SSH:** Mehrere Hosts (VMs oder LXC), Features 1–8 und Lynis. Hostkey-Fingerprints vorab über einen vertrauenswürdigen Weg prüfen und im Wizard die passende `known_hosts`-Datei angeben (Standard: `~/.ssh/known_hosts`). Der Wizard kopiert sie für den Lauf; unbekannte oder abweichende Hostschlüssel werden abgewiesen. SSH-Hardening erfordert Schlüsselanmeldung; der SSH-Rollback setzt eine echte OpenSSH-Verbindung voraus.
- **Linux lokal:** `--local` benötigt Linux und Root-Rechte. Unter Windows führt `-Local` den Lauf als Root in Debian unter WSL aus und verändert diese Distribution. Der lokale Modus bietet kein SSH-Hardening und akzeptiert keine Remote-Ziele oder Windows-Add-ons.
- **Windows per WinRM:** WinRM über HTTPS mit Zertifikatsprüfung und NTLM oder optional Kerberos. Bei eigener Zertifizierungsstelle im Wizard die CA-Datei angeben. Für Kerberos sind ein DNS-FQDN als Ziel, `Benutzer@REALM`, eine passende `krb5.conf` und `kinit` nötig. Zum Aufbau der Kerberos-Runtime werden außerdem ein Compiler, Python- und Kerberos-Header benötigt (Debian: `build-essential`, `python3-dev`, `libkrb5-dev`, `krb5-user` für `kinit`).
- **CoreDC:** Nur als Erstinstallation auf genau einem Pilot-Domänencontroller. Vorab prüfen, ob der Zielhost der vorgesehene Pilot-DC ist und die angezeigten Installationspfade frei sind. Beides im Wizard bestätigen. `AllSigned` bleibt wirksam; keine SQLite-Integration.
- **Weitere Grenzen:** Ansible-OnTheFly bietet keinen TANSS-Export. Ein Selfrunner ist nicht eingebettet.

## Vorschau und Grenzen

Die Vorschau kontaktiert die Zielhosts im Ansible-Check-Modus. `--check` bzw. `-Check` beendet den Lauf nach der Vorschau; ihre Aussagekraft hängt von der Check-Mode-Unterstützung der Tasks ab. Zum Anwenden im interaktiven Lauf nach erfolgreicher Vorschau exakt `APPLY` eingeben.

Änderungen können bei einem Fehler teilweise wirksam bleiben.

## Laufdaten und Kennwörter

Der Wizard legt pro Lauf einen privaten Arbeitsordner mit Modus `0700` an. Er prüft die Elternpfade auf kurze Länge, sichere Eigentümer und Berechtigungen und folgt dabei keinen Verzeichnis-Symlinks. Kurze Pfade halten Platz für SSH-Socketpfade frei.

- **Linux (auch WSL):** Zuerst ein privates `XDG_RUNTIME_DIR` mit Modus `0700` auf einem geprüften RAM-Dateisystem (`tmpfs` oder `ramfs`), danach ein geprüftes RAM-`/dev/shm`. Als Ausweichpfad dient ein geprüftes `/tmp`.
- **macOS:** Zuerst ein geprüftes, privates, kurzes `XDG_RUNTIME_DIR`, danach ein entsprechend geprüftes `TMPDIR` über seinen physischen Pfad (z. B. `/private/var/folders/…`), zuletzt `/private/tmp`. Diese Ablage gilt nicht als RAM-Arbeitsbereich.

Kann der Starter keinen RAM-Arbeitsbereich verwenden, meldet er, dass temporäre Dateien auf dem Datenträger liegen können. Das betrifft etwa Inventar, Reports und den temporären Kerberos-Ticketcache. Bei `SIGKILL` oder Stromausfall ist das Aufräumen nicht garantiert.

Die `secrets.yml` wird exklusiv mit Modus `0600` neu angelegt und enthält nur Lookups auf Umgebungsvariablen. Der Starter übergibt Kennwörter über die Umgebung des Ansible-Kindprozesses, ohne sie in Laufdateien oder Prozessargumente zu schreiben. Rohausgabe und Diffs von Ansible werden weder angezeigt noch als Protokoll gespeichert; das Terminal zeigt Zusammenfassungen. Privilegierte Prozesse können auf Prozessumgebung und Speicher zugreifen. Swap oder Core-Dumps können Speicherinhalte auf den Datenträger schreiben, auch wenn der Arbeitsbereich im RAM liegt.

## Entwicklung

Im Projektverzeichnis die Hooks konfigurieren. Auf `staging` nur die
beabsichtigten Änderungen stagen: Der Pre-Commit-Hook erstellt und prüft
das Manifest aus dem Index. `staging` ausschließlich separat per
Fast-forward von `staging` nach `staging` übertragen. Die CI prüft Pushes
und Pull Requests für `main` und `staging`. Für den bestehenden `main`-Ablauf
das Manifest weiterhin aus dem Index erzeugen und stagen.

```sh
git config core.hooksPath .githooks
# Nur im bisherigen main-Ablauf:
python3 manifest.py generate --index > SHA256SUMS.json
git add SHA256SUMS.json
# Auf beiden Branches:
python -m pytest
```
