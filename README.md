# Ansible On The Fly

[English](README.md) | [Deutsch](README.de.md)

Run Ansible without a permanent controller. License: [MIT](LICENSE).

## Start

Open the [`main` branch on GitHub](https://github.com/v4z00/Ansible-OnTheFly/tree/main), choose **Code → Download ZIP**, and extract the archive. No Git is needed to download it. Run the commands from the extracted project directory.

- **macOS:** Double-click `Ansible-OnTheFly.command` in Finder or run `./start.sh` in Terminal. If the files are not executable, run `chmod +x Ansible-OnTheFly.command start.sh` in Terminal.
- **Debian:** Run `./start.sh` in a terminal. Install the `python3`, `python3-venv`, and `openssh-client` packages.
- **Windows 10/11:** Run `.\start.ps1` in PowerShell 5.1 or later. The launcher uses Debian under WSL. WSL setup may prompt for UAC approval. If Windows requests a restart, restart manually after explicit approval and run the launcher again. On Debian's first launch, create a regular Linux user and enter `exit` to return to the launcher. If Debian packages are missing, the launcher runs `apt-get update` online, simulates the install, and runs `apt-get install` only if no installed packages would be changed or removed. With all required packages present, APT needs no network access.

The shell launchers require Python 3.11–3.13 with `venv` and OpenSSH.

## Language

German (`de`) is the default. Use `--lang en` for English or `--lang de` for German. You can also set `CONTROLLER_LANG=en`. An explicit command-line language takes precedence over the environment variable. Examples:

| Launcher | Example |
|---|---|
| Shell, English | `./start.sh --lang en` |
| Shell, German | `./start.sh --lang de` |
| Shell, English via the environment | `CONTROLLER_LANG=en ./start.sh` |
| macOS `.command` in Terminal, English | `./Ansible-OnTheFly.command --lang en` |
| PowerShell, English | `.\start.ps1 -Lang en` |

Answer English prompts with `yes` or `no` and German prompts with `ja` or `nein`. The final confirmation is exactly `APPLY` in either language. Enter customer data such as hostnames, usernames, and passwords interactively. Keep it out of command-line arguments and shell history. The wizard prompts for passwords without echoing them.

## Prepare and run offline

Use an internet connection to prepare the code and runtime for your selection. `--prepare` or `-Prepare` exits without opening the wizard:

| Platform | Prepare with CoreDC | Run offline with CoreDC |
|---|---|---|
| macOS / Debian | `./start.sh --prepare --addon CoreDC` | `./start.sh --addon CoreDC` |
| Windows | `.\start.ps1 -Prepare -Addon CoreDC` | `.\start.ps1 -Addon CoreDC` |

To run without CoreDC, omit the add-on option from both commands. For Kerberos, add `--kerberos` or `-Kerberos` to **both** commands. When running offline, use the same source and runtime options and omit `--prepare` or `-Prepare`.

Online, the only sources are `main` from `v4z00/Ansible-Allgm` and, optionally, `main` from `v4z00/Windows-Core-DC`. `SHA256SUMS.json` verifies the integrity of the downloaded snapshot. The manifest comes from the same source and provides no independent signature.

When GitHub is unreachable, the launcher uses the last verified snapshot for the selected add-on set and its matching runtime from `~/.local/share/ansible-otf`. Prepare and run under the same user to share the cache; on Windows, the home directory is inside WSL. Target hosts still need to be reachable when running offline.

## Targets and connections

- **Linux over SSH:** Multiple hosts (VMs or LXC), features 1–8, and Lynis. Verify host key fingerprints through a trusted channel, then give the wizard the corresponding `known_hosts` file (default: `~/.ssh/known_hosts`). The wizard copies it for the run and rejects unknown or mismatched host keys. SSH hardening requires key-based authentication; the SSH rollback requires an actual OpenSSH connection.
- **Local Linux:** `--local` requires Linux and root privileges. On Windows, `-Local` runs as root in Debian under WSL and changes that distribution. Local mode excludes SSH hardening, remote targets, and Windows add-ons.
- **Windows over WinRM:** WinRM over HTTPS with certificate validation and NTLM or optional Kerberos. Supply the CA file in the wizard if you use your own CA. Kerberos requires a DNS FQDN for the target, `user@REALM`, a matching `krb5.conf`, and `kinit`. Building the Kerberos runtime also requires a compiler and the Python and Kerberos headers. On Debian, use `build-essential`, `python3-dev`, `libkrb5-dev`, and `krb5-user` for `kinit`.
- **CoreDC:** First-time installation on exactly one pilot domain controller only. Verify that the target is the intended pilot DC and that the displayed installation paths are unused, then confirm both in the wizard. `AllSigned` remains in effect; there is no SQLite integration.
- **Other limits:** Allgm `main` has no TANSS export. No self-runner is bundled.

## Preview and limits

The preview contacts the targets in Ansible check mode. `--check` or `-Check` exits after the preview, whose coverage depends on each task's check-mode support. To apply changes after a successful interactive preview, enter exactly `APPLY`.

Inventory, run data, and reports are temporary; Lynis results are summarized in the terminal. If a run fails, some changes may remain in effect. Cleanup is not guaranteed after `SIGKILL` or power loss.

## Development

Configure the hooks from the project directory. Stage the intended changes before generating the manifest; `--index` reads the staged snapshot. Then stage the generated manifest and run the tests with `pytest` installed:

```sh
git config core.hooksPath .githooks
python3 manifest.py generate --index > SHA256SUMS.json
git add SHA256SUMS.json
python -m pytest
```
