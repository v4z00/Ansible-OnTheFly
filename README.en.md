# Ansible On The Fly — quick start

[German documentation](README.md) | [English](README.en.md)

Run Ansible without a permanent controller. License: [MIT](LICENSE).

## Start

Open [GitHub `main`](https://github.com/v4z00/Ansible-OnTheFly/tree/main), choose **Code → Download ZIP**, and extract the archive. Verify the OnTheFly installation separately before running it, including the bundled `trust/` files. See the [trust documentation](README.md#vertrauen).

- **macOS:** Double-click `Ansible-OnTheFly.command` in Finder or run `./start.sh` from the extracted directory. If needed, run `chmod +x Ansible-OnTheFly.command start.sh`.
- **Debian:** Run `./start.sh` from the extracted directory. Install `python3`, `python3-venv`, `openssh-client`, and `git`.
- **Windows 10/11:** Run `.\start.ps1` in PowerShell 5.1 or later. It uses Debian under WSL. See the [main guide](README.md#start) for first-time setup.

The shell launchers use Python 3.11–3.13 with `venv`. Signed sources require Git and OpenSSH with `ssh-keygen -Y verify` support.

## Run in English

German is the default. Choose English with `./start.sh --lang en`, `./Ansible-OnTheFly.command --lang en`, or `.\start.ps1 -Lang en`. You can also set `CONTROLLER_LANG=en`; an explicit command-line language takes precedence. Enter customer data interactively and keep it out of command history. Answer English prompts with `yes` or `no`; after a successful preview, type exactly `APPLY` to apply changes.

## Source channels and offline use

Stable selects the newest matching `vX.Y.Z` tag for Allgm and, when selected, CoreDC. The launcher stops if that tag lacks the expected valid signature; it does not try an older tag or the offline cache.

| Mode | Shell | PowerShell |
|---|---|---|
| Stable (default) | `./start.sh` | `.\start.ps1` |
| Signed Staging | `./start.sh --channel staging` | `.\start.ps1 -Channel staging` |
| Unsigned `main`, temporary development use only | `./start.sh --unverified-main` | `.\start.ps1 -UnverifiedMain` |

For offline use, first run `./start.sh --prepare` or `.\start.ps1 -Prepare` online. Use the same signed channel, add-on and Kerberos options, and user account for both runs; omit the prepare option for the actual run. The unsigned development mode has no persistent cache or offline support. For migration from the old cache, see [offline setup](README.md#vorbereiten-und-offline-starten).

For preparation behind a proxy, set `https_proxy` or `HTTPS_PROXY` for the
launcher. The Git HTTPS fetch from `github.com` for manifest verification
uses the same proxy selection and `no_proxy`/`NO_PROXY` exceptions as the
Python HTTPS download. If the manifest fetch fails, check the proxy,
exceptions and access to `github.com`. No global Git settings are needed;
TLS and release verification remain enabled.

Stable and Staging keep separate runtimes under `runtimes/stable` and `runtimes/staging` in the cache. Development uses a temporary runtime. In `trust/policy.json`, `origin` identifies the expected repository for each source package; `principal` names the expected SSH signing identity and `minimum` sets the oldest allowed tag for each channel. See [trust maintenance](README.md#vertrauensdaten-pflegen).

The OnTheFly starter's `staging` development branch does not select the
upstream Staging channel or publish release tags. Its pre-commit hook
generates the manifest from staged files; push `staging` by itself to
`staging` with a fast-forward. CI checks pushes and pull requests for both
branches. See [development](README.md#entwicklung).

CoreDC is for a first-time installation on one pilot domain controller only. Verify the target and that the displayed installation paths are unused, then confirm both in the wizard. For details on SSH, WinRM and local WSL mode, see [targets and connections](README.md#ziele-und-verbindungen).

## Run data and passwords

Each run gets a private `0700` workspace under a short, validated path. Linux (including WSL) prefers a private `0700` `XDG_RUNTIME_DIR` on a verified RAM filesystem, then a verified RAM-backed `/dev/shm`, then a checked `/tmp`. macOS tries a checked, private, short `XDG_RUNTIME_DIR`, then the checked physical path of a private `TMPDIR`, then `/private/tmp`. If no RAM workspace is available, the launcher warns that temporary data such as inventory, reports, and Kerberos tickets may be stored on disk. Cleanup is not guaranteed after `SIGKILL` or power loss.

The wizard creates `secrets.yml` exclusively with mode `0600`; it contains environment lookups only. The launcher passes passwords in the Ansible child process environment, without writing them to runtime files or command-line arguments. Raw Ansible output and diffs are neither displayed nor saved as logs. Privileged processes can read process environments or memory, and swap or core dumps can write memory contents to disk even with a RAM workspace.
