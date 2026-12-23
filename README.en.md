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

Prepare the code and runtime online first. `--prepare` (PowerShell:
`-Prepare`) must finish with exit code 0; it does not open the wizard.
Then start offline without that option. Example for Stable without
add-ons or Kerberos:

```sh
# Prepare online:
./start.sh --prepare --channel stable --lang en
# First offline start:
./start.sh --channel stable --lang en
```

Use the same signed channel, add-on and Kerberos options, and user cache
(`~/.local/share/ansible-otf`, in WSL under Windows) for both runs. The
offline start uses the verified cache and runtime; target hosts must
still be reachable for a run. Unsigned development mode has no persistent
cache or offline support. For old-cache migration and CoreDC examples,
see [offline setup](README.md#vorbereiten-und-offline-starten).

### HTTPS destinations for preparation

Set `https_proxy` or `HTTPS_PROXY` for the launcher if access requires a
proxy. The Stable flow without add-ons or Kerberos uses these HTTPS
destinations (TCP 443):

| Step | Destinations and purpose |
|---|---|
| Launcher ZIP, if not already available | `github.com` and `codeload.github.com` for the GitHub download; outside `--prepare`. |
| Signed source release | `api.github.com` for tag and commit data, `codeload.github.com` for the source archive. Signature verification runs locally. |
| Manifest verification | A separate Git HTTPS fetch from `github.com` binds the manifest to the signed commit. |
| Python runtime | `pypi.org` for the index, `files.pythonhosted.org` for the wheels in `requirements-controller.txt`. |
| Galaxy collections | `galaxy.ansible.com` and the delivery host for each archive in `collections.lock.json`. Example from 24 December 2026: `checkmk.general` 8.5.1 redirected to `ansible-galaxy-ng.s3.dualstack.us-east-1.amazonaws.com`. The destination can change. |

The separate Git fetch uses the same HTTPS proxy selection and
`no_proxy`/`NO_PROXY` exceptions as the Python HTTPS downloads. If the
manifest fetch fails, check the proxy, exceptions, and access to
`github.com`; no global Git settings are needed. A `CONNECT 403` while
downloading a Galaxy archive can mean the proxy rejected the redirect
destination. Identify the exact host, verify that it serves the locked
artifact, and request access to that host only. TLS, signature, and hash
verification remain enabled.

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
