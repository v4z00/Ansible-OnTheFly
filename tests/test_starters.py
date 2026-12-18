import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PWSH = shutil.which("pwsh")
BASE_PACKAGES = {
    "ca-certificates",
    "git",
    "python3",
    "python3-venv",
    "openssh-client",
    "rsync",
    "jq",
}
KERBEROS_PACKAGES = {"build-essential", "python3-dev", "libkrb5-dev", "krb5-user"}


def write_executable(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    path.chmod(0o700)


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Bash required")
class ShellStarterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        (self.bin / "dirname").symlink_to(shutil.which("dirname"))
        self.brew = self.directory / "brew with spaces"
        self.bash_env = self.directory / "bash-env"
        self.bash_env.write_text(
            """# Keep the test independent of the host's Homebrew installations.
command() {
    if [[ $1 == -v && $2 == /* && $2 != "$HOMEBREW_PREFIX/"* ]]; then
        return 1
    fi
    builtin command "$@"
}
""",
            encoding="utf-8",
        )

    def fake_python(self, path, version_status):
        write_executable(
            path,
            f"""#!/bin/bash
if [[ $1 == -I ]]; then
    [[ $2 == -B && $3 == -c ]] || exit 99
    exit {version_status}
fi
printf '%s\\n' "$0" "$PWD" "$@"
exit 19
""",
        )

    def start(self, *arguments, language=""):
        return subprocess.run(
            ["/bin/bash", str(ROOT / "start.sh"), *arguments],
            cwd=self.directory,
            env={
                **os.environ,
                "PATH": str(self.bin),
                "HOMEBREW_PREFIX": str(self.brew),
                "BASH_ENV": str(self.bash_env),
                "CONTROLLER_LANG": language,
            },
            capture_output=True,
            check=False,
            text=True,
            timeout=15,
        )

    def assert_launched(self, binary):
        arguments = ["--addon", "CoreDC", "--lang", "EN", "space & $value"]
        result = self.start(*arguments, language="de")
        self.assertEqual(result.returncode, 19, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            [str(binary), str(ROOT), "-B", "-m", "otf", *arguments],
        )

    def test_supported_default_python(self):
        binary = self.bin / "python3"
        self.fake_python(binary, 0)
        self.assert_launched(binary)

    def test_versioned_python_after_unsupported_default(self):
        self.fake_python(self.bin / "python3", 1)
        self.fake_python(self.bin / "python3.13", 1)
        binary = self.bin / "python3.11"
        self.fake_python(binary, 0)
        self.assert_launched(binary)

    def test_unlinked_homebrew_python_after_unsupported_default(self):
        self.fake_python(self.bin / "python3", 1)
        binary = self.brew / "opt/python@3.13/bin/python3.13"
        self.fake_python(binary, 0)
        self.assert_launched(binary)

    def test_missing_python_uses_cli_language_then_environment_then_german(self):
        for arguments, environment, expected in (
            ((), "", "braucht Python"),
            ((), "EN", "requires Python"),
            (("--check", "--lang", "EN"), "de", "requires Python"),
            (("--lang=en",), "de", "requires Python"),
            (("--lang=DE",), "en", "braucht Python"),
            (("--", "--lang=en"), "de", "braucht Python"),
        ):
            with self.subTest(arguments=arguments, environment=environment):
                result = self.start(*arguments, language=environment)
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)


@unittest.skipUnless(PWSH, "pwsh required for the PowerShell parser")
class PowerShellParserTests(unittest.TestCase):
    def test_actual_parser(self):
        result = subprocess.run(
            [
                PWSH,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                """
$tokens = $errors = $null
$null = [System.Management.Automation.Language.Parser]::ParseFile(
    $env:OTF_STARTER_SOURCE, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { $errors | Out-String; exit 1 }
""",
            ],
            env={**os.environ, "OTF_STARTER_SOURCE": str(ROOT / "start.ps1")},
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


FAKE_WSL = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

args = sys.argv[1:]
log = Path(os.environ["OTF_FAKE_LOG"])
previous = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
with log.open("a") as output:
    output.write(json.dumps(args) + "\n")

if args == ["--status"]:
    sys.exit(int(os.environ.get("OTF_FAKE_STATUS", "0")))
if args == ["--list", "--quiet"]:
    if os.environ.get("OTF_FAKE_NEW") and not any(call[0] == "--install" for call in previous):
        sys.exit(1)
    print("\ufeffD\0e\0b\0i\0a\0n\0")
    sys.exit(0)
if args == ["--install", "--distribution", "Debian", "--no-launch"]:
    sys.exit(0)
assert args[:2] == ["--distribution", "Debian"], args
command = args[2:]
if not command:  # First interactive login
    sys.exit(0)
if command == ["--exec", "/usr/bin/id", "-u"]:
    print("1000")
elif command == ["--exec", "/usr/bin/true"]:
    sys.exit(0)
elif command[:2] == ["--exec", "/usr/bin/wslpath"]:
    print(os.environ.get("OTF_FAKE_LINUX_PATH", "/mnt/c/Repo ' & $value [x]/start.sh"))
elif command[:2] == ["--exec", "/usr/bin/dpkg-query"]:
    assert command[2:5] == ["-W", "-f=${db:Status-Status}", "--"], command
    if command[-1] in os.environ.get("OTF_FAKE_MISSING", "").split():
        sys.exit(1)
    print("installed")
elif command[:4] == ["--user", "root", "--exec", "/usr/bin/env"]:
    assert command[4:8] == [
        "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "LC_ALL=C", "/usr/bin/apt-get",
    ], command
    apt_args = command[8:]
    if apt_args[-1] == "update":
        sys.exit(int(os.environ.get("OTF_FAKE_APT_UPDATE_EXIT", "0")))
    if apt_args[0] == "--simulate":
        if os.environ.get("OTF_FAKE_APT_UPGRADE"):
            print("Inst libjq1 [1.6-2] (1.6-3 Debian:stable [arm64])")
        for package in apt_args[apt_args.index("--") + 1:]:
            print(f"Inst {package} (1.0 Debian:stable [arm64])")
    else:
        sys.exit(int(os.environ.get("OTF_FAKE_APT_EXIT", "0")))
elif command[:2] == ["--exec", "/bin/bash"] or command[:4] == ["--user", "root", "--exec", "/bin/bash"]:
    sys.exit(int(os.environ.get("OTF_FAKE_RUN_EXIT", "0")))
else:
    raise AssertionError(args)
"""

POWERSHELL_TEST_DRIVER = r"""
param([switch] $WithArguments, [string] $Lang, [string] $Channel, [switch] $UnverifiedMain)

# Change only the OS-specific executable lookup. The WSL calls then reach a
# private native stub, even on a host with WSL installed.
$source = $env:OTF_STARTER_SOURCE
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $source, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw ($errors | Out-String) }
$lookup = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq 'Get-WslExecutable'
}, $false).Extent
$text = [IO.File]::ReadAllText($source)
$text = $text.Remove($lookup.StartOffset, $lookup.EndOffset - $lookup.StartOffset)
$text = $text.Insert($lookup.StartOffset,
    'function Get-WslExecutable { if ($env:OTF_FAKE_WSL) { $env:OTF_FAKE_WSL } }')
$testStarter = Join-Path $PSScriptRoot 'start.ps1'
[IO.File]::WriteAllText($testStarter, $text)

function Read-Host {
    param($Prompt)
    Write-Information $Prompt -InformationAction Continue
    $env:OTF_FAKE_CONFIRM
}
function Start-Process {
    [CmdletBinding()]
    param($FilePath, $ArgumentList, $Verb, [switch] $Wait, [switch] $PassThru)
    @{
        path = $FilePath; arguments = $ArgumentList; verb = $Verb
        wait = [bool]$Wait; pass = [bool]$PassThru
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath $env:OTF_FAKE_UAC_LOG
    [pscustomobject]@{ ExitCode = 3010 }
}

$starterArguments = @{}
if ($WithArguments) {
    $starterArguments = @{ Addon = 'coredc'; Kerberos = $true; Check = $true; Prepare = $true; Local = $true }
}
if ($PSBoundParameters.ContainsKey('Lang')) { $starterArguments.Lang = $Lang }
if ($PSBoundParameters.ContainsKey('Channel')) { $starterArguments.Channel = $Channel }
if ($UnverifiedMain) { $starterArguments.UnverifiedMain = $true }
$PSNativeCommandArgumentPassing = 'Legacy'
& $testStarter @starterArguments
exit $LASTEXITCODE
"""


@unittest.skipUnless(PWSH and os.name == "posix", "pwsh and POSIX native stub required")
class WindowsStarterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="otf ' & $x [repo] ")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.log = self.directory / "wsl.jsonl"
        self.uac_log = self.directory / "uac.json"
        self.wsl = self.directory / "wsl.exe"
        write_executable(self.wsl, FAKE_WSL)
        self.driver = self.directory / "test.ps1"
        self.driver.write_text(POWERSHELL_TEST_DRIVER, encoding="utf-8")
        self.expected_linux_path = "/mnt/c/Repo ä ' & $value [x]/start.sh"

    def start(self, with_arguments=False, lang=None, channel=None, unverified_main=False, **settings):
        options = ["-WithArguments"] if with_arguments else []
        if lang is not None:
            options.extend(["-Lang", lang])
        if channel is not None:
            options.extend(["-Channel", channel])
        if unverified_main:
            options.append("-UnverifiedMain")
        result = subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-File", str(self.driver), *options],
            env={
                **os.environ,
                "CONTROLLER_LANG": "",
                "LOCALAPPDATA": str(self.directory),
                "OTF_STARTER_SOURCE": str(ROOT / "start.ps1"),
                "OTF_FAKE_LOG": str(self.log),
                "OTF_FAKE_UAC_LOG": str(self.uac_log),
                "OTF_FAKE_WSL": str(self.wsl),
                **settings,
            },
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls

    def test_missing_wsl_explains_manual_setup(self):
        result, calls = self.start(OTF_FAKE_WSL="")
        self.assertEqual(result.returncode, 1)
        self.assertIn("wsl.exe fehlt", result.stderr)
        self.assertIn("https://learn.microsoft.com/windows/wsl/install", result.stdout)
        self.assertIn("winget install --id Microsoft.WSL --exact --source winget", result.stdout)
        self.assertIn("nach ausdruecklicher Freigabe manuell", result.stdout)
        self.assertEqual(calls, [])
        self.assertFalse(self.uac_log.exists())

    def test_unavailable_wsl_requests_uac_and_stops_before_debian(self):
        result, calls = self.start(OTF_FAKE_STATUS="1", OTF_FAKE_CONFIRM="j")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [["--status"]])
        self.assertEqual(
            json.loads(self.uac_log.read_text()),
            {
                "path": str(self.wsl),
                "verb": "RunAs",
                "arguments": ["--install", "--no-distribution"],
                "wait": True,
                "pass": True,
            },
        )
        self.assertIn("Neustart", result.stdout)
        self.assertIn("[j/N]", result.stdout)

    def test_english_uac_prompt_accepts_english_confirmation(self):
        result, calls = self.start(
            lang="EN",
            CONTROLLER_LANG="de",
            OTF_FAKE_STATUS="1",
            OTF_FAKE_CONFIRM="YES",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [["--status"]])
        self.assertEqual(json.loads(self.uac_log.read_text())["verb"], "RunAs")
        self.assertIn("Run wsl --install --no-distribution now? [y/N]", result.stdout)
        self.assertIn("requires administrator privileges (UAC)", result.stdout)
        self.assertIn("restart manually only after explicit approval", result.stdout)

    def test_unavailable_wsl_does_not_elevate_without_confirmation(self):
        result, calls = self.start(OTF_FAKE_STATUS="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(calls, [["--status"]])
        self.assertFalse(self.uac_log.exists())

    def test_fresh_debian_install_has_interactive_oobe(self):
        result, calls = self.start(OTF_FAKE_NEW="1", OTF_FAKE_MISSING="git python3-venv jq")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            calls[:7],
            [
                ["--status"],
                ["--list", "--quiet"],
                ["--install", "--distribution", "Debian", "--no-launch"],
                ["--list", "--quiet"],
                ["--distribution", "Debian"],
                ["--distribution", "Debian", "--exec", "/usr/bin/id", "-u"],
                ["--distribution", "Debian", "--exec", "/usr/bin/true"],
            ],
        )
        self.assertIn("Linux-Benutzer", result.stdout)
        self.assertEqual(calls[-4][-1], "update")
        self.assertIn("--simulate", calls[-3])
        self.assertEqual(calls[-2][-3:], ["git", "python3-venv", "jq"])
        self.assertEqual(
            calls[-1][:5],
            ["--distribution", "Debian", "--exec", "/bin/bash", "--"],
        )
        self.assertEqual(calls[-1][-4:], ["--lang", "de", "--channel", "stable"])

    def test_english_environment_localizes_debian_setup_and_reaches_python(self):
        result, calls = self.start(CONTROLLER_LANG="EN", OTF_FAKE_NEW="1", OTF_FAKE_MISSING="jq")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Create a Linux user and choose a password.", result.stdout)
        self.assertIn("Missing Debian packages: jq", result.stdout)
        self.assertEqual(calls[-1][-4:], ["--lang", "en", "--channel", "stable"])

    def test_explicit_staging_channel_is_normalized_and_forwarded(self):
        result, calls = self.start(channel="STAGING")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1][-4:], ["--lang", "de", "--channel", "staging"])

    def test_unverified_main_is_forwarded_without_a_channel(self):
        result, calls = self.start(unverified_main=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1][-3:], ["--lang", "de", "--unverified-main"])
        self.assertNotIn("--channel", calls[-1])

    def test_conflicting_release_options_fail_before_wsl(self):
        for channel, lang, message in (
            ("stable", "de", "koennen nicht gemeinsam"),
            ("staging", "en", "cannot be used together"),
        ):
            with self.subTest(channel=channel, lang=lang):
                result, calls = self.start(
                    lang=lang,
                    channel=channel,
                    unverified_main=True,
                    OTF_FAKE_STATUS="1",
                    OTF_FAKE_CONFIRM="y" if lang == "en" else "j",
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertEqual(calls, [])
                self.assertFalse(self.uac_log.exists())

    def test_native_paths_arguments_and_return_code(self):
        result, calls = self.start(
            with_arguments=True,
            lang="DE",
            CONTROLLER_LANG="en",
            OTF_FAKE_RUN_EXIT="23",
            OTF_FAKE_LINUX_PATH=self.expected_linux_path,
        )
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertIn(
            ["--distribution", "Debian", "--exec", "/usr/bin/wslpath", "-a", "-u", str(self.directory / "start.sh")],
            calls,
        )
        self.assertEqual(
            calls[-1],
            [
                "--distribution",
                "Debian",
                "--user",
                "root",
                "--exec",
                "/bin/bash",
                "--",
                self.expected_linux_path,
                "--lang",
                "de",
                "--channel",
                "stable",
                "--addon",
                "CoreDC",
                "--kerberos",
                "--prepare",
                "--check",
                "--local",
            ],
        )
        self.assertEqual(
            {call[-1] for call in calls if "/usr/bin/dpkg-query" in call},
            BASE_PACKAGES | KERBEROS_PACKAGES,
        )
        self.assertFalse(any("/usr/bin/apt-get" in call for call in calls))

    def test_update_then_install_only_missing_packages(self):
        result, calls = self.start(with_arguments=True, OTF_FAKE_MISSING="jq libkrb5-dev")
        self.assertEqual(result.returncode, 0, result.stderr)
        apt_calls = [call for call in calls if "/usr/bin/apt-get" in call]
        prefix = [
            "--distribution",
            "Debian",
            "--user",
            "root",
            "--exec",
            "/usr/bin/env",
            "DEBIAN_FRONTEND=noninteractive",
            "NEEDRESTART_MODE=l",
            "LC_ALL=C",
            "/usr/bin/apt-get",
        ]
        install = [
            "--no-install-recommends",
            "--no-upgrade",
            "--no-remove",
            "--yes",
            "install",
            "--",
            "jq",
            "libkrb5-dev",
        ]
        self.assertEqual(
            apt_calls,
            [
                prefix + ["-o", "APT::Update::Error-Mode=any", "update"],
                prefix + ["--simulate"] + install,
                prefix + install,
            ],
        )
        self.assertEqual(calls[-1][5], "/bin/bash")

    def test_apt_update_failure_does_not_install_or_start_runner(self):
        result, calls = self.start(OTF_FAKE_MISSING="git", OTF_FAKE_APT_UPDATE_EXIT="100")
        self.assertEqual(result.returncode, 1)
        self.assertIn("APT-Paketlisten konnten nicht aktualisiert werden", result.stderr)
        self.assertEqual(calls[-1][-1], "update")
        self.assertEqual(sum("/usr/bin/apt-get" in call for call in calls), 1)

    def test_english_apt_error(self):
        result, calls = self.start(lang="EN", OTF_FAKE_MISSING="git", OTF_FAKE_APT_UPDATE_EXIT="100")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not update APT package lists.", result.stderr)
        self.assertEqual(calls[-1][-1], "update")

    def test_apt_dependency_upgrade_blocks_installation(self):
        result, calls = self.start(OTF_FAKE_MISSING="jq", OTF_FAKE_APT_UPGRADE="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("bereits installierte Debian-Pakete aendern", result.stderr)
        self.assertIn("--simulate", calls[-1])
        self.assertEqual(sum("/usr/bin/apt-get" in call for call in calls), 2)

    def test_apt_failure_does_not_start_runner(self):
        result, calls = self.start(OTF_FAKE_MISSING="git", OTF_FAKE_APT_EXIT="100")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Installation der fehlenden Debian-Pakete fehlgeschlagen", result.stderr)
        self.assertEqual(
            {call[-1] for call in calls if "/usr/bin/dpkg-query" in call},
            BASE_PACKAGES,
        )
        self.assertFalse(any("/bin/bash" in call for call in calls))

    def test_path_conversion_must_succeed_before_installing_packages(self):
        result, calls = self.start(OTF_FAKE_LINUX_PATH="start.sh")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nicht erreichbar", result.stderr)
        self.assertFalse(any("/usr/bin/dpkg-query" in call for call in calls))


if __name__ == "__main__":
    unittest.main()
