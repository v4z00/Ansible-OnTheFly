"""Generate or check SHA256SUMS.json using Git's stored file contents."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys

MANIFEST = "SHA256SUMS.json"


def git(*args):
    executable = shutil.which("git")
    if executable is None:
        raise FileNotFoundError("Git executable not found on PATH")
    # Git subcommands are fixed by the callers; a supplied revision follows --end-of-options.
    result = subprocess.run([executable, *args], check=False, capture_output=True)  # noqa: S603
    if result.returncode:
        raise ValueError(result.stderr.decode("utf-8", errors="replace").strip())
    return result.stdout


def blobs(commit):
    if commit is None:
        # A tree represents exactly what would be committed, including the
        # exclusion of paths marked intent-to-add by `git add -N`.
        tree = git("write-tree")
    else:
        tree = git("rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}")
    listing = git("ls-tree", "-r", "--full-tree", "-z", tree.decode("ascii").strip())

    for entry in listing.split(b"\0")[:-1]:
        metadata, raw_path = entry.split(b"\t", 1)
        path = raw_path.decode("utf-8", errors="surrogateescape")
        mode, _kind, oid = metadata.split()
        if mode not in (b"100644", b"100755"):
            raise ValueError(f"not a regular Git file: {path!r}")
        yield path, oid.decode("ascii"), mode[-4:].decode("ascii")


def snapshot(commit):
    files = {}
    manifest_oid = None
    for path, oid, mode in blobs(commit):
        if path == MANIFEST:
            manifest_oid = oid
        else:
            files[path] = {
                "sha256": hashlib.sha256(git("cat-file", "blob", oid)).hexdigest(),
                "mode": mode,
            }

    manifest = {"schema": 1, "profile": "OnTheFly", "files": files}
    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    return rendered.encode("ascii"), manifest_oid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "check"))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--index", action="store_true", help="use staged files")
    source.add_argument("--commit", help="use files from an existing commit")
    args = parser.parse_args()

    try:
        expected, manifest_oid = snapshot(args.commit)
        if args.action == "generate":
            sys.stdout.buffer.write(expected)
        elif manifest_oid is None or git("cat-file", "blob", manifest_oid) != expected:
            raise ValueError(
                f"{MANIFEST} is missing or stale. From the repository root, stage "
                "the intended files, run `python3 manifest.py generate --index "
                f"> {MANIFEST}`, and stage the resulting manifest."
            )
    except (OSError, ValueError) as error:
        print(f"manifest: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
