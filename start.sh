#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd -- "$repo_dir"

python_candidates=(python3 python3.13 python3.12 python3.11)
# Versioned Homebrew installs need not be linked onto PATH.
for brew_prefix in "${HOMEBREW_PREFIX:-/opt/homebrew}" /opt/homebrew /usr/local; do
    for version in 3.13 3.12 3.11; do
        python_candidates+=("$brew_prefix/opt/python@$version/bin/python$version")
    done
done

for candidate in "${python_candidates[@]}"; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -I -B -c 'import sys; sys.exit(not ((3, 11) <= sys.version_info[:2] <= (3, 13)))'; then
        exec "$candidate" -B -m otf "$@"
    fi
done

# Only read the language here, when Python is unavailable to parse the arguments.
language=${CONTROLLER_LANG:-de}
while (( $# )); do
    case "$1" in
        --lang)
            shift
            (( $# )) || break
            language=$1
            ;;
        --lang=*) language=${1#*=} ;;
        --) break ;;
    esac
    shift
done

case "$language" in
    [eE][nN])
        printf '%s\n' 'Ansible-OnTheFly requires Python 3.11, 3.12 or 3.13.' \
            'Debian: install python3 and python3-venv. macOS with Homebrew: brew install python@3.13.' >&2
        ;;
    *)
        printf '%s\n' 'Ansible-OnTheFly braucht Python 3.11, 3.12 oder 3.13.' \
            'Debian: python3 und python3-venv bereitstellen. macOS mit Homebrew: brew install python@3.13.' >&2
        ;;
esac
exit 1
