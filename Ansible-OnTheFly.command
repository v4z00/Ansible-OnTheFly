#!/bin/bash

repo_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
exec "$repo_dir/start.sh" "$@"
