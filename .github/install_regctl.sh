#!/usr/bin/env bash
# Install the reviewed Linux amd64 binary only for the current job.
set -euo pipefail
bin=$(mktemp -d "$RUNNER_TEMP/regctl.XXXXXXXX")
cd "$bin"
curl --fail --silent --show-error --location --proto '=https' --retry 3 \
  https://github.com/regclient/regclient/releases/download/v0.12.0/regctl-linux-amd64 -o regctl
echo '5d29de7d03b04b50e03d7504bf57430d0d0cb434ffa126989b09960f1b0180e4  regctl' | sha256sum -c -
chmod 0755 regctl
echo "$bin" >> "$GITHUB_PATH"
