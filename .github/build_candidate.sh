#!/usr/bin/env bash
# Build a candidate only on the CI runner. Retain attestations, never the image.
set -euo pipefail
context=$1
dockerfile=$2
output=$3
name=$4
[[ $name =~ ^[a-z0-9-]+$ ]] || exit 2
# BuildKit leaves the attestation subject empty for an anonymous OCI output.
# This name only exists in the file export. There is no registry exporter.
revision=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

docker buildx build --platform linux/amd64 \
  --label "org.opencontainers.image.revision=$revision" \
  --sbom=true --provenance=mode=max \
  --metadata-file "$work/meta.json" \
  --output "type=oci,name=localhost/opendrp/$name,dest=$work/layout,tar=false,compression=gzip" \
  -f "$dockerfile" "$context"
python3 "$(dirname "$0")/verify_oci.py" "$work/layout" "$work/meta.json" "$revision" "$output"
