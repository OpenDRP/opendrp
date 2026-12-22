#!/usr/bin/env bash
# Build once. The release workflow retains the verified graph for transfer.
set -euo pipefail
context=$1
dockerfile=$2
output=$3
name=$4
[[ $name =~ ^[a-z0-9-]+$ ]] || exit 2
revision=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/companion"
archive="$work/companion/sources.zip"
if [[ -n ${OPENDRP_SOURCE_ARCHIVE:-} ]]; then
  cp -- "$OPENDRP_SOURCE_ARCHIVE" "$archive"
  python3 .github/source_archive.py --verify "$archive"
else
  python3 .github/source_archive.py "$archive"
fi
# Use a named context containing only the pinned archive. No working files
# or credentials enter the layer. Normalize mtime for sharing across images.
touch -d @0 "$work/companion/sources.zip"
args=()
if [[ -n ${OPENDRP_VERSION:-} ]]; then
  [[ $OPENDRP_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
  args+=(--build-arg VITE_API_BASE_URL=/api/v1 --build-arg "VITE_APP_VERSION=$OPENDRP_VERSION")
fi
{
  cat "$dockerfile"
  printf '\nCOPY --link --chmod=0644 --from=opendrp-source /sources.zip /usr/share/doc/opendrp/sources.zip\n'
} | docker buildx build --platform linux/amd64 \
  --label "org.opencontainers.image.revision=$revision" \
  --label "org.opendrp.image=$name" \
  --build-context "opendrp-source=$work/companion" \
  --sbom=true --provenance=mode=max "${args[@]}" \
  --metadata-file "$work/meta.json" \
  --output "type=oci,name=localhost/opendrp/$name,dest=$work/layout,tar=false,compression=gzip" \
  -f - "$context"
python3 .github/verify_oci.py "$work/layout" "$work/meta.json" "$revision" "$output" "$name"
if [[ ${5:-} == retain ]]; then
  mv "$work/layout" "$output/layout"
fi
