# OpenDRP platform and Connector SDK

## Licensing and distribution

Before adding or changing a file, snippet, fixture, template, font or image,
record its source, exact revision or hash, author, rights holder if known,
licence and permission for the intended use and distribution. Check upstream
terms and permissions for material from issues, forks and generators. Public
access, a missing header, AI output and empty scanner fields are not proof of rights.

Follow [the licence scope](LICENSING.md). Keep the approved
[Elastic License 2.0](LICENSE) unchanged for covered OpenDRP work (SPDX `Elastic-2.0`). Add no
restrictions, logos or metadata to it. Ship a copy of the terms, accessible
notices and prominent modification notices where required. Check rights to
data, keys, APIs, logos and third-party components separately. Never relicense
third-party files as ELv2 or assume it covers an entire OS, library, document
or generated report. Preserve the terms of earlier releases.

Check each material's actual terms, including MIT, BSD, ISC, Apache-2.0, SIL
OFL and CC BY. For GPL, AGPL, LGPL, MPL and other restrictions, assess how
parts are combined, distributed, modified and used over a network. Check
source obligations and library replacement and debugging rights where
applicable. Decide compatibility case by case.

### Checks by change

Run the relevant checks from the repository root. For a documentation-only
correction with no change to rights or contents, check the affected facts
and links (`make check-docs`). Rebuild only affected outputs.

- **Dependencies, locks, base images, packaging or delivery channels.**
  Compare actual contents before and after. Separate build-only tools from
  shipped transitive, embedded and native components, including files hidden
  by later layers. Update inventories, full texts, attribution and change
  notices together. Resolve unexplained differences before distribution.
- **Licensing or source notices.** Review [the registry](licenses/third-party.json),
  `licenses/texts/` and [the generated notices](THIRD_PARTY_NOTICES.md).
  Run `python scripts/check_elv2.py connectors/base/LICENSE`,
  `python scripts/check_elv2.py backend/distribution/LICENSE` and
  `python scripts/check_licenses.py --source`. Only for intentional regeneration
  after review, run `python scripts/check_licenses.py --source --write`,
  inspect the diff and rerun the read-only checks.
- **Browser.** Match `licenses/frontend.json` and `frontend/build/licenses.ts`
  to emitted modules and assets. In `frontend/` run `npm ci --no-audit --no-fund`,
  `npm run test:coverage -- --maxWorkers=2` and `npm run build`. Back at the
  root run `python .github/check_dist.py frontend/dist` and
  `make check-frontend-spa`. Compare `dist/licenses/` with the final nginx
  image. Anonymous GETs to `/licenses/` and its `LICENSE.txt` and
  `THIRD_PARTY_NOTICES.txt` must return 200 with correct types and full content.
  Require the root licence bytes and a 404 for missing texts, never SPA HTML.
- **SDK.** Check `connectors/base/pyproject.toml`. Set `KIT` to the absolute
  path of the actual output directory. For a fresh build use an empty
  directory and `python scripts/build_connector_sdk.py "$KIT"`. Run
  `python scripts/build_connector_sdk.py --verify "$KIT"` and
  `(cd "$KIT" && sha256sum --check SHA256SUMS)`. Require matching
  `.dist-info/licenses/LICENSE`, `METADATA` licence expression and file,
  valid `RECORD` hashes and sizes, and the exact kit contents.
- **Images.** Review `backend/distribution/` and run
  `python backend/distribution/bundle.py`. For a delivery set, verify all
  four Linux amd64 images. Use fresh output directories outside the checkout.
  With `OUT` set to their absolute parent, run the CI export and checks:

  ```sh
  bash .github/build_candidate.sh ./backend ./backend/Dockerfile "$OUT/oci-backend" backend retain
  bash .github/build_candidate.sh . ./frontend/Dockerfile "$OUT/oci-frontend" frontend retain
  bash .github/build_candidate.sh . ./connectors/core/Dockerfile "$OUT/oci-connector-core" connector-core retain
  bash .github/build_candidate.sh . ./connectors/dnstwist/Dockerfile "$OUT/oci-connector-dnstwist" connector-dnstwist retain
  ```

  The helper runs `.github/verify_oci.py` against each actual layout and
  BuildKit metadata. Require matching revision, layers, notices, SBOM and
  provenance. Extract `/usr/share/doc/opendrp/` from each result without Git.
  Set `ZIP` to its `sources.zip` and `SRC` to an empty directory. Run
  `python scripts/pack_image_sources.py --verify "$ZIP"`,
  `python -m zipfile -e "$ZIP" "$SRC"` and
  `python backend/distribution/bundle.py --sources "$SRC" --delivery`.
  In the extracted document directory, also run the recipient check
  `python bundle.py --sources "$SRC" --delivery` with an absolute `SRC`.
  For a separate single-platform Docker save of the base application build
  before the source layer, use
  `python scripts/check_image_licenses.py "$IMAGE" "$TAR" --sources "$SRC" --delivery`
  with its matrix name and archive. Before any external transfer, including
  a candidate, verify recipient access to the exact required sources and
  bind the checks to the digest being sent. Recheck the received digest.

### When to stop

Block the affected delivery for unresolved material provenance, incompatible
terms, missing required texts, unavailable required sources or failed checks.
Identify the component, artifact, evidence and remedy. Continue independent
checks. Never bypass a gate, change a reference hash to hide a mismatch or
count a skipped check as passed.

End the Codex report with one line covering applicable licences, notices
updated, checks run and remaining risks. CI enforces publication gates.
