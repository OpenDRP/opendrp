# Licensing OpenDRP

**Askar Dyussekeyev** licenses the original OpenDRP material in this tree
under the [Elastic License 2.0](LICENSE) (ELv2, SPDX `Elastic-2.0`). This
source-available licence applies to this revision whether or not it has a
release tag. The [README](README.md#license) gives a practical summary.

## Scope

Start with the file in the revision you received. Check its notices and the
[third-party notices](THIRD_PARTY_NOTICES.md) for separately licensed material.
The [source registry](licenses/third-party.json) lists affected paths, upstream
revisions and the parts covered by each notice. Where a file combines sources,
the original OpenDRP portions are under ELv2 and the other portions keep their
own terms.

- **Software and supporting files.** ELv2 covers original backend, frontend,
  connector and SDK code, scripts, tests, example data, documentation, templates
  and artwork, including the original design in [favicon.svg](frontend/public/favicon.svg).
- **Connector SDK.** The same terms apply to original SDK material in
  [connectors/base](connectors/base/). Check the licence and notices shipped
  with the particular SDK release you use.
- **Containers and other bundles.** Packaging does not change the terms of the
  individual parts. Check the notices for the specific image or package as well
  as the source notices.

## Exceptions

- The identified shadcn/ui, react-hot-toast, Heroicons and Alembic material
  retains its MIT terms. The Alembic notice covers the revision template and
  any retained scaffolding. OpenDRP's schema operations have their own scope.
- The [code of conduct](CODE_OF_CONDUCT.md#attribution) adapts Contributor
  Covenant 2.1 under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Dependencies, bundled libraries, fonts, third-party icons such as Lucide,
  operating system components and licence texts retain their respective terms.
  The source registry alone cannot describe every installed package.
- Check provider terms and data rights separately before using external data,
  sharing results or connecting services. No additional rights to third-party
  data, services or trademarks are granted here.

## Release history

The first stable platform release planned for this licence line is v0.12.2.
The v0.12.0 tag produced no platform images. The v0.12.1 tag produced
candidate images only. The source and candidate images retain their
applicable terms. The Connector SDK remains at sdk-v0.12.0.

The [v0.11.1 platform](https://github.com/OpenDRP/opendrp/blob/v0.11.1/LICENSE)
and [sdk-v0.11.1 SDK](https://github.com/OpenDRP/opendrp/blob/sdk-v0.11.1/LICENSE)
come from different commits. Copies received under the AGPL keep those terms
as long as recipients comply with them. A new licence in this tree does not
relicense an independent fork or grant permission to import changes from it.

## Verifying a copy

Run `python scripts/check_elv2.py` to check the bundled text against the
reviewed SHA-256. Pass additional licence files as arguments to compare copies.
The reference texts are the [published ELv2](https://www.elastic.co/licensing/elastic-license)
and the [SPDX entry](https://spdx.org/licenses/Elastic-2.0.html).
