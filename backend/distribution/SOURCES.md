# OpenDRP 0.12.2 image materials

This is a local review build. Do not distribute it, including as a candidate,
while image.json lists unresolved groups. A passing checksum only identifies
bytes. It does not mean that the source collection is complete.

Read LICENSE and LICENSING.md for original OpenDRP material.
THIRD_PARTY_NOTICES.md covers the source tree. image.json lists the installed
packages, their original notices and their source groups. Paths in its files
map start at the filesystem root. Keep the original package notices, including
Debian copyright files, common licences, Python licence directories and NOTICE
files. The frontend also includes the browser notices under
/usr/share/nginx/html/licenses/ and supplemental Alpine texts in alpine/.
See python/TOOLING.txt for nested pip and setuptools notices. The backend
also carries backend/COMPILED.txt for inputs identified in extension build
manifests, including target-specific dependencies that may be unused here.
An entry in a build manifest does not establish runtime linkage. Package and
font terms apply independently of the application licence.

## Native code and other embedded material

The evidence entries in image.json link specific runtime paths to the source
groups and notice files for that image. The lower map lists superseded files
that are still in distributed layers. The removed map covers libraries hidden
by whiteouts. Keep the full set, including notices for
software that the default service does not execute.

* Backend packages include shared objects relocated by auditwheel. Read
  backend/DATABASE.txt alongside the psycopg2-binary licence and exception.
  This product includes software developed by Computing Services at
  Carnegie Mellon University (http://www.cmu.edu/computing/). For codecs,
  retain Pillow's installed LICENSE, both SBOMs and backend/CODECS.txt.
  The Pillow 13.1.0 source distribution and the tagged source archive
  pillow.tgz serve different purposes. The tag supplies the dependency
  versions and Linux wheel build scripts omitted from the distribution.
  Keep the three upstream patches and the sources for statically linked
  zlib-ng with the matching wheel.
* Where present, extensions/NETWORK.txt covers the c-ares and libffi copies
  inside Python extensions. python/LAUNCHERS.txt covers Windows launchers
  included in Linux tooling. Keep the launcher sources with their build files.
* backend/COMPILED.txt and alpine/RUST.txt cover Rust inputs, including
  conservative entries for other targets and host tools. Keep the applicable
  Apache terms, exceptions and original notices. The Rust standard library
  revisions are recorded separately from the application locks.
* The frontend uses different packaging snapshots for nginx and the njs
  module. Use the matching pkg-oss source groups. See alpine/SYSTEM.txt for
  the GCC runtime exception, public keys and CA inputs in both sets of layers.

For RPM source packages, use an isolated RPM build environment. Inspect the
spec file and patch series with rpm2cpio before rebuilding. The wheel's
psycopg2 release tree contains scripts/build/build_libpq.sh and the exact
library version settings in .github/workflows/packages.yml. The manylinux
recipe for libcrypt.so.1 is in docker/build_scripts/install-libxcrypt.sh.
Use a compatible replacement at the exact installed shared-object path or
supply a replacement package tree. Preserve the library names expected by
the loader. You may debug changes to LGPL libraries, including reverse
engineering for that purpose under the applicable licence.

## Checking the delivery

The intended distribution includes a companion source directory on the same
medium as the images, available at the same time and at no extra charge.
Extract the companion ZIP into a separate empty directory before verification.
Keep the source files under their indexed names. sources.json maps source
groups to file names, origin URLs and SHA-256 digests. Keep the original
licences, patches, packaging instructions and build scripts together.
Copy /usr/share/doc/opendrp from the image to a local directory. From there,
using Python 3.12 on the host, run

    python bundle.py --sources /path/to/sources
    python bundle.py --sources /path/to/sources --delivery

The second command also rejects unresolved groups. To prepare and verify a
single companion ZIP for the four reviewed images from a source checkout,
use the following commands with a populated, verified source directory.

    python scripts/pack_image_sources.py --sources /path/to/sources sources.zip
    python scripts/pack_image_sources.py --verify sources.zip

Verify the ZIP against the same revision that produced the images.
Gitiles timestamps each libyuv export at download time. For revision
644251f25, --fetch reads the listed tar.gz and writes libyuv-644251f25.tar
in sorted USTAR order with zero modification times. The indexed SHA-256
covers this uncompressed archive, including names, permissions and file
contents. Use the supplied tar as-is for offline verification.

Use --fetch only to recover indexed files from their listed origins. A missing or changed file fails the
check. Verify the image digest and the kit checksum list against the independent
delivery manifest before trusting local checksums. For a Debian source group
keep its .dsc and all associated archives together and use dpkg-source -x on
the .dsc. For Alpine restore each file name after the first double hyphen of
its group prefix and inspect APKBUILD, local patches and the source archives.

## Replacing libraries

The Python backend subclasses FPDF from fpdf2 and configures the psycopg2
dialect for offline Alembic SQL generation. See the psycopg2-binary licence file in
image.json for the original OpenSSL exception. The online Alembic connection
uses asyncpg. fpdf2 uses LGPL version 3. psycopg2 uses LGPL version 3 or later
with its own exception. The vendored autocommand library has its own LGPL
terms. See the full GPL and LGPL texts in this kit and each package notice.

These libraries remain separately loadable. You may modify the LGPL library
portions, replace them with interface-compatible versions, and reverse engineer
the combined work to debug those changes. Keep the replacement and any related
shared objects in a local directory. For example, test a replacement backend
module without changing the original image or granting extra privileges

    docker run --rm --network none --read-only --tmpfs /tmp \
      -v "$PWD/replacement:/replacement:ro" -e PYTHONPATH=/replacement \
      IMAGE python -c "import fpdf, psycopg2; print(fpdf.__file__, psycopg2.__file__)"

For a nested package mount the corresponding replacement directory at the
original package path in image.json. Keep the ABI and access permissions
compatible. Verify the selected files before testing on isolated sample data.
MPL-covered files, including certifi and the validate-pyproject portions of
setuptools, retain their own terms. Consult the exact pip and setuptools source
archives for embedded variants and upstream modifications.

## Documents

Reports contain customer data and may contain embedded subsets of DejaVu
fonts. The font permission and attribution travel with the PDF when it uses
the bundled DejaVu Sans family. For a custom font, check its own embedding
and notice requirements before deployment. The application licence does not
assign a licence to an entire generated report.
