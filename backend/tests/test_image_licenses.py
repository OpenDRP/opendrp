"""The offline image kit must fail closed on individual missing or stale inputs."""
import hashlib
from pathlib import Path
import runpy

import pytest

tool = runpy.run_path(str(Path(__file__).parents[1] / "distribution" / "bundle.py"))


@pytest.mark.parametrize("bad", ["absent", "empty", "modified", "traversal", "wrong-release"])
def test_refuse_incomplete_kit(tmp_path, bad):
    name = "COPYING" if bad != "wrong-release" else "pkg-1.0.tar.gz"
    good = b"reviewed"
    digest = hashlib.sha256(good).hexdigest()
    path = tmp_path / name
    path.write_bytes(good)
    assert tool["checked"](tmp_path, name, digest) == path
    if bad == "absent":
        path.unlink()
    elif bad == "traversal":
        name = "../COPYING"
    else:
        path.write_bytes(b"" if bad == "empty" else b"other release")
    with pytest.raises(ValueError, match="COPYING|pkg-1.0"):
        tool["checked"](tmp_path, name, digest)


def test_open_sources_block_delivery():
    with pytest.raises(ValueError, match="sample"):
        tool["ready"]({"blocked": ["sample"]})
    with pytest.raises(ValueError):
        tool["ready"]({})


@pytest.mark.parametrize("image", tool["IMAGES"])
def test_image_evidence_is_bound_to_files_sources_and_notices(image):
    catalog, pool = tool["verify_inputs"]()
    index = tool["read"](tool["HERE"] / f"{image}.json")
    validate = tool["verify_evidence"]
    validate(index, pool, catalog["texts"])
    for name, proof in index["evidence"].items():
        assert proof["paths"] and proof["sources"] and proof["notice"]
        for field in ("paths", "sources", "notice"):
            broken = {**proof, field: "" if field == "notice" else []}
            with pytest.raises(ValueError, match=name):
                validate({**index, "evidence": {**index["evidence"], name: broken}}, pool, catalog["texts"])
        with pytest.raises(ValueError, match=name):
            validate(index, {**pool, proof["sources"][0]: []}, catalog["texts"])
    with pytest.raises(ValueError):
        validate({**index, "evidence": {}}, pool, catalog["texts"])


def test_sources_cannot_pass_with_another_archive(tmp_path):
    index = {"sources": ["sample"]}
    pool = {"sample": [["sample.tar", "https://example.invalid/sample", hashlib.sha256(b"v1").hexdigest()]]}
    path = tmp_path / "sample.tar"
    for content in (None, b"v2", b""):
        if content is not None:
            path.write_bytes(content)
        with pytest.raises(ValueError, match="sample.tar"):
            tool["verify_sources"](index, pool, tmp_path, False)
    path.write_bytes(b"v1")
    tool["verify_sources"](index, pool, tmp_path, False)


def test_lower_layer_replacement_cannot_hide_unreviewed_bytes():
    checker = runpy.run_path(str(Path(__file__).parents[2] / "scripts/check_image_licenses.py"))
    path = "etc/ssl/certs/ca-certificates.crt"
    index = {"files": {path: "c" * 64}, "lower": {path: ["a" * 64]}}
    checker["check_history"](index, {path: {"a" * 64, "c" * 64}})
    for versions in ({"c" * 64}, {"a" * 64, "b" * 64, "c" * 64}):
        with pytest.raises(ValueError, match="ca-certificates.crt"):
            checker["check_history"](index, {path: versions})


def test_removed_library_still_requires_matching_layer_bytes():
    checker = runpy.run_path(str(Path(__file__).parents[2] / "scripts/check_image_licenses.py"))
    path = "usr/lib/example.so.1"
    index = {"removed": {path: "d" * 64}}
    checker["check_history"](index, {path: {"d" * 64}})
    for versions in (set(), {"d" * 64, "e" * 64}):
        with pytest.raises(ValueError, match="example.so"):
            checker["check_history"](index, {path: versions})


def test_source_archive_exact_inventory(tmp_path):
    packer = runpy.run_path(str(Path(__file__).parents[2] / "scripts/pack_image_sources.py"))
    assert packer["inventory"]()
    source = tmp_path / "source.tar"
    source.write_bytes(b"reviewed")
    (tmp_path / "unrelated").write_bytes(b"not part of the delivery")
    files = {source.name: ("https://example.invalid/source", tool["digest"](source))}
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    for path in (a, b):
        packer["pack"](path, tmp_path, files)
    assert a.read_bytes() == b.read_bytes()
    with pytest.raises(ValueError, match="missing"):
        packer["verify"](a, {**files, "other": files[source.name]})
    with pytest.raises(ValueError, match="Changed source"):
        packer["verify"](b, {source.name: ("https://example.invalid/source", "0" * 64)})
    source.write_bytes(b"other release")
    with pytest.raises(ValueError, match="source.tar"):
        packer["pack"](tmp_path / "wrong.zip", tmp_path, files)


def test_vendored_notices_with_nonstandard_names():
    text = (tool["HERE"] / "python/TOOLING.txt").read_text("utf8")
    for suffix in ("tomli/LICENSE-HEADER", "typing_extensions.LICENSE"):
        assert f"pip-25.0.1/src/pip/_vendor/{suffix}" in text
    assert "SPDX-FileCopyrightText: 2021 Taneli Hukkinen" in text
    assert "PYTHON SOFTWARE FOUNDATION LICENSE" in text
