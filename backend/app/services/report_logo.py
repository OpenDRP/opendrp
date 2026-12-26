"""Bounded local PNG input for report branding.

Only non-interlaced 8-bit RGB/RGBA PNGs reach the Pillow PNG decoder. Ancillary
metadata is discarded before decoding and never reaches the stored image.
"""

import io
import struct
import zlib

from PIL import Image, UnidentifiedImageError

from app.models.report_branding import MAX_BRANDING_LOGO_BYTES

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_DIMENSION = 1024
MAX_PIXELS = 1_048_576
MAX_CHUNKS = 1024


class InvalidLogo(ValueError):
    """Safe, content-free rejection."""


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _bounded_png(raw: bytes) -> tuple[bytes, tuple[int, int], str]:
    if not 0 < len(raw) <= MAX_BRANDING_LOGO_BYTES or not raw.startswith(PNG_SIGNATURE):
        raise InvalidLogo("invalid_logo")
    offset = len(PNG_SIGNATURE)
    header = None
    compressed = bytearray()
    data_ended = False
    for index in range(MAX_CHUNKS):
        if offset + 12 > len(raw):
            break
        length, kind = struct.unpack_from(">I4s", raw, offset)
        end = offset + 12 + length
        if end > len(raw) or not kind.isalpha():
            raise InvalidLogo("invalid_logo")
        data = raw[offset + 8:end - 4]
        if zlib.crc32(kind + data) != struct.unpack_from(">I", raw, end - 4)[0]:
            raise InvalidLogo("invalid_logo")
        offset = end
        if index == 0:
            if kind != b"IHDR" or length != 13:
                raise InvalidLogo("invalid_logo")
            width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", data)
            if (
                not 1 <= width <= MAX_DIMENSION or not 1 <= height <= MAX_DIMENSION
                or width * height > MAX_PIXELS or depth != 8 or color not in (2, 6)
                or compression or filtering or interlace
            ):
                raise InvalidLogo("invalid_logo")
            header = data
        elif kind == b"IDAT":
            if data_ended:
                raise InvalidLogo("invalid_logo")
            compressed.extend(data)
        elif kind == b"IEND":
            if length or offset != len(raw) or not compressed or header is None:
                raise InvalidLogo("invalid_logo")
            # Limit decompression before opening with Pillow. Each RGB/RGBA row
            # contains one filter byte and exactly width * channels samples.
            stride = width * (3 if color == 2 else 4) + 1
            expected = stride * height
            stream = zlib.decompressobj()
            pixels = stream.decompress(compressed, expected + 1)
            if (
                len(pixels) != expected or not stream.eof or stream.unused_data
                or stream.unconsumed_tail or any(value > 4 for value in pixels[::stride])
            ):
                raise InvalidLogo("invalid_logo")
            clean = PNG_SIGNATURE + _chunk(b"IHDR", header) + _chunk(b"IDAT", bytes(compressed)) + _chunk(b"IEND", b"")
            return clean, (width, height), "RGB" if color == 2 else "RGBA"
        else:
            if kind in {b"acTL", b"fcTL", b"fdAT", b"tRNS"} or kind[0] < ord("a"):
                raise InvalidLogo("invalid_logo")
            if compressed:
                data_ended = True
    raise InvalidLogo("invalid_logo")


def normalize_logo(raw: bytes) -> bytes:
    try:
        clean, dimensions, mode = _bounded_png(raw)
        with Image.open(io.BytesIO(clean), formats=("PNG",)) as image:
            if image.format != "PNG" or image.size != dimensions or image.mode != mode or getattr(image, "n_frames", 1) != 1:
                raise InvalidLogo("invalid_logo")
            image.load()
            # A fresh image has no EXIF, ICC, textual chunks or other input metadata.
            with Image.frombytes(mode, dimensions, image.tobytes()) as normalized:
                output = io.BytesIO()
                normalized.save(output, format="PNG", compress_level=6)
                result = output.getvalue()
        if len(result) > MAX_BRANDING_LOGO_BYTES:
            raise InvalidLogo("normalized_logo_too_large")
        return result
    except (UnidentifiedImageError, OSError, SyntaxError, struct.error, zlib.error, Image.DecompressionBombError):
        raise InvalidLogo("invalid_logo") from None
