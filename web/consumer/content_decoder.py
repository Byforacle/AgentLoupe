"""Bounded HTTP Content-Encoding decoders used by response assembly."""
from __future__ import annotations

import ctypes
import ctypes.util
import importlib
import zlib
from typing import Any


_MAX_DECODED_BODY = 32 * 1024 * 1024


def decode_content(data: bytes, content_encoding: str | None) -> bytes:
    """Decode an HTTP entity body, applying encodings in reverse order."""
    encodings = [
        item.strip().lower()
        for item in (content_encoding or "").split(",")
        if item.strip() and item.strip().lower() != "identity"
    ]
    decoded = data
    for encoding in reversed(encodings):
        if encoding in {"br", "brotli"}:
            decoded = _decode_brotli(decoded)
        elif encoding in {"gzip", "x-gzip"}:
            decoded = _bounded_zlib(decoded, 16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            try:
                decoded = _bounded_zlib(decoded, zlib.MAX_WBITS)
            except ValueError:
                decoded = _bounded_zlib(decoded, -zlib.MAX_WBITS)
        else:
            raise ValueError(f"unsupported content encoding: {encoding}")
    return decoded


def _bounded_zlib(data: bytes, window_bits: int) -> bytes:
    decoder = zlib.decompressobj(window_bits)
    output = decoder.decompress(data, _MAX_DECODED_BODY + 1)
    if len(output) > _MAX_DECODED_BODY or decoder.unconsumed_tail:
        raise ValueError("decoded response exceeds 32 MiB limit")
    output += decoder.flush(_MAX_DECODED_BODY + 1 - len(output))
    if len(output) > _MAX_DECODED_BODY:
        raise ValueError("decoded response exceeds 32 MiB limit")
    return output


def _decode_brotli(data: bytes) -> bytes:
    module = _brotli_module()
    if module is not None:
        try:
            output = module.decompress(data)
        except Exception as exc:  # pragma: no cover - module-specific errors
            raise ValueError(f"Brotli decode failed: {exc}") from exc
        if len(output) > _MAX_DECODED_BODY:
            raise ValueError("decoded response exceeds 32 MiB limit")
        return output

    library_name = ctypes.util.find_library("brotlidec")
    if not library_name:
        raise ValueError(
            "Brotli response cannot be decoded: install libbrotli1 or Python brotli"
        )
    try:
        library = ctypes.CDLL(library_name)
        decompress = library.BrotliDecoderDecompress
    except (AttributeError, OSError) as exc:
        raise ValueError(f"Brotli decoder is unavailable: {exc}") from exc

    decompress.argtypes = [
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
    ]
    decompress.restype = ctypes.c_int
    source = ctypes.create_string_buffer(data)
    capacity = min(max(len(data) * 16, 64 * 1024), _MAX_DECODED_BODY)
    while capacity <= _MAX_DECODED_BODY:
        output = ctypes.create_string_buffer(capacity)
        output_size = ctypes.c_size_t(capacity)
        result = decompress(
            len(data), source, ctypes.byref(output_size), output
        )
        if result == 1:
            return output.raw[: output_size.value]
        if capacity == _MAX_DECODED_BODY:
            break
        capacity = min(capacity * 2, _MAX_DECODED_BODY)
    raise ValueError("Brotli decode failed or decoded response exceeds 32 MiB limit")


def _brotli_module() -> Any | None:
    for name in ("brotli", "brotlicffi"):
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    return None
