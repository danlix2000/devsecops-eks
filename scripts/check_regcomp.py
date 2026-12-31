"""Check that regcomp in the C library rejects an expression that overflows its transition counters.

A library affected by CVE-2026-162324 writes outside the allocated memory instead. A counter grows with the square of
the bracket size multiplied by the number of repeats. The second expression wraps an unchecked 32-bit counter to zero.
"""
import ctypes

REG_EXTENDED = 1
REG_ESPACE = 12

library = ctypes.CDLL(None)
for size, repeats, expected in ((8, 4, 0), (2048, 1024, REG_ESPACE)):
    expression = b"[" + b"a" * size + b"]" + b"+" * repeats
    result = library.regcomp(ctypes.create_string_buffer(4096), expression, REG_EXTENDED)
    if result != expected:
        raise SystemExit(f"regcomp returned {result} instead of {expected}")
