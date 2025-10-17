# crypto/hashing.py
# Hashing con hashlib (SHA-256 y SHA-512).

import hashlib

def sha256_hash(data: bytes) -> str:
    """Devuelve hex digest de SHA-256 para data (bytes)."""
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

def sha512_hash(data: bytes) -> str:
    """Devuelve hex digest de SHA-512 para data (bytes)."""
    h = hashlib.sha512()
    h.update(data)
    return h.hexdigest()
