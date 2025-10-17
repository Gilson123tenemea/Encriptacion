# crypto/stream_cipher.py
# Implementación de criptografía de flujo.
# Dos aproximaciones:
# 1) ChaCha20 (de PyCryptodome)
# 2) XOR con un keystream pseudoaleatorio (demostrativo)

from Crypto.Cipher import ChaCha20
from Crypto.Random import get_random_bytes
import base64

def chacha20_encrypt(key: bytes, plaintext: bytes) -> dict:
    """
    Cifra con ChaCha20: retorna ciphertext b64 y nonce b64.
    Key: 32 bytes (256 bits)
    """
    nonce = get_random_bytes(12)
    cipher = ChaCha20.new(key=key, nonce=nonce)
    ciphertext = cipher.encrypt(plaintext)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode('utf-8'),
        "nonce": base64.b64encode(nonce).decode('utf-8'),
    }

def chacha20_decrypt(key: bytes, ciphertext_b64: str, nonce_b64: str) -> bytes:
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    cipher = ChaCha20.new(key=key, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext

# XOR stream simple (no recomendado para producción, solo demo)
def xor_stream_encrypt(key_stream: bytes, plaintext: bytes) -> str:
    """
    Cifra por XOR con un key_stream (debe tener al menos len(plaintext)).
    Devuelve ciphertext base64.
    """
    ct = bytes([p ^ key_stream[i] for i, p in enumerate(plaintext)])
    return base64.b64encode(ct).decode('utf-8')

def xor_stream_decrypt(key_stream: bytes, ciphertext_b64: str) -> bytes:
    ct = base64.b64decode(ciphertext_b64)
    pt = bytes([ct[i] ^ key_stream[i] for i in range(len(ct))])
    return pt
