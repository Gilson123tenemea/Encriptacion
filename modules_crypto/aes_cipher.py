# crypto/aes_cipher.py
# Implementación AES-GCM para cifrado y descifrado (autenticado).
# Soporta claves de 128, 192 y 256 bits.

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

def aes_encrypt_gcm(key: bytes, plaintext: bytes) -> dict:
    """
    Cifra plaintext con AES-GCM usando key.
    Devuelve dict con: ciphertext (base64), nonce (b64), tag (b64)
    """
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {
        "ciphertext": base64.b64encode(ciphertext).decode('utf-8'),
        "nonce": base64.b64encode(cipher.nonce).decode('utf-8'),
        "tag": base64.b64encode(tag).decode('utf-8'),
    }

def aes_decrypt_gcm(key: bytes, ciphertext_b64: str, nonce_b64: str, tag_b64: str) -> bytes:
    """
    Descifra y verifica AES-GCM. Lanza ValueError si la verificación falla.
    """
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext
