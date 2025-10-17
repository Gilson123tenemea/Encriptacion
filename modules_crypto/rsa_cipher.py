# crypto/rsa_cipher.py
# RSA: generación ya en utils; aquí envolvemos OAEP para cifrado/descifrado.

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64

def rsa_encrypt(public_pem: bytes, plaintext: bytes) -> str:
    """
    Cifra con la clave pública (PEM) usando OAEP.
    Devuelve ciphertext en base64 (string).
    """
    pub = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub)
    ciphertext = cipher.encrypt(plaintext)
    return base64.b64encode(ciphertext).decode('utf-8')

def rsa_decrypt(private_pem: bytes, ciphertext_b64: str) -> bytes:
    """
    Descifra con la clave privada (PEM) usando OAEP.
    Devuelve plaintext bytes.
    """
    priv = RSA.import_key(private_pem)
    cipher = PKCS1_OAEP.new(priv)
    ciphertext = base64.b64decode(ciphertext_b64)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext
