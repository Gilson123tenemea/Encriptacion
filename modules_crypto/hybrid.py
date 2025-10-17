# crypto/hybrid.py
# Encriptación híbrida: cifrar un mensaje con AES-GCM y cifrar la clave AES con RSA-OAEP.

from modules_crypto.aes_cipher import aes_encrypt_gcm, aes_decrypt_gcm
from modules_crypto.rsa_cipher import rsa_encrypt, rsa_decrypt
import base64

def hybrid_encrypt(receiver_public_pem: bytes, message: bytes, aes_key: bytes = None) -> dict:
    """
    1) Si no se da aes_key, se genera (caller puede pasar una).
    2) Cifra message con AES-GCM usando aes_key.
    3) Cifra aes_key con public RSA.
    Devuelve dict con: encrypted_key (b64), aes_cipher (ciphertext, nonce, tag)
    """
    if aes_key is None:
        from Crypto.Random import get_random_bytes
        aes_key = get_random_bytes(32)  # AES-256 por defecto
    aes_res = aes_encrypt_gcm(aes_key, message)
    enc_key_b64 = rsa_encrypt(receiver_public_pem, aes_key)
    return {
        "encrypted_key": enc_key_b64,
        "aes": aes_res
    }

def hybrid_decrypt(receiver_private_pem: bytes, hybrid_package: dict) -> bytes:
    """
    1) Descifra la clave AES con RSA (OAEP).
    2) Usa AES-GCM para descifrar el mensaje.
    Expect hybrid_package = {"encrypted_key": str, "aes": {"ciphertext":..., "nonce":..., "tag":...}}
    """
    enc_key_b64 = hybrid_package["encrypted_key"]
    aes_key = rsa_decrypt(receiver_private_pem, enc_key_b64)
    aes_pkg = hybrid_package["aes"]
    plaintext = aes_decrypt_gcm(aes_key, aes_pkg["ciphertext"], aes_pkg["nonce"], aes_pkg["tag"])
    return plaintext
