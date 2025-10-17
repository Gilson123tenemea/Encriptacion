# utils/keygen.py
# Generación de claves AES y RSA y utilidades de conversión/almacenado.

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import os

def generar_aes_key(bits=256):
    """
    Genera una clave AES de tamaño bits (128, 192, 256).
    Devuelve bytes.
    """
    if bits not in (128, 192, 256):
        raise ValueError("bits must be 128, 192, or 256")
    return get_random_bytes(bits // 8)

def generar_rsa_keypair(bits=2048):
    """
    Genera par de claves RSA. Devuelve (private_key_pem, public_key_pem) en bytes.
    """
    key = RSA.generate(bits)
    private_pem = key.export_key(format='PEM')
    public_pem = key.publickey().export_key(format='PEM')
    return private_pem, public_pem

def guardar_archivo_ruta(bytes_data, path):
    """Guarda bytes en el archivo path (crea directorios si es necesario)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(bytes_data)
