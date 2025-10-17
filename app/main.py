# app/main.py
# Interfaz Streamlit para probar AES, RSA, Hashing, Stream Cipher y Encriptación Híbrida.
# Ejecutar: streamlit run app/main.py

import sys
import os

# 🧩 Agregar el directorio raíz ANTES de cualquier import local
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if ROOT_DIR not in sys.path:
    sys.path.append(ROOT_DIR)

# 🔹 Ahora sí importa los módulos
import streamlit as st
import base64
from modules_crypto import aes_cipher, rsa_cipher, hashing, stream_cipher, hybrid
from utils import keygen, timing

# Configuración de la página
st.set_page_config(page_title="Proyecto Criptografía", layout="centered")
st.title("Proyecto: Sistema de Cifrado (Demo)")


st.markdown("""
Aplicación demostrativa para:
- Encriptación simétrica (AES-GCM: 128,192,256)
- Encriptación asimétrica (RSA OAEP)
- Hashing (SHA-256 / SHA-512)
- Criptografía de flujo (ChaCha20 / XOR)
- Encriptación híbrida (AES + RSA)
""")

# Sidebar: Generación de claves
st.sidebar.header("Generar claves y parámetros")

if "rsa_private" not in st.session_state:
    st.session_state.rsa_private = None
    st.session_state.rsa_public = None

gen_rsa = st.sidebar.button("Generar par RSA (2048 bits)")
if gen_rsa:
    priv, pub = keygen.generar_rsa_keypair(2048)
    st.session_state.rsa_private = priv
    st.session_state.rsa_public = pub
    st.sidebar.success("Par RSA generado y cargado en sesión (2048 bits).")

st.sidebar.write("Clave pública actual:")
if st.session_state.rsa_public:
    st.sidebar.code(st.session_state.rsa_public.decode()[:200] + "...\n(omitted)")
else:
    st.sidebar.write("No hay clave pública generada.")

# Sección: Mensaje de prueba
st.header("Probar cifrado/descifrado")
message = st.text_area("Ingresa un mensaje (texto)", value="Hola mundo. Mensaje secreto.", height=120)
message_bytes = message.encode('utf-8')

col1, col2 = st.columns(2)

# AES
with col1:
    st.subheader("AES-GCM (Simétrico)")
    key_size = st.selectbox("Tamaño de clave AES (bits)", options=[128, 192, 256], index=2)
    generar_aes = st.button("Generar clave AES nueva")
    if generar_aes or "aes_key" not in st.session_state:
        st.session_state.aes_key = keygen.generar_aes_key(key_size)
        st.success(f"Clave AES generada ({key_size} bits).")
    st.write(f"Clave AES (base64): {base64.b64encode(st.session_state.aes_key).decode('utf-8')[:60]}...")

    if st.button("Cifrar con AES"):
        (aes_res, tiempo) = timing.medir_tiempo_ms(aes_cipher.aes_encrypt_gcm, st.session_state.aes_key, message_bytes)
        st.session_state.last_aes = aes_res
        st.write("Cifrado AES (package):")
        st.json(aes_res)
        st.info(f"Tiempo cifrado AES: {tiempo:.3f} ms")

    if st.button("Descifrar con AES"):
        if "last_aes" not in st.session_state:
            st.error("Primero cifra con AES para obtener los parámetros.")
        else:
            try:
                (pt, tiempo_d) = timing.medir_tiempo_ms(
                    aes_cipher.aes_decrypt_gcm,
                    st.session_state.aes_key,
                    st.session_state.last_aes["ciphertext"],
                    st.session_state.last_aes["nonce"],
                    st.session_state.last_aes["tag"]
                )
                st.success("Descifrado correcto.")
                st.write(pt.decode('utf-8'))
                st.info(f"Tiempo descifrado AES: {tiempo_d:.3f} ms")
            except Exception as e:
                st.error(f"Error al descifrar AES: {e}")

# RSA
with col2:
    st.subheader("RSA OAEP (Asimétrico)")
    if st.session_state.rsa_public is None:
        st.warning("Genera un par RSA en la barra lateral primero.")
    else:
        if st.button("Cifrar mensaje con RSA (público)"):
            (ct_b64, t) = timing.medir_tiempo_ms(rsa_cipher.rsa_encrypt, st.session_state.rsa_public, message_bytes)
            st.session_state.last_rsa_ct = ct_b64
            st.write("Cipher (base64):")
            st.code(ct_b64[:200] + "...(omitted)")
            st.info(f"Tiempo cifrado RSA: {t:.3f} ms")

        if st.button("Descifrar RSA (privado)"):
            if st.session_state.rsa_private is None or "last_rsa_ct" not in st.session_state:
                st.error("Genera RSA y cifra antes de descifrar.")
            else:
                try:
                    (pt, t2) = timing.medir_tiempo_ms(rsa_cipher.rsa_decrypt, st.session_state.rsa_private, st.session_state.last_rsa_ct)
                    st.success("Descifrado RSA OK.")
                    st.write(pt.decode('utf-8'))
                    st.info(f"Tiempo descifrado RSA: {t2:.3f} ms")
                except Exception as e:
                    st.error(f"Error RSA: {e}")

# Hashing
st.subheader("Hashing")
hash_choice = st.selectbox("Algoritmo de Hash", ["SHA-256", "SHA-512"])
if st.button("Generar Hash"):
    if hash_choice == "SHA-256":
        h = hashing.sha256_hash(message_bytes)
    else:
        h = hashing.sha512_hash(message_bytes)
    st.code(h)
    st.write("Longitud:", len(h), "hex chars")

# Stream cipher
st.subheader("Criptografía de Flujo")
if st.button("Generar clave ChaCha20 (32 bytes)"):
    st.session_state.chacha_key = keygen.generar_aes_key(256)  # 32 bytes
    st.success("Clave ChaCha20 generada.")
if st.button("Cifrar con ChaCha20"):
    if "chacha_key" not in st.session_state:
        st.error("Genera la clave ChaCha20 primero.")
    else:
        (res, t) = timing.medir_tiempo_ms(stream_cipher.chacha20_encrypt, st.session_state.chacha_key, message_bytes)
        st.session_state.last_chacha = res
        st.json(res)
        st.info(f"Tiempo cifrado ChaCha20: {t:.3f} ms")

if st.button("Descifrar ChaCha20"):
    if "last_chacha" not in st.session_state:
        st.error("Primero cifra con ChaCha20.")
    else:
        try:
            (pt, t2) = timing.medir_tiempo_ms(stream_cipher.chacha20_decrypt, st.session_state.chacha_key, st.session_state.last_chacha["ciphertext"], st.session_state.last_chacha["nonce"])
            st.write(pt.decode('utf-8'))
            st.info(f"Tiempo descifrado ChaCha20: {t2:.3f} ms")
        except Exception as e:
            st.error(f"Error ChaCha20: {e}")

# Hybrid
st.subheader("Encriptación Híbrida (AES + RSA)")
if st.button("Hibrido: cifrar (AES + RSA pública)"):
    if st.session_state.rsa_public is None:
        st.error("Genera par RSA primero.")
    else:
        (pkg, t) = timing.medir_tiempo_ms(hybrid.hybrid_encrypt, st.session_state.rsa_public, message_bytes)
        st.session_state.hybrid_pkg = pkg
        st.json(pkg)
        st.info(f"Tiempo encriptación híbrida: {t:.3f} ms")

if st.button("Híbrido: descifrar (RSA privado + AES)"):
    if st.session_state.rsa_private is None or "hybrid_pkg" not in st.session_state:
        st.error("Genera RSA y empaqueta primero.")
    else:
        try:
            (pt, t2) = timing.medir_tiempo_ms(hybrid.hybrid_decrypt, st.session_state.rsa_private, st.session_state.hybrid_pkg)
            st.success("Descifrado híbrido OK.")
            st.write(pt.decode('utf-8'))
            st.info(f"Tiempo descifrado híbrido: {t2:.3f} ms")
        except Exception as e:
            st.error(f"Error híbrido: {e}")

st.markdown("---")
st.write("Tip: utiliza los botones en orden: generar claves -> cifrar -> descifrar.")
st.write("Los tiempos mostrados son medianas simples por ejecución única (para la rúbrica se recomienda repetir n veces y promediar).")
