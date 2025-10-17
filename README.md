# ProyectoCriptografia

## Resumen
Aplicación educativa que implementa y demuestra técnicas de criptografía:
- Encriptación simétrica (AES-GCM: 128/192/256)
- Encriptación asimétrica (RSA OAEP)
- Hashing (SHA-256 / SHA-512)
- Criptografía de flujo (ChaCha20 y XOR-demo)
- Encriptación híbrida (AES + RSA)

Interfaz construida con Streamlit. No usa base de datos; claves y resultados opcionales se guardan en `results/`.

## Requisitos
- Python 3.9+
- Dependencias en `requirements.txt`:
  - streamlit
  - pycryptodome

## Instalación
1. Crear y activar entorno virtual.
2. `pip install -r requirements.txt`
3. `streamlit run app/main.py`

## Estructura
(la misma estructura descrita en la documentación)

## Cómo evaluar tiempos (sugerencia para rúbrica)
- Repetir cada operación (p. ej. 100 ejecuciones) y promediar tiempos.
- Registrar en `results/tiempos.txt`:
  - algoritmo, tamaño clave, tiempo_promedio_cifrado_ms, tiempo_promedio_descifrado_ms

## Notas de seguridad (importante)
- Usar AES-GCM (autenticado) para evitar ataques de manipulación.
- RSA con OAEP para mayor seguridad frente a ataques basados en padding.
- La implementación XOR es únicamente educativa — **no** usar en producción.
- Para producción, manejar almacenamiento de claves privadas con KMS o módulos seguros.

## Autor
Gilson Tenemea (Tu nombre / estudiante)
