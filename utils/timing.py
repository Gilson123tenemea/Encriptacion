# utils/timing.py
# Funciones para medir tiempos de ejecución (en milisegundos) y registrar resultados.

import time

def medir_tiempo_ms(func, *args, **kwargs):
    """
    Ejecuta func con los parámetros dados y devuelve:
    (resultado, tiempo_en_ms)
    """
    t0 = time.perf_counter()
    resultado = func(*args, **kwargs)
    t1 = time.perf_counter()
    tiempo_ms = (t1 - t0) * 1000.0
    return resultado, tiempo_ms

def now_ms():
    """Devuelve el timestamp actual en ms (float)."""
    return time.perf_counter() * 1000.0
