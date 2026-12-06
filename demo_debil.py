"""
Demo de ataque: VERSIÓN DÉBIL vs VERSIÓN SEGURA  (Avance 2 / entrega técnica)

Solo se ataca nuestro propio prototipo local. El adversario es el definido en
el Avance 1: un atacante en la red no confiable que puede LEER, MODIFICAR y
REPETIR mensajes (no tiene la llave).

Versión débil = ChaCha20 SIN etiqueta Poly1305, SIN contador y con NONCE FIJO.
Versión segura = tu sensor.py / servidor.py (ChaCha20-Poly1305 + contador AAD).

Uso:  python demo_debil.py
"""
import copy
import json
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from criptografia import cifrar_mensaje
from llaves import generar_llave
from sensor import SensorIoT
from servidor import ServidorIoT

# ---------------------------------------------------------------------------
# VERSIÓN DÉBIL
# ---------------------------------------------------------------------------
# ERROR 3: nonce fijo (ChaCha20 de `cryptography` usa 16 bytes: 4 de contador de bloque + 12 de nonce)
NONCE_FIJO = bytes(16)


def _chacha20(llave, datos):
    """ChaCha20 'a secas': cifra y descifra con XOR, no autentica nada (ERROR 1)."""
    return Cipher(algorithms.ChaCha20(llave, NONCE_FIJO), mode=None).encryptor().update(datos)


class SensorDebil:
    def __init__(self, llave):
        self.llave = llave

    def enviar(self, temperatura, humedad):
        texto = f"SNSR-A1|T={temperatura:05.2f}|H={humedad:05.2f}".encode()
        # ERROR 2: no hay contador ni nada que dé frescura al paquete
        return {"datos_cifrados": _chacha20(self.llave, texto).hex()}


class ServidorDebil:
    def __init__(self, llave):
        self.llave = llave
        self.lecturas = []

    def recibir(self, paquete):
        texto = _chacha20(self.llave, bytes.fromhex(paquete["datos_cifrados"])).decode(errors="replace")
        self.lecturas.append(texto)  # lo acepta todo: no verifica ni integridad ni frescura
        return texto


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def titulo(t):
    print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)


# ---------------------------------------------------------------------------
# ATAQUE 1: bit-flipping (falta de integridad)  -> requerimiento RS-2
# ---------------------------------------------------------------------------
def ataque_bitflip():
    titulo("ATAQUE 1: Bit-flipping (sin etiqueta de autenticación)  [RS-2]")
    llave = generar_llave()

    print("\n--- Versión DÉBIL ---")
    sensor, servidor = SensorDebil(llave), ServidorDebil(llave)
    paquete = sensor.enviar(38.50, 55.10)
    print("[Sensor]   Falla de enfriamiento: la bodega está a 38.50 °C (se cifra y se envía)")
    original = b"38.50"            # el atacante conoce el formato y el valor (texto plano conocido)
    deseado = b"04.50"
    pos = b"SNSR-A1|T=".__len__()  # posición del campo temperatura
    cifrado = bytearray(bytes.fromhex(paquete["datos_cifrados"]))
    cifrado[pos:pos + 5] = xor(cifrado[pos:pos + 5], xor(original, deseado))  # c' = c XOR (viejo XOR nuevo)
    print("[Atacante] Cambia bits del cifrado para que 38.50 se convierta en 04.50 (sin conocer la llave)")
    recibido = servidor.recibir({"datos_cifrados": bytes(cifrado).hex()})
    print(f"[Servidor] ACEPTA y almacena: {recibido}   <-- ¡ataque exitoso, la alarma no se dispara!")

    print("\n--- Versión SEGURA (ChaCha20-Poly1305) ---")
    llave2 = generar_llave()
    sensor2, servidor2 = SensorIoT(llave2), ServidorIoT(llave2)
    p = sensor2.generar_lectura()
    mod = copy.deepcopy(p)
    b = bytearray(bytes.fromhex(mod["datos_cifrados"]))
    b[0] ^= 0x01
    mod["datos_cifrados"] = bytes(b).hex()
    print("[Atacante] Altera un bit del texto cifrado...")
    servidor2.procesar_paquete(mod)


# ---------------------------------------------------------------------------
# ATAQUE 2: replay (falta de frescura)  -> requerimientos RS-4 y RS-5
# ---------------------------------------------------------------------------
def ataque_replay():
    titulo("ATAQUE 2: Replay (sin contador)  [RS-4 y RS-5]")
    llave = generar_llave()

    print("\n--- Versión DÉBIL ---")
    sensor, servidor = SensorDebil(llave), ServidorDebil(llave)
    normal = sensor.enviar(4.00, 55.00)
    print("[Sensor]   Envía una lectura normal de bodega fría: 04.00 °C")
    servidor.recibir(normal)
    print("[Sensor]   Más tarde hay un incendio y la temperatura sube a 60 °C")
    servidor.recibir(sensor.enviar(60.00, 20.00))
    print("[Atacante] Vuelve a mandar la lectura vieja capturada (04.00 °C) para tapar el incendio...")
    servidor.recibir(normal)
    print("[Servidor] Lecturas almacenadas:")
    for i, l in enumerate(servidor.lecturas, 1):
        print(f"   {i}. {l}")
    print("           <-- ¡ataque exitoso! la última lectura 'válida' dice 04.00 °C")

    print("\n--- Versión SEGURA (contador en AAD) ---")
    llave2 = generar_llave()
    sensor2, servidor2 = SensorIoT(llave2), ServidorIoT(llave2)
    p1 = sensor2.generar_lectura()
    servidor2.procesar_paquete(p1)
    servidor2.procesar_paquete(sensor2.generar_lectura())
    print("[Atacante] Reenvía el paquete 1 capturado...")
    servidor2.procesar_paquete(p1)


# ---------------------------------------------------------------------------
# ATAQUE 3: reutilización de nonce  -> requerimiento RS-7
# ---------------------------------------------------------------------------
def ataque_nonce():
    titulo("ATAQUE 3: Nonce reutilizado (misma llave + mismo nonce)  [RS-7]")
    llave = generar_llave()

    print("\n--- Versión DÉBIL ---")
    sensor = SensorDebil(llave)
    c1 = bytes.fromhex(sensor.enviar(24.50, 55.10)["datos_cifrados"])
    c2 = bytes.fromhex(sensor.enviar(31.75, 48.20)["datos_cifrados"])
    print("[Atacante] Captura dos paquetes cifrados (no tiene la llave):")
    print("   c1 =", c1.hex())
    print("   c2 =", c2.hex())
    xor_c = xor(c1, c2)
    print("[Atacante] c1 XOR c2 =", xor_c.hex())
    print("           Con el mismo nonce, el keystream se cancela: c1 XOR c2 = texto1 XOR texto2")
    # El atacante conoce el texto del primer mensaje (p. ej. una lectura que vio en el panel de la bodega)
    p1_conocido = b"SNSR-A1|T=24.50|H=55.10"
    p2_recuperado = xor(xor_c, p1_conocido)
    print(f"[Atacante] Sabe que el paquete 1 era {p1_conocido.decode()!r}")
    print(f"[Atacante] Recupera el paquete 2 completo SIN la llave: {p2_recuperado.decode()!r}   <-- ¡ataque exitoso!")
    keystream = xor(c1, p1_conocido)
    print(f"[Atacante] Además obtuvo el keystream ({keystream.hex()[:24]}...) y puede descifrar cualquier otro paquete igual de largo")

    print("\n--- Versión SEGURA (nonce nuevo por mensaje) ---")
    llave2 = generar_llave()
    m1, m2 = b"SNSR-A1|T=24.50|H=55.10", b"SNSR-A1|T=31.75|H=48.20"
    n1, k1 = cifrar_mensaje(llave2, m1, b"\x00" * 8)
    n2, k2 = cifrar_mensaje(llave2, m2, b"\x00" * 8)
    print("[Atacante] Captura dos paquetes:")
    print("   nonce 1 =", n1.hex())
    print("   nonce 2 =", n2.hex())
    print("   ¿Nonces iguales?", n1 == n2)
    iguales = xor(k1[:len(m1)], k2[:len(m2)]) == xor(m1, m2)
    print("   ¿c1 XOR c2 == texto1 XOR texto2?", iguales, "  <-- no hay relación que explotar, ataque fallido")


def ejecutar_demo():
    print("DEMO DE ATAQUE: versión débil vs versión segura")
    ataque_bitflip()
    ataque_replay()
    ataque_nonce()
    titulo("RESUMEN")
    print("  Ataque         | Versión débil | Versión segura")
    print("  Bit-flipping   | ACEPTADO      | RECHAZADO (etiqueta Poly1305)")
    print("  Replay         | ACEPTADO      | RECHAZADO (contador)")
    print("  Nonce repetido | LEE TEXTO     | Sin relación entre cifrados")


if __name__ == "__main__":
    ejecutar_demo()
