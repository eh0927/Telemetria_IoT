"""
Pruebas de requerimientos de seguridad - Avance 2
Telemetría IoT ligera (ChaCha20-Poly1305)

Ejecutar:  python test_requerimientos.py -v
Cada prueba imprime PASA / FALLA y está ligada a un requerimiento (RS-x)
y a una amenaza STRIDE del Avance 1.
"""
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import llaves
from sensor import SensorIoT
from servidor import ServidorIoT


def silencio(fn, *args):
    """Ejecuta fn sin mostrar los print() del sensor/servidor."""
    with redirect_stdout(io.StringIO()):
        return fn(*args)


class PruebasRequerimientos(unittest.TestCase):
    def setUp(self):
        self.llave = llaves.generar_llave()
        self.sensor = SensorIoT(self.llave)
        self.servidor = ServidorIoT(self.llave)

    # Flujo principal (punta a punta)
    def test_flujo_principal(self):
        for _ in range(3):
            paquete = silencio(self.sensor.generar_lectura)
            datos = silencio(self.servidor.procesar_paquete, paquete)
            self.assertIsNotNone(datos)
            self.assertEqual(datos["sensor_id"], "SNSR-A1")
            self.assertTrue(20.0 <= datos["temperatura"] <= 30.0)

    # RS-1 Confidencialidad (STRIDE: I)
    def test_RS1_confidencialidad(self):
        paquete = silencio(self.sensor.generar_lectura)
        cifrado = bytes.fromhex(paquete["datos_cifrados"])
        self.assertNotIn(b"SNSR-A1", cifrado)
        self.assertNotIn(b"temperatura", cifrado)

    # RS-2 Integridad (STRIDE: T)
    def test_RS2_integridad_rechaza_cifrado_alterado(self):
        paquete = silencio(self.sensor.generar_lectura)
        alterado = copy.deepcopy(paquete)
        b = bytearray(bytes.fromhex(alterado["datos_cifrados"]))
        b[0] ^= 0x01  # un solo bit
        alterado["datos_cifrados"] = bytes(b).hex()
        self.assertIsNone(silencio(self.servidor.procesar_paquete, alterado))

    # RS-3 Autenticidad (STRIDE: S)
    def test_RS3_autenticidad_rechaza_llave_distinta(self):
        impostor = SensorIoT(llaves.generar_llave())  # nodo malicioso, otra llave
        paquete = silencio(impostor.generar_lectura)
        self.assertIsNone(silencio(self.servidor.procesar_paquete, paquete))

    # RS-4 Frescura / anti-replay (STRIDE: D, según Avance 1)
    def test_RS4_frescura_rechaza_replay(self):
        paquete = silencio(self.sensor.generar_lectura)
        self.assertIsNotNone(silencio(self.servidor.procesar_paquete, paquete))
        self.assertIsNone(silencio(self.servidor.procesar_paquete, paquete))

    # RS-5 El contador está autenticado como AAD (STRIDE: T + replay)
    def test_RS5_contador_autenticado_aad(self):
        silencio(self.servidor.procesar_paquete, silencio(self.sensor.generar_lectura))
        p2 = silencio(self.sensor.generar_lectura)
        modificado = copy.deepcopy(p2)
        modificado["contador"] = 100  # el atacante "adelanta" el contador
        self.assertIsNone(silencio(self.servidor.procesar_paquete, modificado))
        # y el paquete original sigue siendo válido (el servidor no avanzó)
        self.assertIsNotNone(silencio(self.servidor.procesar_paquete, p2))

    # RS-6 Llaves: 256 bits, CSPRNG, y guardadas fuera del código
    def test_RS6_llave_256_bits_y_unica(self):
        k1, k2 = llaves.generar_llave(), llaves.generar_llave()
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)

    def test_RS6_llave_guardada_fuera_del_codigo(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "llave.key"
            k = llaves.obtener_llave(ruta)       # la crea y guarda
            self.assertTrue(ruta.exists())
            self.assertEqual(k, llaves.obtener_llave(ruta))  # la vuelve a cargar igual
        # la llave no aparece escrita en ningún .py
        self.assertNotIn(k.hex(), "".join(p.read_text(encoding="utf-8") for p in Path(".").glob("*.py")))

    # RS-7 Nonce nuevo en cada mensaje
    def test_RS7_nonces_no_se_repiten(self):
        nonces = {silencio(self.sensor.generar_lectura)["nonce"] for _ in range(2000)}
        self.assertEqual(len(nonces), 2000)
        self.assertTrue(all(len(bytes.fromhex(n)) == 12 for n in nonces))


if __name__ == "__main__":
    unittest.main(verbosity=2)
