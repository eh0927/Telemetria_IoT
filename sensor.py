import json
import struct
import time
import random
from llaves import generar_llave
from criptografia import cifrar_mensaje

class SensorIoT:
    def __init__(self, llave):
        self.llave = llave
        # Iniciamos el contador en 1. Esto es vital para mitigar ataques de repetición (Replay).
        self.contador = 1 

    def generar_lectura(self):
        """Genera una lectura simulada, la cifra y prepara el paquete de red."""
        
        # 1. Simulamos los datos del entorno
        temperatura = round(random.uniform(20.0, 30.0), 2)
        humedad = round(random.uniform(40.0, 60.0), 2)
        
        datos = {
            "sensor_id": "SNSR-A1",
            "temperatura": temperatura,
            "humedad": humedad
        }
        
        # Convertimos el diccionario a bytes para poder cifrarlo
        mensaje_bytes = json.dumps(datos).encode('utf-8')
        
        # 2. Preparamos el AAD (Datos Autenticados Adicionales)
        # struct.pack('>Q', self.contador) convierte el número entero en 8 bytes (64 bits).
        # El servidor usará esto mismo para comprobar que nadie modificó el contador.
        aad = struct.pack('>Q', self.contador)
        
        # 3. Ciframos usando nuestra función del paso anterior
        nonce, texto_cifrado = cifrar_mensaje(self.llave, mensaje_bytes, aad)
        
        # 4. Construimos el paquete de telemetría final que "viajaría" por la red
        # Convertimos los bytes a hexadecimal para poder enviarlos fácilmente como texto/JSON
        paquete = {
            "nonce": nonce.hex(),
            "contador": self.contador,
            "datos_cifrados": texto_cifrado.hex()
        }
        
        print(f"[Sensor] Lectura generada (Contador: {self.contador}) -> {datos}")
        
        # Incrementamos el contador para que el siguiente mensaje sea diferente
        self.contador += 1
        
        return paquete

if __name__ == "__main__":
    print("--- Simulando Sensor IoT ---")
    
    # En la realidad, esta llave se inyecta de forma segura en la fábrica o instalación.
    # Aquí la generamos temporalmente para la prueba.
    llave_simulada = generar_llave()
    sensor = SensorIoT(llave_simulada)
    
    # Simulamos que el sensor toma 3 lecturas y las prepara para envío
    for _ in range(3):
        paquete_listo = sensor.generar_lectura()
        print(f"[Red] Paquete a transmitir: {paquete_listo}\n")
        time.sleep(1.5)