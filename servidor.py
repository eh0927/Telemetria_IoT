import json
import struct
from criptografia import descifrar_mensaje
from cryptography.exceptions import InvalidTag

class ServidorIoT:
    def __init__(self, llave):
        self.llave = llave
        # El servidor recuerda el último contador que recibió para rechazar repetidos
        self.ultimo_contador = 0 

    def procesar_paquete(self, paquete):
        print(f"\n[Servidor] Analizando paquete recibido con contador {paquete['contador']}...")
        
        # 1. Extraemos los datos del paquete (viene de la red en formato JSON/texto)
        contador_recibido = paquete["contador"]
        nonce_bytes = bytes.fromhex(paquete["nonce"])
        cifrado_bytes = bytes.fromhex(paquete["datos_cifrados"])
        
        # 2. Defensa contra Ataques de Repetición (Replay Attack)
        if contador_recibido <= self.ultimo_contador:
            print("ALERTA: Paquete rechazado. El contador es antiguo o repetido (Posible ataque Replay).")
            return None
            
        # 3. Reconstruimos el AAD (debe ser exactamente igual al que hizo el sensor)
        aad = struct.pack('>Q', contador_recibido)
        
        # 4. Intentamos descifrar y autenticar
        try:
            # decrypt() validará la etiqueta Poly1305 automáticamente
            mensaje_bytes = descifrar_mensaje(self.llave, nonce_bytes, cifrado_bytes, aad)
            
            # Si el código llega a esta línea, la firma es 100% válida.
            # Actualizamos nuestro registro del último contador válido
            self.ultimo_contador = contador_recibido
            
            # Convertimos los bytes de vuelta a un diccionario de Python
            datos = json.loads(mensaje_bytes.decode('utf-8'))
            print(f"Paquete válido y auténtico. Datos: {datos}")
            return datos
            
        except InvalidTag:
            # Esto ocurre si el atacante modificó el texto cifrado, el nonce, o el contador
            print("ALERTA: Paquete rechazado. Falló la verificación de integridad (Posible manipulación de datos).")
            return None

if __name__ == "__main__":
    print("Módulo del servidor listo. La integración final la haremos en main.py")