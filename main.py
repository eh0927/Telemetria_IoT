import copy
import time
from llaves import obtener_llave
from sensor import SensorIoT
from servidor import ServidorIoT

def simular_red():
    print("=== INICIANDO SIMULACIÓN IOT CON CHACHA20-POLY1305 ===\n")
    
    # 1. Aprovisionamiento
    # Compartimos la misma llave secreta simétrica entre el sensor y el servidor.
    llave_maestra = obtener_llave()
    
    sensor = SensorIoT(llave_maestra)
    servidor = ServidorIoT(llave_maestra)
    
    # ---------------------------------------------------------
    # ESCENARIO 1: TRÁFICO NORMAL
    # ---------------------------------------------------------
    print("--- ESCENARIO 1: Operación normal ---")
    paquete_1 = sensor.generar_lectura()
    servidor.procesar_paquete(paquete_1)
    time.sleep(1)
    
    paquete_2 = sensor.generar_lectura()
    servidor.procesar_paquete(paquete_2)
    time.sleep(1)

    # ---------------------------------------------------------
    # ESCENARIO 2: ATAQUE DE REPETICIÓN (REPLAY)
    # ---------------------------------------------------------
    print("\n--- ESCENARIO 2: Ataque de Repetición (Replay) ---")
    print("[Atacante] Capturó el Paquete 1 de la red y lo vuelve a enviar al servidor...")
    
    # El servidor debería rechazarlo porque su contador interno ya avanzó.
    servidor.procesar_paquete(paquete_1)
    time.sleep(1)

    # ---------------------------------------------------------
    # ESCENARIO 3: ATAQUE DE MODIFICACIÓN DE DATOS (TAMPERING)
    # ---------------------------------------------------------
    print("\n--- ESCENARIO 3: Ataque de Modificación (Tampering) ---")
    paquete_3 = sensor.generar_lectura()
    
    print("[Atacante] Intercepta el Paquete 3 y modifica el texto en claro (el contador)...")
    paquete_modificado = copy.deepcopy(paquete_3)
    
    # El atacante sabe que el servidor rechaza contadores viejos, así que le pone un "100".
    # Como el contador es AAD, al cambiarlo, la firma matemática (Poly1305) se rompe.
    paquete_modificado["contador"] = 100 
    
    print(f"[Atacante] Enviando paquete alterado al servidor...")
    servidor.procesar_paquete(paquete_modificado)

if __name__ == "__main__":
    simular_red()