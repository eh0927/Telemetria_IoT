import os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

def cifrar_mensaje(llave, mensaje, aad):
    """
    Cifra un mensaje usando ChaCha20-Poly1305.
    Retorna el nonce utilizado y el texto cifrado (que incluye la etiqueta de autenticación).
    """
    # Generamos un nonce único de 12 bytes (96 bits)
    nonce = os.urandom(12)
    
    # Inicializamos el algoritmo con la llave de 256 bits
    chacha = ChaCha20Poly1305(llave)
    
    # encrypt() cifra el mensaje y autentica tanto el mensaje como el AAD
    texto_cifrado = chacha.encrypt(nonce, mensaje, aad)
    
    return nonce, texto_cifrado

def descifrar_mensaje(llave, nonce, texto_cifrado, aad):
    """
    Descifra y verifica la autenticidad del mensaje y del AAD.
    """
    chacha = ChaCha20Poly1305(llave)
    
    # decrypt() verifica la etiqueta de Poly1305. Si algo fue alterado, lanza InvalidTag
    mensaje_original = chacha.decrypt(nonce, texto_cifrado, aad)
    return mensaje_original

if __name__ == "__main__":
    # Importamos la función que creaste en el paso anterior
    from llaves import generar_llave
    
    llave_prueba = generar_llave()
    mensaje_prueba = b'{"temperatura": 24.5, "humedad": 60}'
    
    # AAD: Datos que no se cifran, pero se protegen contra modificaciones (ej. contador)
    contador_aad = b'contador=1'
    
    print("Mensaje original:", mensaje_prueba.decode('utf-8'))
    
    # 1. Ciframos
    nonce, cifrado = cifrar_mensaje(llave_prueba, mensaje_prueba, contador_aad)
    print("\nNonce (12 bytes):", nonce.hex())
    print("Texto cifrado + Etiqueta:", cifrado.hex())
    
    # 2. Desciframos
    descifrado = descifrar_mensaje(llave_prueba, nonce, cifrado, contador_aad)
    print("\nMensaje descifrado:", descifrado.decode('utf-8'))