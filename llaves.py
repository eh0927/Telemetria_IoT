import os
import secrets
from pathlib import Path

# La llave NUNCA va escrita en el código. Se lee de:
#   1) la variable de entorno LLAVE_IOT_HEX (producción / aprovisionamiento), o
#   2) el archivo claves/llave_iot.key (fuera del control de versiones, ver .gitignore)
ARCHIVO_LLAVE = Path(__file__).parent / "claves" / "llave_iot.key"
VARIABLE_ENTORNO = "LLAVE_IOT_HEX"


def generar_llave():
    """
    Genera una llave criptográfica de 256 bits con una fuente segura (CSPRNG).
    """
    return secrets.token_bytes(32)


def guardar_llave(llave, ruta=ARCHIVO_LLAVE):
    """Guarda la llave (en hex) fuera del código, con permisos solo para el dueño."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(llave.hex())
    try:
        os.chmod(ruta, 0o600)  # en Windows no tiene efecto, no pasa nada
    except OSError:
        pass


def cargar_llave(ruta=ARCHIVO_LLAVE):
    """Carga la llave desde la variable de entorno o desde el archivo."""
    hex_env = os.environ.get(VARIABLE_ENTORNO)
    if hex_env:
        llave = bytes.fromhex(hex_env.strip())
    else:
        llave = bytes.fromhex(Path(ruta).read_text().strip())
    if len(llave) != 32:
        raise ValueError("La llave debe medir exactamente 32 bytes (256 bits)")
    return llave


def obtener_llave(ruta=ARCHIVO_LLAVE):
    """Aprovisionamiento: usa la llave guardada; si no existe, la genera y la guarda."""
    if os.environ.get(VARIABLE_ENTORNO) or Path(ruta).exists():
        return cargar_llave(ruta)
    llave = generar_llave()
    guardar_llave(llave, ruta)
    return llave


if __name__ == "__main__":
    llave = obtener_llave()
    print("Llave lista (cargada/guardada fuera del código)")
    print("Tamaño:", len(llave), "bytes =", len(llave) * 8, "bits")
    print("Archivo:", ARCHIVO_LLAVE)
