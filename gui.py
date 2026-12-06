"""
Interfaz gráfica - Telemetría IoT ligera (ChaCha20-Poly1305)

Ponla en la MISMA carpeta que llaves.py, criptografia.py, sensor.py,
servidor.py, main.py y demo_debil.py, y ejecuta:

    python gui_avance2.py

Secciones (menú de la izquierda, en este orden):
  - Sensor IoT        : qué hace el sensor paso a paso cada vez que genera una lectura
  - Servidor          : qué hace el servidor con cada paquete que recibe
  - Atacante          : ataques manuales (interceptar, leer, replay, alterar, suplantar)
  - Tiempo real       : historia animada + escenarios rápidos (antes "Simulación")
  - vs Versión débil  : los mismos ataques contra la versión débil y la segura, lado a lado
  - Llave             : estado de la llave (guardada fuera del código)
"""
import copy
import io
import json
import os
import queue
import struct
import threading
import tkinter as tk
from tkinter import messagebox
from contextlib import redirect_stdout

from cryptography.exceptions import InvalidTag

import demo_debil
import llaves
from criptografia import descifrar_mensaje
from sensor import SensorIoT
from servidor import ServidorIoT

# ----------------------------- colores -----------------------------
BG = "#f3f5fa"
HEADER = "#1f3864"
SIDEBAR = "#16294a"
SIDEBAR_HOVER = "#243d6b"
SIDEBAR_ON = "#2f5597"
CARD = "#ffffff"
TXT = "#1c2540"
MUTED = "#6b7491"
AZUL, NARANJA, ROJO, VERDE, GRIS = "#2f6fdb", "#e08a1e", "#d64545", "#2e9e5b", "#7a8499"
MORADO = "#7b4bc4"

FUENTE = "Segoe UI"


def limpio(t):
    """Quita caracteres fuera del BMP (algunos Tk antiguos fallan con ellos, p. ej. la sirena)."""
    return "".join(c for c in t if ord(c) <= 0xFFFF).replace("\ufe0f", "")


def silencio():
    return redirect_stdout(io.StringIO())


class LineWriter:
    """Sustituye a stdout: junta lo que se imprime y lo manda línea por línea a una cola."""

    def __init__(self, q):
        self.q, self.buf = q, ""

    def write(self, t):
        self.buf += t
        while "\n" in self.buf:
            linea, self.buf = self.buf.split("\n", 1)
            self.q.put(linea)

    def flush(self):
        if self.buf:
            self.q.put(self.buf)
            self.buf = ""


def boton(parent, texto, color, cmd):
    return tk.Button(parent, text=texto, command=cmd, bg=color, fg="white", activebackground=color,
                     activeforeground="white", relief="flat", bd=0, padx=14, pady=8, cursor="hand2",
                     font=(FUENTE, 10, "bold"))


def panel_texto(parent):
    """Zona de texto con estilo de 'tarjetas' (cada línea tiene su fondo)."""
    t = tk.Text(parent, wrap="word", bg=CARD, fg=TXT, relief="flat", bd=0, padx=10, pady=10,
                font=(FUENTE, 10), state="disabled", cursor="arrow", highlightthickness=0)
    base = dict(lmargin1=10, lmargin2=10, rmargin=10, spacing1=3, spacing3=3)
    t.tag_config("titulo", font=(FUENTE, 11, "bold"), foreground=HEADER, spacing1=12, spacing3=4)
    t.tag_config("sensor", background="#e8f0fe", foreground="#173a78", **base)
    t.tag_config("atacante", background="#fff1dc", foreground="#8a4b00", **base)
    t.tag_config("servidor", background="#eef0f5", foreground="#39425c", **base)
    t.tag_config("bien", background="#dff5e6", foreground="#14532d", font=(FUENTE, 10, "bold"), **base)
    t.tag_config("mal", background="#fde2e2", foreground="#8b1a1a", font=(FUENTE, 10, "bold"), **base)
    t.tag_config("info", foreground=MUTED, **base)
    return t


def agregar(t, texto, tag):
    t.config(state="normal")
    t.insert("end", limpio(texto) + "\n", tag)
    t.config(state="disabled")
    t.see("end")


def vaciar_texto(t):
    t.config(state="normal")
    t.delete("1.0", "end")
    t.config(state="disabled")


def clasificar(linea):
    """Devuelve (texto_a_mostrar, etiqueta) para una línea impresa por el sistema."""
    s = linea.strip()
    if not s or set(s) <= set("=-"):
        return None, None
    if s.startswith("---") or s.startswith("==="):
        return s.strip("-= ").strip(), "titulo"
    if "ALERTA" in s:
        return "✖  " + limpio(s).replace("ALERTA:", "").strip(), "mal"
    if "válido" in s:
        return "✔  " + limpio(s).replace("✅", "").strip(), "bien"
    if s.startswith("[Sensor]"):
        return s, "sensor"
    if s.startswith("[Atacante]"):
        return s, "atacante"
    if s.startswith("[Servidor]"):
        return s.replace("[Servidor] ", "Servidor: "), "servidor"
    return s, "info"


def leer_paquete(llave, paquete):
    """Descifra un paquete (solo lo puede hacer quien tiene la llave) y devuelve el diccionario."""
    nonce = bytes.fromhex(paquete["nonce"])
    cifrado = bytes.fromhex(paquete["datos_cifrados"])
    aad = struct.pack(">Q", paquete["contador"])
    return json.loads(descifrar_mensaje(llave, nonce, cifrado, aad).decode("utf-8"))


def corto(hexa, n=40):
    return hexa if len(hexa) <= n else hexa[:n] + "…"


def lineas_evento(ev):
    """Pasos que sigue el servidor con un paquete: [(texto, etiqueta), ...]."""
    c, antes = ev["contador"], ev["antes"]
    nuevo = c > antes
    out = [(f"Paquete con contador {c}  (origen: {ev['origen']})", "titulo"),
           (f"1) ¿El contador {c} es mayor que el último aceptado ({antes})?   {'SÍ' if nuevo else 'NO'}",
            "bien" if nuevo else "mal")]
    if not nuevo:
        out.append(("2) Etiqueta Poly1305: no se revisa, el paquete ya se descartó", "info"))
        out.append(("Resultado: RECHAZADO, paquete repetido o viejo (replay)", "mal"))
    elif ev["estado"] == "ok":
        out.append(("2) Etiqueta Poly1305: VÁLIDA", "bien"))
        out.append((f"3) Descifra y guarda: {ev['datos']['temperatura']} °C, {ev['datos']['humedad']} %", "bien"))
        out.append(("Resultado: ACEPTADO", "bien"))
    else:
        out.append(("2) Etiqueta Poly1305: INVÁLIDA", "mal"))
        out.append(("Resultado: RECHAZADO, el paquete fue alterado o no viene de un sensor con la llave", "mal"))
    return out


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Telemetría IoT ligera - ChaCha20-Poly1305")
        self.geometry("1180x740")
        self.minsize(980, 640)
        self.configure(bg=BG)
        self.q_sim, self.q_demo, self.q_eventos = queue.Queue(), queue.Queue(), queue.Queue()
        self.aceptados = self.rechazados = 0
        self.paquete_1 = None
        self.ultimo_paquete = None
        self.lado = None
        self.lecturas_gen = 0
        self.lecturas_guardadas = 0
        self.rechazos_srv = 0
        self.nueva_sesion(silencioso=True)

        cab = tk.Frame(self, bg=HEADER, height=64)
        cab.pack(fill="x")
        cab.pack_propagate(False)
        tk.Label(cab, text="Telemetría IoT ligera", bg=HEADER, fg="white",
                 font=(FUENTE, 17, "bold")).pack(side="left", padx=20)
        tk.Label(cab, text="ChaCha20-Poly1305", bg=HEADER, fg="#b8c7e6",
                 font=(FUENTE, 10)).pack(side="left", padx=4, pady=(8, 0))

        cuerpo = tk.Frame(self, bg=BG)
        cuerpo.pack(fill="both", expand=True)
        menu = tk.Frame(cuerpo, bg=SIDEBAR, width=200)
        menu.pack(side="left", fill="y")
        menu.pack_propagate(False)
        self.contenido = tk.Frame(cuerpo, bg=BG)
        self.contenido.pack(side="left", fill="both", expand=True, padx=16, pady=16)

        self.paginas = {}
        self.botones_menu = {}
        for nombre, texto in [("sensor", "   Sensor IoT"), ("servidor", "   Servidor"),
                              ("atacante", "   Atacante"), ("tiempo", "   Tiempo real"),
                              ("demo", "   vs Versión débil"), ("llave", "   Llave")]:
            b = tk.Label(menu, text=texto, bg=SIDEBAR, fg="white", anchor="w", padx=12, pady=14,
                         font=(FUENTE, 11), cursor="hand2")
            b.pack(fill="x", pady=(12, 0) if nombre == "sensor" else 0)
            b.bind("<Button-1>", lambda e, n=nombre: self.mostrar(n))
            b.bind("<Enter>", lambda e, n=nombre: self.hover(n, True))
            b.bind("<Leave>", lambda e, n=nombre: self.hover(n, False))
            self.botones_menu[nombre] = b
            self.paginas[nombre] = tk.Frame(self.contenido, bg=BG)

        self.armar_sensor(self.paginas["sensor"])
        self.armar_servidor(self.paginas["servidor"])
        self.armar_atacante(self.paginas["atacante"])
        self.armar_tiempo(self.paginas["tiempo"])
        self.armar_demo(self.paginas["demo"])
        self.armar_llave(self.paginas["llave"])
        self.actual = None
        self.mostrar("sensor")
        self.after(60, self.vaciar)

    # ------------------------- navegación -------------------------
    def mostrar(self, nombre):
        if self.actual:
            self.paginas[self.actual].pack_forget()
        self.paginas[nombre].pack(fill="both", expand=True)
        self.actual = nombre
        for n, b in self.botones_menu.items():
            b.config(bg=SIDEBAR_ON if n == nombre else SIDEBAR)

    def hover(self, nombre, dentro):
        if nombre != self.actual:
            self.botones_menu[nombre].config(bg=SIDEBAR_HOVER if dentro else SIDEBAR)

    def tarjeta(self, parent):
        return tk.Frame(parent, bg=CARD, highlightbackground="#dde2ee", highlightthickness=1)

    def titulo_pagina(self, p, titulo, sub):
        tk.Label(p, text=titulo, bg=BG, fg=TXT, font=(FUENTE, 15, "bold")).pack(anchor="w")
        tk.Label(p, text=sub, bg=BG, fg=MUTED, font=(FUENTE, 10), justify="left").pack(anchor="w", pady=(0, 10))

    def contador(self, parent, texto, color):
        c = self.tarjeta(parent)
        c.pack(side="left", padx=(0, 10), ipadx=14, ipady=6)
        n = tk.Label(c, text="0", bg=CARD, fg=color, font=(FUENTE, 22, "bold"))
        n.pack(anchor="w", padx=12)
        tk.Label(c, text=texto, bg=CARD, fg=MUTED, font=(FUENTE, 9)).pack(anchor="w", padx=12)
        return n

    def pasos_chips(self, parent, pasos, color):
        f = tk.Frame(parent, bg=BG)
        f.pack(fill="x", pady=(0, 10))
        for i, t in enumerate(pasos, 1):
            tk.Label(f, text=f" {i}  {t} ", bg=color, fg="white", font=(FUENTE, 9, "bold"),
                     padx=6, pady=5).pack(side="left", padx=(0, 6))

    # ------------------------- sesión y enlaces con el sistema -------------------------
    def nueva_sesion(self, silencioso=False):
        self.llave = llaves.generar_llave()
        self.sensor = SensorIoT(self.llave)
        self.servidor = ServidorIoT(self.llave)
        self.paquete_1 = None
        self.ultimo_paquete = None
        self.aceptados = self.rechazados = 0
        self.lecturas_gen = self.lecturas_guardadas = self.rechazos_srv = 0
        self.captura = None
        self.a_intentos = self.a_denegados = self.a_exitos = 0
        if not silencioso:
            self.lbl_ok.config(text="0")
            self.lbl_mal.config(text="0")
            agregar(self.txt_sim, "Nueva sesión: llave temporal nueva y contadores en cero", "titulo")
            self.limpiar_sensor()
            self.limpiar_servidor()
            self.limpiar_atacante()

    def generar_y_registrar(self):
        """El sensor genera una lectura; la sección 'Sensor IoT' se entera."""
        paquete = self.sensor.generar_lectura()
        self.ultimo_paquete = paquete
        self.q_eventos.put(("sensor", copy.deepcopy(paquete)))
        return paquete

    def recibir_y_registrar(self, paquete, origen):
        """El servidor procesa un paquete; la sección 'Servidor' se entera."""
        c, antes = paquete["contador"], self.servidor.ultimo_contador
        datos = self.servidor.procesar_paquete(paquete)
        estado = "ok" if datos is not None else "rechazado"
        self.q_eventos.put(("servidor", dict(origen=origen, contador=c, antes=antes, estado=estado, datos=datos)))
        return datos

    def correr(self, fn, q):
        def tarea():
            w = LineWriter(q)
            with redirect_stdout(w):
                try:
                    fn()
                finally:
                    w.flush()
        threading.Thread(target=tarea, daemon=True).start()

    # ------------------------- Escenarios rápidos (pestaña de Tiempo real) -------------------------
    def armar_sim(self, p):
        tk.Label(p, text="Escenarios contra la versión segura. Primero corre el tráfico normal; "
                         "luego prueba los ataques.", bg=BG, fg=MUTED, font=(FUENTE, 10)).pack(anchor="w", pady=(0, 8))
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 10))
        boton(fila, "1. Tráfico normal", AZUL, self.escenario_normal).pack(side="left", padx=(0, 8))
        boton(fila, "2. Ataque Replay", NARANJA, self.escenario_replay).pack(side="left", padx=(0, 8))
        boton(fila, "3. Ataque Tampering", ROJO, self.escenario_tampering).pack(side="left", padx=(0, 8))
        boton(fila, "Nueva sesión", GRIS, self.nueva_sesion).pack(side="left", padx=(0, 8))
        boton(fila, "Limpiar", GRIS, lambda: vaciar_texto(self.txt_sim)).pack(side="left")

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 10))
        self.lbl_ok = self.contador(cont, "Paquetes aceptados", VERDE)
        self.lbl_mal = self.contador(cont, "Paquetes rechazados", ROJO)

        marco = self.tarjeta(p)
        marco.pack(fill="both", expand=True)
        self.txt_sim = panel_texto(marco)
        self.txt_sim.pack(fill="both", expand=True)
        agregar(self.txt_sim, "Listo. Usa los botones de arriba.", "info")

    def escenario_normal(self):
        def f():
            print("--- ESCENARIO 1: Operación normal ---")
            self.paquete_1 = self.generar_y_registrar()
            self.recibir_y_registrar(self.paquete_1, "Simulación")
            self.recibir_y_registrar(self.generar_y_registrar(), "Simulación")
        self.correr(f, self.q_sim)

    def escenario_replay(self):
        def f():
            print("--- ESCENARIO 2: Ataque de repetición (Replay) ---")
            if self.paquete_1 is None:
                print("Primero corre el escenario 1 para tener un paquete que repetir.")
                return
            print("[Atacante] Capturó el paquete 1 y lo vuelve a enviar...")
            self.recibir_y_registrar(self.paquete_1, "Atacante (replay)")
        self.correr(f, self.q_sim)

    def escenario_tampering(self):
        def f():
            print("--- ESCENARIO 3: Ataque de modificación (Tampering) ---")
            p = self.generar_y_registrar()
            print("[Atacante] Intercepta el paquete y cambia el contador a 100...")
            m = copy.deepcopy(p)
            m["contador"] = 100
            self.recibir_y_registrar(m, "Atacante (tampering)")
        self.correr(f, self.q_sim)

    # ------------------------- Sensor IoT -------------------------
    def armar_sensor(self, p):
        self.titulo_pagina(p, "Sensor IoT",
                           "Cada vez que genera una lectura, el sensor sigue estos pasos antes de mandarla a la red.")
        self.pasos_chips(p, ["Mide", "Contador +1", "Nonce nuevo", "Cifra + etiqueta", "Envía"], NARANJA)
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 10))
        boton(fila, "Generar lectura", AZUL, self.sensor_generar).pack(side="left", padx=(0, 8))
        boton(fila, "Enviar último paquete al servidor", VERDE, self.sensor_enviar).pack(side="left", padx=(0, 8))
        boton(fila, "Limpiar", GRIS, self.limpiar_sensor).pack(side="left")

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 10))
        self.lbl_temp = self.contador(cont, "Temperatura (°C)", ROJO)
        self.lbl_hum = self.contador(cont, "Humedad (%)", AZUL)
        self.lbl_gen = self.contador(cont, "Lecturas generadas", HEADER)
        self.lbl_temp.config(text="--")
        self.lbl_hum.config(text="--")

        marco = self.tarjeta(p)
        marco.pack(fill="both", expand=True)
        self.txt_sensor = panel_texto(marco)
        self.txt_sensor.pack(fill="both", expand=True)
        agregar(self.txt_sensor, "Presiona 'Generar lectura' para ver al sensor trabajar.", "info")

    def limpiar_sensor(self):
        vaciar_texto(self.txt_sensor)
        self.lbl_temp.config(text="--")
        self.lbl_hum.config(text="--")
        self.lbl_gen.config(text=str(self.lecturas_gen))

    def sensor_generar(self):
        with silencio():
            self.generar_y_registrar()

    def sensor_enviar(self):
        if self.ultimo_paquete is None:
            agregar(self.txt_sensor, "Primero genera una lectura.", "info")
            return
        with silencio():
            self.recibir_y_registrar(copy.deepcopy(self.ultimo_paquete), "Sensor IoT")
        agregar(self.txt_sensor, "Paquete enviado al servidor (mira la sección Servidor).", "sensor")

    def mostrar_sensor(self, paquete):
        self.lecturas_gen += 1
        self.lbl_gen.config(text=str(self.lecturas_gen))
        c = paquete["contador"]
        cifrado = bytes.fromhex(paquete["datos_cifrados"])
        try:
            datos = leer_paquete(self.llave, paquete)
            self.lbl_temp.config(text=str(datos["temperatura"]))
            self.lbl_hum.config(text=str(datos["humedad"]))
            medida = f"1) Mide: temperatura {datos['temperatura']} °C, humedad {datos['humedad']} %"
        except Exception:
            medida = "1) Mide la temperatura y la humedad"
        agregar(self.txt_sensor, f"Lectura número {c}", "titulo")
        agregar(self.txt_sensor, medida, "sensor")
        agregar(self.txt_sensor, f"2) Contador de 64 bits = {c}  (se autentica como AAD, viaja en claro)", "sensor")
        agregar(self.txt_sensor, f"3) Nonce nuevo de 96 bits: {paquete['nonce']}", "sensor")
        agregar(self.txt_sensor, f"4) Cifra con ChaCha20-Poly1305 y le pega la etiqueta de {len(cifrado[-16:])} bytes",
                "sensor")
        agregar(self.txt_sensor, f"    datos cifrados: {corto(cifrado[:-16].hex())}", "info")
        agregar(self.txt_sensor, f"    etiqueta Poly1305: {cifrado[-16:].hex()}", "info")
        agregar(self.txt_sensor, "5) Paquete listo para viajar por la red: [nonce + contador + cifrado + etiqueta]",
                "bien")

    # ------------------------- Servidor -------------------------
    def armar_servidor(self, p):
        self.titulo_pagina(p, "Servidor",
                           "Con cada paquete que llega, el servidor hace estas comprobaciones en orden.")
        self.pasos_chips(p, ["Recibe", "¿Contador nuevo?", "¿Etiqueta válida?", "Descifra y guarda"], VERDE)
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 10))
        boton(fila, "Limpiar registro", GRIS, self.limpiar_servidor).pack(side="left")

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 10))
        self.lbl_ultimo = self.contador(cont, "Último contador aceptado", HEADER)
        self.lbl_guardadas = self.contador(cont, "Lecturas guardadas", VERDE)
        self.lbl_rechaz = self.contador(cont, "Paquetes rechazados", ROJO)

        cols = tk.Frame(p, bg=BG)
        cols.pack(fill="both", expand=True)
        cols.columnconfigure(0, weight=3, uniform="s")
        cols.columnconfigure(1, weight=2, uniform="s")
        cols.rowconfigure(1, weight=1)
        tk.Label(cols, text="Registro de verificación", bg=HEADER, fg="white", font=(FUENTE, 10, "bold"),
                 pady=6).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        tk.Label(cols, text="Lecturas guardadas", bg=VERDE, fg="white", font=(FUENTE, 10, "bold"),
                 pady=6).grid(row=0, column=1, sticky="ew", padx=(6, 0))
        m1, m2 = self.tarjeta(cols), self.tarjeta(cols)
        m1.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        m2.grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        self.txt_srv, self.txt_guardadas = panel_texto(m1), panel_texto(m2)
        self.txt_srv.pack(fill="both", expand=True)
        self.txt_guardadas.pack(fill="both", expand=True)
        agregar(self.txt_srv, "Esperando paquetes... (genera tráfico en Sensor IoT, Atacante o Tiempo real)", "info")

    def limpiar_servidor(self):
        vaciar_texto(self.txt_srv)
        vaciar_texto(self.txt_guardadas)
        self.lecturas_guardadas = self.rechazos_srv = 0
        self.lbl_guardadas.config(text="0")
        self.lbl_rechaz.config(text="0")
        self.lbl_ultimo.config(text=str(self.servidor.ultimo_contador))

    def mostrar_servidor(self, ev):
        for texto, tag in lineas_evento(ev):
            agregar(self.txt_srv, texto, tag)
        if ev["estado"] == "ok":
            self.lecturas_guardadas += 1
            d = ev["datos"]
            agregar(self.txt_guardadas, f"#{ev['contador']}   {d['sensor_id']}   {d['temperatura']} °C   "
                                        f"{d['humedad']} %", "bien")
        else:
            self.rechazos_srv += 1
        self.lbl_ultimo.config(text=str(self.servidor.ultimo_contador))
        self.lbl_guardadas.config(text=str(self.lecturas_guardadas))
        self.lbl_rechaz.config(text=str(self.rechazos_srv))

    # ------------------------- Atacante -------------------------
    def armar_atacante(self, p):
        self.titulo_pagina(p, "Atacante",
                           "Está en la red no confiable: puede leer, modificar y repetir paquetes, "
                           "pero no tiene la llave. Prueba cada ataque y mira qué decide el servidor.")
        self.pasos_chips(p, ["Intercepta", "Copia", "Altera o repite", "Envía", "El servidor recibe"], ROJO)
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 6))
        boton(fila, "1. Interceptar paquete", MORADO, self.atq_interceptar).pack(side="left", padx=(0, 8))
        boton(fila, "2. Leer sin la llave", MORADO, self.atq_leer).pack(side="left", padx=(0, 8))
        boton(fila, "3. Replay", MORADO, self.atq_replay).pack(side="left", padx=(0, 8))
        self.lbl_captura = tk.Label(fila, text="Sin paquete capturado", bg=BG, fg=MUTED,
                                    font=(FUENTE, 10, "bold"))
        self.lbl_captura.pack(side="left", padx=8)
        fila2 = tk.Frame(p, bg=BG)
        fila2.pack(fill="x", pady=(0, 10))
        boton(fila2, "4. Alterar el cifrado", MORADO, self.atq_alterar_cifrado).pack(side="left", padx=(0, 8))
        boton(fila2, "5. Alterar el contador", MORADO, self.atq_alterar_contador).pack(side="left", padx=(0, 8))
        boton(fila2, "6. Suplantar al sensor", MORADO, self.atq_suplantar).pack(side="left", padx=(0, 8))
        boton(fila2, "Limpiar", GRIS, self.limpiar_atacante).pack(side="left")

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 10))
        self.lbl_a_int = self.contador(cont, "Intentos del atacante", NARANJA)
        self.lbl_a_den = self.contador(cont, "Accesos denegados", VERDE)
        self.lbl_a_exi = self.contador(cont, "Ataques exitosos", ROJO)

        marco = self.tarjeta(p)
        marco.pack(fill="both", expand=True)
        self.txt_atq = panel_texto(marco)
        self.txt_atq.pack(fill="both", expand=True)
        agregar(self.txt_atq, "Empieza con '1. Interceptar paquete'. Los paquetes que se envíen "
                              "también aparecen en las secciones Sensor IoT y Servidor.", "info")

    def limpiar_atacante(self):
        vaciar_texto(self.txt_atq)
        self.a_intentos = self.a_denegados = self.a_exitos = 0
        self.lbl_a_int.config(text="0")
        self.lbl_a_den.config(text="0")
        self.lbl_a_exi.config(text="0")
        self.lbl_captura.config(text="Sin paquete capturado")

    def atq_log(self, texto, tag):
        agregar(self.txt_atq, texto, tag)

    def atq_registrar(self, denegado):
        self.a_intentos += 1
        if denegado:
            self.a_denegados += 1
        else:
            self.a_exitos += 1
        self.lbl_a_int.config(text=str(self.a_intentos))
        self.lbl_a_den.config(text=str(self.a_denegados))
        self.lbl_a_exi.config(text=str(self.a_exitos))

    def atq_hay_captura(self):
        if self.captura is None:
            self.atq_log("Primero intercepta un paquete (botón 1).", "info")
            return False
        return True

    def atq_nuevo_paquete(self):
        with silencio():
            return self.generar_y_registrar()

    def atq_enviar(self, paquete, origen):
        """Manda el paquete al servidor y muestra cómo decidió."""
        c, antes = paquete["contador"], self.servidor.ultimo_contador
        with silencio():
            datos = self.recibir_y_registrar(paquete, origen)
        ev = dict(origen=origen, contador=c, antes=antes,
                  estado="ok" if datos is not None else "rechazado", datos=datos)
        for texto, tag in lineas_evento(ev):
            self.atq_log(texto, tag)
        self.atq_registrar(datos is None)

    def atq_interceptar(self):
        with silencio():
            p = self.generar_y_registrar()
            self.recibir_y_registrar(copy.deepcopy(p), "Sensor IoT")
        self.captura = copy.deepcopy(p)
        c = p["contador"]
        self.atq_log(f"Paquete {c} interceptado", "titulo")
        self.atq_log("[Sensor] Mandó una lectura legítima y el servidor la aceptó.", "sensor")
        self.atq_log(f"[Atacante] Copió el paquete que viajaba por la red (contador {c}). Esto es lo que ve:",
                     "atacante")
        self.atq_log(f"    contador (en claro): {c}", "info")
        self.atq_log(f"    nonce: {p['nonce']}", "info")
        self.atq_log(f"    datos cifrados: {corto(p['datos_cifrados'], 64)}", "info")
        self.atq_log("El contador viaja en claro, pero el contenido está cifrado.", "info")
        self.lbl_captura.config(text=f"Paquete capturado: contador {c}")

    def atq_leer(self):
        if not self.atq_hay_captura():
            return
        c = self.captura["contador"]
        self.atq_log(f"Intento: leer el paquete {c}", "titulo")
        nonce = bytes.fromhex(self.captura["nonce"])
        cifrado = bytes.fromhex(self.captura["datos_cifrados"])
        aad = struct.pack(">Q", c)
        try:
            descifrar_mensaje(llaves.generar_llave(), nonce, cifrado, aad)
            self.atq_log("El atacante logró leerlo (esto no debería pasar).", "mal")
            self.atq_registrar(False)
        except InvalidTag:
            self.atq_log("[Atacante] Intentó descifrar con una llave inventada...", "atacante")
            self.atq_log("✖  ACCESO DENEGADO: sin la llave, el contenido sigue siendo ilegible", "mal")
            self.atq_registrar(True)

    def atq_replay(self):
        if not self.atq_hay_captura():
            return
        c = self.captura["contador"]
        self.atq_log(f"Intento: replay del paquete {c}", "titulo")
        self.atq_log(f"[Atacante] Reenvía la copia del paquete {c} al servidor...", "atacante")
        self.atq_enviar(copy.deepcopy(self.captura), "Atacante (replay)")

    def atq_alterar_cifrado(self):
        p = self.atq_nuevo_paquete()
        m = copy.deepcopy(p)
        b = bytearray(bytes.fromhex(m["datos_cifrados"]))
        b[0] ^= 0x01
        m["datos_cifrados"] = bytes(b).hex()
        self.atq_log("Intento: alterar el texto cifrado", "titulo")
        self.atq_log(f"[Atacante] Interceptó la lectura {p['contador']} antes de que llegara y le cambió 1 bit "
                     "del texto cifrado.", "atacante")
        self.atq_enviar(m, "Atacante (datos alterados)")

    def atq_alterar_contador(self):
        p = self.atq_nuevo_paquete()
        m = copy.deepcopy(p)
        m["contador"] = 100
        self.atq_log("Intento: alterar el contador", "titulo")
        self.atq_log(f"[Atacante] Interceptó la lectura {p['contador']} y cambió el contador a 100 para saltarse "
                     "la revisión de replay.", "atacante")
        self.atq_enviar(m, "Atacante (contador alterado)")

    def atq_suplantar(self):
        falso = SensorIoT(llaves.generar_llave())
        falso.contador = self.servidor.ultimo_contador + 1  # contador que sí parece nuevo
        with silencio():
            paquete = falso.generar_lectura()
        self.atq_log("Intento: suplantar al sensor", "titulo")
        self.atq_log(f"[Atacante] Fabricó un paquete con su propia llave y contador {paquete['contador']}.",
                     "atacante")
        self.atq_enviar(paquete, "Atacante (suplantación)")

    # ------------------------- Tiempo real (historia + escenarios) -------------------------
    def armar_tiempo(self, p):
        barra = tk.Frame(p, bg=BG)
        barra.pack(fill="x", pady=(0, 10))
        tk.Label(barra, text="Simulación en tiempo real", bg=BG, fg=TXT,
                 font=(FUENTE, 15, "bold")).pack(side="left", padx=(0, 20))
        self.sub, self.sub_btn = {}, {}
        for clave, texto in [("hist", "Tiempo Real"), ("esc", "Escenarios")]:
            b = tk.Label(barra, text=texto, padx=16, pady=7, font=(FUENTE, 10, "bold"), cursor="hand2")
            b.pack(side="left", padx=(0, 6))
            b.bind("<Button-1>", lambda e, k=clave: self.mostrar_sub(k))
            self.sub_btn[clave] = b
            self.sub[clave] = tk.Frame(p, bg=BG)
        self.armar_historia(self.sub["hist"])
        self.armar_sim(self.sub["esc"])
        self.sub_actual = None
        self.mostrar_sub("hist")

    def mostrar_sub(self, clave):
        if self.sub_actual:
            self.sub[self.sub_actual].pack_forget()
        self.sub[clave].pack(fill="both", expand=True)
        self.sub_actual = clave
        for k, b in self.sub_btn.items():
            b.config(bg=HEADER if k == clave else "#dde2ee", fg="white" if k == clave else TXT)

    # ------------------------- Historia animada -------------------------
    def armar_historia(self, p):
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 8))
        self.btn_sig = boton(fila, "Siguiente  ▶", AZUL, self.siguiente)
        self.btn_sig.pack(side="left", padx=(0, 8))
        self.btn_auto = boton(fila, "Reproducir automático", VERDE, self.toggle_auto)
        self.btn_auto.pack(side="left", padx=(0, 8))
        boton(fila, "Reiniciar", GRIS, self.historia_reiniciar).pack(side="left", padx=(0, 14))
        self.lbl_paso = tk.Label(fila, text="", bg=BG, fg=MUTED, font=(FUENTE, 10, "bold"))
        self.lbl_paso.pack(side="left")

        cap = self.tarjeta(p)
        cap.pack(fill="x", pady=(0, 8))
        self.lbl_cap_t = tk.Label(cap, text="", bg=CARD, fg=HEADER, font=(FUENTE, 12, "bold"), anchor="w")
        self.lbl_cap_t.pack(fill="x", padx=14, pady=(8, 0))
        self.lbl_cap = tk.Label(cap, text="", bg=CARD, fg=TXT, font=(FUENTE, 10), anchor="w", justify="left",
                                wraplength=880)
        self.lbl_cap.pack(fill="x", padx=14, pady=(0, 8))

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 8))
        self.lbl_intentos = self.contador(cont, "Intentos del atacante", NARANJA)
        self.lbl_denegados = self.contador(cont, "Accesos denegados", VERDE)
        self.lbl_robada = self.contador(cont, "Información robada", ROJO)

        esc = self.tarjeta(p)
        esc.pack(fill="x", pady=(0, 8))
        self.cv = tk.Canvas(esc, width=960, height=265, bg=CARD, highlightthickness=0)
        self.cv.pack(fill="x")

        marco = self.tarjeta(p)
        marco.pack(fill="both", expand=True)
        self.txt_hist = panel_texto(marco)
        self.txt_hist.pack(fill="both", expand=True)

        self.pasos_historia = [self.h0, self.h1, self.h2, self.h3, self.h4, self.h5,
                               self.h6, self.h7, self.h8, self.h9, self.h10]
        self.h_auto = False
        self.h_animando = False
        self.historia_reiniciar()

    # --- escena ---
    def dibujar_escena(self):
        c = self.cv
        c.delete("all")
        c.create_line(210, 100, 750, 100, fill="#9aa3ba", width=3, dash=(6, 4))
        c.create_text(480, 80, text="Red no confiable", fill=MUTED, font=(FUENTE, 10, "italic"))
        self.s_box = c.create_rectangle(30, 40, 210, 160, fill="#e8f0fe", outline=AZUL, width=3)
        c.create_text(120, 58, text="SENSOR IoT", fill=AZUL, font=(FUENTE, 11, "bold"))
        self.s_txt = c.create_text(120, 108, text="", width=160, fill=TXT, font=(FUENTE, 9))
        self.v_box = c.create_rectangle(750, 40, 930, 160, fill="#eef0f5", outline=GRIS, width=3)
        c.create_text(840, 58, text="SERVIDOR", fill=HEADER, font=(FUENTE, 11, "bold"))
        self.v_txt = c.create_text(840, 108, text="", width=160, fill=TXT, font=(FUENTE, 9))
        self.a_box = c.create_rectangle(380, 175, 580, 255, fill="#fff1dc", outline=NARANJA, width=3)
        c.create_text(480, 192, text="ATACANTE", fill=NARANJA, font=(FUENTE, 11, "bold"))
        self.a_txt = c.create_text(480, 226, text="", width=185, fill=TXT, font=(FUENTE, 9))

    def estado(self, quien, texto, color=None):
        item = {"s": self.s_txt, "v": self.v_txt, "a": self.a_txt}[quien]
        self.cv.itemconfig(item, text=limpio(texto), fill=color or TXT)

    def veredicto(self, ok):
        if ok:
            self.cv.itemconfig(self.v_box, fill="#dff5e6", outline=VERDE)
            self.estado("v", "ACEPTADO ✔\nContador y etiqueta válidos. Lectura guardada.", VERDE)
        else:
            self.cv.itemconfig(self.v_box, fill="#fde2e2", outline=ROJO)
            self.estado("v", "ACCESO DENEGADO ✖\nPaquete rechazado.", ROJO)

    def reset_servidor_escena(self):
        self.cv.itemconfig(self.v_box, fill="#eef0f5", outline=GRIS)
        self.estado("v", "Esperando paquetes")

    def crear_paquete(self, x, y, texto, color):
        r = self.cv.create_rectangle(x - 40, y - 14, x + 40, y + 14, fill=color, outline="")
        t = self.cv.create_text(x, y, text=texto, fill="white", font=(FUENTE, 9, "bold"))
        return [r, t]

    def animar(self, items, dx, dy, done=None, frames=28):
        self.h_animando = True
        self.btn_sig.config(state="disabled")

        def paso(i):
            if i >= frames:
                self.h_animando = False
                self.btn_sig.config(state="normal")
                if done:
                    done()
                return
            for it in items:
                self.cv.move(it, dx / frames, dy / frames)
            self.after(18, lambda: paso(i + 1))
        paso(0)

    def borrar(self, items, ms=900):
        self.after(ms, lambda: [self.cv.delete(i) for i in items])

    # --- control ---
    def caption(self, titulo, texto):
        self.lbl_cap_t.config(text=titulo)
        self.lbl_cap.config(text=texto)

    def intento(self, denegado=True):
        self.h_intentos += 1
        self.lbl_intentos.config(text=str(self.h_intentos))
        if denegado:
            self.h_denegados += 1
            self.lbl_denegados.config(text=str(self.h_denegados))

    def historia_reiniciar(self):
        self.h_auto = False
        self.btn_auto.config(text="Reproducir automático")
        self.h_llave = llaves.generar_llave()
        self.h_sensor = SensorIoT(self.h_llave)
        self.h_servidor = ServidorIoT(self.h_llave)
        self.h_intentos = self.h_denegados = 0
        self.h_paso = -1
        self.h_pk = []
        self.h_animando = False
        self.lbl_intentos.config(text="0")
        self.lbl_denegados.config(text="0")
        self.lbl_robada.config(text="0")
        vaciar_texto(self.txt_hist)
        self.dibujar_escena()
        self.btn_sig.config(state="normal", text="Siguiente  ▶")
        self.lbl_paso.config(text=f"Paso 0 de {len(self.pasos_historia)}")
        self.caption("Inicio",
                     "Presiona 'Siguiente' para avanzar, o 'Reproducir automático' para verla en tiempo real.")

    def siguiente(self):
        if self.h_animando or self.h_paso + 1 >= len(self.pasos_historia):
            return
        self.h_paso += 1
        self.lbl_paso.config(text=f"Paso {self.h_paso + 1} de {len(self.pasos_historia)}")
        self.reset_servidor_escena()
        self.pasos_historia[self.h_paso]()
        if self.h_paso + 1 >= len(self.pasos_historia):
            self.btn_sig.config(state="disabled", text="Fin de la historia")
            self.h_auto = False
            self.btn_auto.config(text="Reproducir automático")

    def toggle_auto(self):
        self.h_auto = not self.h_auto
        self.btn_auto.config(text="Pausar" if self.h_auto else "Reproducir automático")
        if self.h_auto:
            self.auto_tick()

    def auto_tick(self):
        if not self.h_auto:
            return
        if not self.h_animando and self.h_paso + 1 < len(self.pasos_historia):
            self.siguiente()
        if self.h_auto:
            self.after(2600, self.auto_tick)

    def log(self, texto, tag):
        agregar(self.txt_hist, texto, tag)

    def h_nuevo_paquete(self):
        with silencio():
            return self.h_sensor.generar_lectura()

    def h_enviar(self, paquete, origen):
        c, antes = paquete["contador"], self.h_servidor.ultimo_contador
        with silencio():
            datos = self.h_servidor.procesar_paquete(paquete)
        ev = dict(origen=origen, contador=c, antes=antes, estado="ok" if datos is not None else "rechazado",
                  datos=datos)
        for texto, tag in lineas_evento(ev):
            self.log(texto, tag)
        self.veredicto(datos is not None)
        return datos is not None

    # --- los pasos de la historia ---
    def h0(self):
        self.caption("1. Aprovisionamiento",
                     "Un administrador crea una llave secreta de 256 bits y la instala en el sensor y en el "
                     "servidor. El atacante no la tiene.")
        self.log("1. Aprovisionamiento", "titulo")
        self.log("El administrador instala la misma llave de 256 bits en el sensor y en el servidor.", "info")
        self.estado("s", "Llave instalada ✔", VERDE)
        self.estado("v", "Llave instalada ✔", VERDE)
        self.estado("a", "No tiene la llave ✖", ROJO)

    def h1(self):
        self.caption("2. El sensor mide y cifra",
                     "El sensor toma una lectura, le pone contador 1 y la cifra con ChaCha20-Poly1305.")
        self.h_p1 = self.h_nuevo_paquete()
        d = leer_paquete(self.h_llave, self.h_p1)
        self.log("2. El sensor mide y cifra", "titulo")
        self.log(f"Lectura real: {d['temperatura']} °C y {d['humedad']} % de humedad", "sensor")
        self.log(f"Contador {self.h_p1['contador']}, nonce {self.h_p1['nonce']}", "sensor")
        self.log("Todo queda cifrado y con una etiqueta Poly1305 que lo protege.", "sensor")
        self.estado("s", f"Midió {d['temperatura']} °C y {d['humedad']} %\nPaquete cifrado y enviado", AZUL)
        self.h_pk = self.crear_paquete(250, 100, "paquete 1", AZUL)

    def h2(self):
        self.caption("3. El atacante intercepta el paquete",
                     "El paquete viaja por una red que no es de confianza. El atacante hace una copia.")
        self.log("3. El atacante intercepta el paquete", "titulo")

        def fin():
            self.estado("a", "Copió el paquete que pasó por la red", NARANJA)
            self.log("[Atacante] Copió el paquete. Esto es lo único que ve:", "atacante")
            self.log(f"    {corto(self.h_p1['datos_cifrados'], 64)}", "info")
        self.animar(self.h_pk, 230, 0, fin)

    def h3(self):
        self.caption("4. Intento 1: robar la información",
                     "El atacante intenta descifrar el paquete con una llave inventada. Sin la llave correcta "
                     "no puede leer nada.")
        self.log("4. Intento 1: leer la información", "titulo")
        self.intento()
        nonce = bytes.fromhex(self.h_p1["nonce"])
        cifrado = bytes.fromhex(self.h_p1["datos_cifrados"])
        aad = struct.pack(">Q", self.h_p1["contador"])
        try:
            descifrar_mensaje(llaves.generar_llave(), nonce, cifrado, aad)
            self.log("El atacante logró leerlo (esto no debería pasar).", "mal")
            self.lbl_robada.config(text="1")
        except InvalidTag:
            self.log("[Atacante] Intentó descifrar con una llave inventada...", "atacante")
            self.log("✖  ACCESO DENEGADO: sin la llave, el contenido sigue siendo ilegible", "mal")
            self.estado("a", "Intentó descifrar con una llave inventada\nACCESO DENEGADO ✖", ROJO)

    def h4(self):
        self.caption("5. El paquete legítimo llega al servidor",
                     "El paquete original sigue su camino. El servidor verifica el contador y la etiqueta, y lo "
                     "acepta.")
        self.log("5. El paquete legítimo llega al servidor", "titulo")

        def fin():
            self.h_enviar(self.h_p1, "Sensor IoT")
            self.borrar(self.h_pk)
        self.animar(self.h_pk, 230, 0, fin)

    def h5(self):
        self.caption("6. Intento 2: repetir un mensaje viejo (replay)",
                     "El atacante reenvía la copia que guardó para hacerse pasar por el sensor.")
        self.log("6. Intento 2: replay", "titulo")
        self.intento()
        self.estado("a", "Reenvía la copia del paquete 1", NARANJA)
        copia = self.crear_paquete(580, 210, "copia 1", NARANJA)
        self.log("[Atacante] Reenvía la copia del paquete 1 al servidor...", "atacante")

        def fin():
            self.h_enviar(copy.deepcopy(self.h_p1), "Atacante (replay)")
            self.borrar(copia)
        self.animar(copia, 120, -110, fin)

    def h6(self):
        self.caption("7. Intento 3: modificar los datos",
                     "El sensor manda una lectura nueva. El atacante cambia un bit del texto cifrado para "
                     "falsificar la temperatura.")
        self.log("7. Intento 3: modificar los datos", "titulo")
        self.intento()
        p2 = self.h_nuevo_paquete()
        self.estado("s", "Envía la lectura 2", AZUL)
        pk = self.crear_paquete(250, 100, "paquete 2", AZUL)

        def alterar():
            m = copy.deepcopy(p2)
            b = bytearray(bytes.fromhex(m["datos_cifrados"]))
            b[0] ^= 0x01
            m["datos_cifrados"] = bytes(b).hex()
            self.cv.itemconfig(pk[0], fill=ROJO)
            self.cv.itemconfig(pk[1], text="alterado")
            self.estado("a", "Cambió 1 bit del cifrado", NARANJA)
            self.log("[Atacante] Interceptó el paquete 2 y le cambió 1 bit del texto cifrado.", "atacante")

            def llega():
                self.h_enviar(m, "Atacante (datos alterados)")
                self.borrar(pk)
            self.after(500, lambda: self.animar(pk, 220, 0, llega))
        self.animar(pk, 230, 0, alterar)

    def h7(self):
        self.caption("8. Intento 4: modificar el contador",
                     "Otro paquete nuevo. Esta vez el atacante cambia el contador a 100 para saltarse la "
                     "revisión de replay. Pero el contador está protegido como AAD.")
        self.log("8. Intento 4: modificar el contador", "titulo")
        self.intento()
        p3 = self.h_nuevo_paquete()
        self.estado("s", "Envía la lectura 3", AZUL)
        pk = self.crear_paquete(250, 100, "paquete 3", AZUL)

        def alterar():
            m = copy.deepcopy(p3)
            m["contador"] = 100
            self.cv.itemconfig(pk[0], fill=ROJO)
            self.cv.itemconfig(pk[1], text="contador 100")
            self.estado("a", "Cambió el contador a 100", NARANJA)
            self.log("[Atacante] Interceptó el paquete 3 y cambió el contador a 100.", "atacante")

            def llega():
                self.h_enviar(m, "Atacante (contador alterado)")
                self.borrar(pk)
            self.after(500, lambda: self.animar(pk, 220, 0, llega))
        self.animar(pk, 230, 0, alterar)

    def h8(self):
        self.caption("9. Intento 5: hacerse pasar por el sensor",
                     "El atacante fabrica su propio paquete, cifrado con su propia llave, e intenta que el "
                     "servidor lo acepte.")
        self.log("9. Intento 5: suplantar al sensor", "titulo")
        self.intento()
        falso = SensorIoT(llaves.generar_llave())
        falso.contador = 50
        with silencio():
            paquete = falso.generar_lectura()
        self.estado("a", "Fabricó un paquete con su propia llave", NARANJA)
        self.log("[Atacante] Fabricó un paquete falso con su propia llave y contador 50.", "atacante")
        pk = self.crear_paquete(580, 210, "falso", MORADO)

        def fin():
            self.h_enviar(paquete, "Atacante (suplantación)")
            self.borrar(pk)
        self.animar(pk, 120, -110, fin)

    def h9(self):
        self.caption("10. El sistema legítimo sigue funcionando",
                     "Los intentos del atacante no rompieron nada: una lectura legítima nueva se acepta sin "
                     "problema.")
        self.log("10. El sistema legítimo sigue funcionando", "titulo")
        p4 = self.h_nuevo_paquete()
        self.estado("s", "Envía la lectura 4", AZUL)
        pk = self.crear_paquete(250, 100, "paquete 4", AZUL)

        def fin():
            self.h_enviar(p4, "Sensor IoT")
            self.borrar(pk)
        self.animar(pk, 450, 0, fin, frames=45)

    def h10(self):
        self.caption("11. Resumen",
                     "El atacante intentó leer, repetir, modificar datos, modificar el contador y suplantar. "
                     "Todos los intentos fueron rechazados.")
        self.log("11. Resumen", "titulo")
        self.log(f"Intentos del atacante: {self.h_intentos}   |   accesos denegados: {self.h_denegados}", "bien")
        self.log("Información robada: 0", "bien")
        self.log("Confidencialidad: sin la llave no se puede leer el contenido (ChaCha20)", "info")
        self.log("Integridad y autenticidad: cualquier cambio rompe la etiqueta Poly1305", "info")
        self.log("Frescura: el contador estrictamente creciente descarta los replays", "info")
        self.estado("a", "No logró nada ✖", ROJO)
        self.estado("s", "Sigue operando con normalidad ✔", VERDE)
        self.estado("v", "Sin lecturas falsas guardadas ✔", VERDE)

    # ------------------------- Demo versión débil -------------------------
    def armar_demo(self, p):
        self.titulo_pagina(p, "Versión débil contra versión segura",
                           "El mismo ataque se prueba contra ambas versiones.")
        fila = tk.Frame(p, bg=BG)
        fila.pack(fill="x", pady=(0, 10))
        for texto, fn, color in [("Bit-flipping", demo_debil.ataque_bitflip, ROJO),
                                 ("Replay", demo_debil.ataque_replay, NARANJA),
                                 ("Nonce repetido", demo_debil.ataque_nonce, AZUL),
                                 ("Demo completa", demo_debil.ejecutar_demo, HEADER)]:
            boton(fila, texto, color, lambda f=fn: self.lanzar_demo(f)).pack(side="left", padx=(0, 8))
        boton(fila, "Limpiar", GRIS, self.limpiar_demo).pack(side="left")

        cont = tk.Frame(p, bg=BG)
        cont.pack(fill="x", pady=(0, 10))
        self.lbl_exito = self.contador(cont, "Ataques que funcionaron en la débil", ROJO)
        self.lbl_bloq = self.contador(cont, "Ataques bloqueados por la segura", VERDE)
        self.exitos = self.bloqueos = 0

        paneles = tk.Frame(p, bg=BG)
        paneles.pack(fill="both", expand=True)
        paneles.columnconfigure(0, weight=1, uniform="a")
        paneles.columnconfigure(1, weight=1, uniform="a")
        paneles.rowconfigure(1, weight=1)
        tk.Label(paneles, text="VERSIÓN DÉBIL  (sin Poly1305, sin contador, nonce fijo)", bg=ROJO, fg="white",
                 font=(FUENTE, 10, "bold"), pady=6).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        tk.Label(paneles, text="VERSIÓN SEGURA  (ChaCha20-Poly1305 + contador)", bg=VERDE, fg="white",
                 font=(FUENTE, 10, "bold"), pady=6).grid(row=0, column=1, sticky="ew", padx=(6, 0))
        m1, m2 = self.tarjeta(paneles), self.tarjeta(paneles)
        m1.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        m2.grid(row=1, column=1, sticky="nsew", padx=(6, 0))
        self.txt_debil, self.txt_segura = panel_texto(m1), panel_texto(m2)
        self.txt_debil.pack(fill="both", expand=True)
        self.txt_segura.pack(fill="both", expand=True)
        agregar(self.txt_debil, "Elige un ataque arriba.", "info")
        agregar(self.txt_segura, "Elige un ataque arriba.", "info")

    def limpiar_demo(self):
        vaciar_texto(self.txt_debil)
        vaciar_texto(self.txt_segura)
        self.exitos = self.bloqueos = 0
        self.lbl_exito.config(text="0")
        self.lbl_bloq.config(text="0")

    def lanzar_demo(self, fn):
        self.lado = None
        self.correr(fn, self.q_demo)

    def linea_demo(self, linea):
        s = linea.strip()
        if "Versión DÉBIL" in s:
            self.lado = "d"
            return
        if "Versión SEGURA" in s:
            self.lado = "s"
            return
        if s.startswith("ATAQUE") or s.startswith("RESUMEN") or s.startswith("DEMO DE ATAQUE"):
            if s.startswith("RESUMEN"):
                self.lado = None
            elif s.startswith("ATAQUE"):
                self.lado = None
                for t in (self.txt_debil, self.txt_segura):
                    agregar(t, s.split("[")[0].strip(), "titulo")
            return
        if self.lado is None:
            return
        texto, tag = clasificar(linea)
        if texto is None:
            return
        if self.lado == "d":
            if "exitoso" in s or "ACEPTA" in s:
                tag = "mal"
                if "exitoso" in s:
                    self.exitos += 1
                    self.lbl_exito.config(text=str(self.exitos))
            agregar(self.txt_debil, texto, tag)
        else:
            if "ALERTA" in s or "fallido" in s:
                tag = "bien"
                self.bloqueos += 1
                self.lbl_bloq.config(text=str(self.bloqueos))
            agregar(self.txt_segura, texto, tag)

    # ------------------------- Llave -------------------------
    def armar_llave(self, p):
        self.titulo_pagina(p, "Llave de cifrado",
                           "Se guarda fuera del código (archivo o variable de entorno LLAVE_IOT_HEX).")
        c = self.tarjeta(p)
        c.pack(fill="x")
        self.l_estado = tk.Label(c, text="", bg=CARD, fg=VERDE, font=(FUENTE, 13, "bold"))
        self.l_estado.pack(anchor="w", padx=18, pady=(16, 4))
        self.l_tam = tk.Label(c, text="", bg=CARD, fg=TXT, font=(FUENTE, 11))
        self.l_tam.pack(anchor="w", padx=18, pady=2)
        self.l_llave = tk.Label(c, text="", bg=CARD, fg=TXT, font=("Consolas", 11))
        self.l_llave.pack(anchor="w", padx=18, pady=2)
        self.l_ruta = tk.Label(c, text="", bg=CARD, fg=MUTED, font=(FUENTE, 9))
        self.l_ruta.pack(anchor="w", padx=18, pady=(2, 10))
        fila = tk.Frame(c, bg=CARD)
        fila.pack(anchor="w", padx=18, pady=(0, 10))
        boton(fila, "Crear / cargar llave", AZUL, self.cargar_llave).pack(side="left", padx=(0, 8))
        boton(fila, "Generar llave nueva", NARANJA, self.llave_nueva).pack(side="left", padx=(0, 8))
        boton(fila, "Borrar llave", ROJO, self.llave_borrar).pack(side="left")
        self.l_msg = tk.Label(c, text="", bg=CARD, fg=MUTED, font=(FUENTE, 10), justify="left", wraplength=800)
        self.l_msg.pack(anchor="w", padx=18, pady=(0, 16))
        self.actualizar_llave()

    def actualizar_llave(self, msg=""):
        """Muestra el estado actual de la llave SIN crearla."""
        self.l_msg.config(text=msg)
        self.l_ruta.config(text=f"Archivo: {llaves.ARCHIVO_LLAVE}")
        try:
            hay = bool(os.environ.get(llaves.VARIABLE_ENTORNO)) or llaves.ARCHIVO_LLAVE.exists()
            k = llaves.cargar_llave() if hay else None
        except (ValueError, OSError):
            self.l_estado.config(text="✖  La llave guardada no es válida", fg=ROJO)
            self.l_tam.config(text="Bórrala y genera una nueva.")
            self.l_llave.config(text="")
            return
        if k is None:
            self.l_estado.config(text="✖  No hay llave guardada", fg=ROJO)
            self.l_tam.config(text="Usa 'Crear / cargar llave' o 'Generar llave nueva'.")
            self.l_llave.config(text="")
            return
        origen = "variable de entorno" if os.environ.get(llaves.VARIABLE_ENTORNO) else "archivo"
        self.l_estado.config(text=f"✔  Llave lista (desde {origen})", fg=VERDE)
        self.l_tam.config(text=f"Tamaño: {len(k)} bytes  =  {len(k) * 8} bits")
        self.l_llave.config(text=f"Llave: {k.hex()[:8]}{'•' * 24}  (oculta por seguridad)")

    def cargar_llave(self):
        llaves.obtener_llave()
        self.actualizar_llave("Llave cargada (si no existía, se creó una nueva).")

    def llave_nueva(self):
        if os.environ.get(llaves.VARIABLE_ENTORNO):
            self.actualizar_llave("La llave viene de la variable de entorno LLAVE_IOT_HEX y tiene prioridad "
                                  "sobre el archivo. Quita la variable para poder reemplazarla desde aquí.")
            return
        if llaves.ARCHIVO_LLAVE.exists() and not messagebox.askyesno(
                "Generar llave nueva",
                "Ya existe una llave guardada. Si generas otra, la actual se pierde y los paquetes cifrados "
                "con ella ya no se podrán descifrar.\n\n¿Continuar?"):
            return
        llaves.guardar_llave(llaves.generar_llave())
        self.actualizar_llave("Llave nueva generada y guardada.")

    def llave_borrar(self):
        if os.environ.get(llaves.VARIABLE_ENTORNO):
            self.actualizar_llave("La llave viene de la variable de entorno LLAVE_IOT_HEX; desde aquí solo se "
                                  "puede borrar el archivo, no la variable.")
            return
        if not llaves.ARCHIVO_LLAVE.exists():
            self.actualizar_llave("No hay ninguna llave guardada que borrar.")
            return
        if not messagebox.askyesno("Borrar llave",
                                   "Se eliminará el archivo de la llave. Los paquetes cifrados con ella ya "
                                   "no se podrán descifrar.\n\n¿Borrar?"):
            return
        try:
            llaves.ARCHIVO_LLAVE.unlink()
        except OSError as e:
            self.actualizar_llave(f"No se pudo borrar el archivo: {e}")
            return
        self.actualizar_llave("Llave borrada. Puedes generar una nueva cuando quieras.")

    # ------------------------- bucle de eventos -------------------------
    def vaciar(self):
        try:
            while True:
                texto, tag = clasificar(self.q_sim.get_nowait())
                if texto is None:
                    continue
                if tag == "bien":
                    self.aceptados += 1
                    self.lbl_ok.config(text=str(self.aceptados))
                elif tag == "mal":
                    self.rechazados += 1
                    self.lbl_mal.config(text=str(self.rechazados))
                agregar(self.txt_sim, texto, tag)
        except queue.Empty:
            pass
        try:
            while True:
                self.linea_demo(self.q_demo.get_nowait())
        except queue.Empty:
            pass
        try:
            while True:
                tipo, dato = self.q_eventos.get_nowait()
                if tipo == "sensor":
                    self.mostrar_sensor(dato)
                else:
                    self.mostrar_servidor(dato)
        except queue.Empty:
            pass
        self.after(60, self.vaciar)


if __name__ == "__main__":
    App().mainloop()
