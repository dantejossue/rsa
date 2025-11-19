#!/usr/bin/env python3
"""
app.py - Demo web RSA puro-Python (educativo).
Uso:
    pip install flask
    python app.py
Abrir http://127.0.0.1:5000
"""

from flask import Flask, request, jsonify, render_template_string
import random
import base64

app = Flask(__name__)
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False

# -----------------------------
# Implementación RSA (puro-Python)
# -----------------------------

def es_primo(n):
    if n <= 1:
        return False
    if n <= 3:
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True

def generar_primo(grande=True):
    # Rango pequeño para demo rápido; aumenta para más seguridad (tardará más)
    if grande:
        inicio = 10**8     # ajustado para no bloquear demasiado en demos web
        fin = 10**9
    else:
        inicio = 1000
        fin = 5000

    while True:
        p = random.randint(inicio, fin)
        if es_primo(p):
            return p

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def inverso_modular(e, phi):
    def egcd(a, b):
        if a == 0:
            return (b, 0, 1)
        g, x, y = egcd(b % a, a)
        return (g, y - (b // a) * x, x)

    g, x, y = egcd(e, phi)
    if g != 1:
        return None
    return x % phi

def generar_claves():
    p = generar_primo()
    q = generar_primo()
    while q == p:
        q = generar_primo()

    n = p * q
    phi = (p - 1) * (q - 1)

    e = random.randrange(2, phi)
    while gcd(e, phi) != 1:
        e = random.randrange(2, phi)

    d = inverso_modular(e, phi)
    return (e, n), (d, n)

def cifrar(mensaje, clave_publica):
    e, n = clave_publica
    cifrado_numerico = [pow(ord(char), e, n) for char in mensaje]
    cifrado_bytes = ",".join(map(str, cifrado_numerico)).encode()
    cifrado_b64 = base64.b64encode(cifrado_bytes).decode()
    return cifrado_b64

def descifrar(cifrado_b64, clave_privada):
    d, n = clave_privada
    try:
        cifrado_bytes = base64.b64decode(cifrado_b64.encode())
    except Exception:
        raise ValueError("Base64 inválido")
    lista_str = cifrado_bytes.decode()
    if lista_str.strip() == "":
        return ""
    try:
        cifrado_numerico = list(map(int, lista_str.split(",")))
    except Exception:
        raise ValueError("Formato de lista inválido")
    mensaje = "".join([chr(pow(c, d, n)) for c in cifrado_numerico])
    return mensaje

# Generamos claves iniciales al arrancar el servidor
PUBLIC_KEY, PRIVATE_KEY = generar_claves()

# -----------------------------
# Rutas web (API + UI)
# -----------------------------

HTML_TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>RSA (Demo web)</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    html { display:flex; justify-content:center; }
    body { font-family: Arial, sans-serif; margin: 20px; max-width: 880px; }
    textarea, input[type=text] { width: 100%; padding: 8px; margin:6px 0; }
    button { padding: 8px 12px; margin:6px 6px 6px 0; }
    .box { border:1px solid #ddd; padding:12px; border-radius:6px; margin-bottom:12px; background:#fafafa; }
    label { font-weight: bold; }
    .small { font-size: 0.9em; color: #444; }
    pre { background:#111; color:#bcd; padding:10px; overflow:auto; border-radius:6px; }
  </style>
</head>
<body>
  <h2>RSA - Demo web (puro Python)</h2>
  <div class="box">
    <div><strong>Clave pública (e, n):</strong></div>
    <pre id="pub">{{ pub_e }}, {{ pub_n }}</pre>
    <div><strong>Clave privada (d, n):</strong></div>
    <pre id="priv">{{ priv_d }}, {{ priv_n }}</pre>
    <div class="small">Nota: las claves se generan en el servidor. Pulsa "Regenerar claves" para crear nuevas claves.</div>
    <button onclick="regenerar()">Regenerar claves</button>
  </div>

  <div class="box">
    <label>Mensaje a cifrar</label>
    <input type="text" id="mensaje" placeholder="Escribe aquí el mensaje (p. ej. Hola)">
    <button onclick="cifrarTexto()">Cifrar</button>
    <label>Texto cifrado (Base64)</label>
    <textarea id="cifrado" rows="4"></textarea>
  </div>

  <div class="box">
    <label>Texto Base64 a descifrar</label>
    <textarea id="para_descifrar" rows="4"></textarea>
    <button onclick="descifrarTexto()">Descifrar</button>
    <label>Texto descifrado</label>
    <input type="text" id="descifrado" readonly>
  </div>

  <script>
    async function regenerar() {
      const resp = await fetch('/generate', { method: 'POST' });
      const j = await resp.json();
      document.getElementById('pub').textContent = j.public.e + ", " + j.public.n;
      document.getElementById('priv').textContent = j.private.d + ", " + j.private.n;
      alert('Claves regeneradas en el servidor.');
    }

    async function cifrarTexto() {
      const msg = document.getElementById('mensaje').value;
      const resp = await fetch('/encrypt', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({message: msg})
      });
      const j = await resp.json();
      if (j.error) {
        alert('Error: ' + j.error);
        return;
      }
      document.getElementById('cifrado').value = j.ciphertext;
    }

    async function descifrarTexto() {
      const ct = document.getElementById('para_descifrar').value;
      const resp = await fetch('/decrypt', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ciphertext: ct})
      });
      const j = await resp.json();
      if (j.error) {
        alert('Error: ' + j.error);
        return;
      }
      document.getElementById('descifrado').value = j.plaintext;
    }
  </script>
</body>
</html>
"""

@app.route("/", methods=["GET"])
def index():
    pub_e = PUBLIC_KEY[0]
    pub_n = PUBLIC_KEY[1]
    priv_d = PRIVATE_KEY[0]
    priv_n = PRIVATE_KEY[1]
    return render_template_string(HTML_TEMPLATE, pub_e=pub_e, pub_n=pub_n, priv_d=priv_d, priv_n=priv_n)

@app.route("/generate", methods=["POST"])
def api_generate():
    global PUBLIC_KEY, PRIVATE_KEY
    PUBLIC_KEY, PRIVATE_KEY = generar_claves()
    pub = {"e": PUBLIC_KEY[0], "n": PUBLIC_KEY[1]}
    priv = {"d": PRIVATE_KEY[0], "n": PRIVATE_KEY[1]}
    return jsonify({"public": pub, "private": priv})

@app.route("/encrypt", methods=["POST"])
def api_encrypt():
    data = request.get_json(force=True)
    if not data or "message" not in data:
        return jsonify({"error": "Falta 'message' en JSON"}), 400
    message = str(data["message"])
    try:
        ciphertext = cifrar(message, PUBLIC_KEY)
        return jsonify({"ciphertext": ciphertext})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/decrypt", methods=["POST"])
def api_decrypt():
    data = request.get_json(force=True)
    if not data or "ciphertext" not in data:
        return jsonify({"error": "Falta 'ciphertext' en JSON"}), 400
    ciphertext = str(data["ciphertext"])
    try:
        plaintext = descifrar(ciphertext, PRIVATE_KEY)
        return jsonify({"plaintext": plaintext})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

# -----------------------------
# Ejecutar servidor
# -----------------------------
if __name__ == "__main__":
    print("Iniciando servidor en http://127.0.0.1:5000")
    app.run(debug=True)
