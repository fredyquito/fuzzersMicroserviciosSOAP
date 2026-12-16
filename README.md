# soap_fuzzer

Herramienta de fuzzing para microservicios **SOAP / HTTP**. Toma una petición
—como comando `curl` o desde una colección de **Postman**— y ejecuta pruebas de
seguridad concurrentes, clasificando los hallazgos por severidad y generando un
log de ejecución e informes en CSV/JSON listos para adjuntar a tu reporte.

El análisis de métodos, cabeceras y path traversal se basa **únicamente en las
cabeceras de respuesta y los códigos de estado**; el body de la petición se
envía tal cual (conservando método y cuerpo originales, clave para SOAP). La
única fase que inspecciona el body es la de confirmación de RCE (`--cmdi`),
porque necesita verificar la salida del comando.

> ⚠️ **Uso autorizado únicamente.** Esta herramienta es para pruebas de
> seguridad sobre sistemas para los que tengas **autorización explícita**. El
> uso contra sistemas de terceros sin permiso es ilegal.

---

## ¿Qué hace?

1. **Fuzzing de métodos HTTP** — prueba GET, POST, PUT, DELETE, PATCH, OPTIONS,
   HEAD, TRACE, CONNECT y cualquier verbo que indiques (WebDAV, etc.). Marca
   métodos peligrosos aceptados, TRACE habilitado (XST) y respuestas `405` sin
   cabecera `Allow`.
2. **Path traversal** — inyecta payloads de recorrido de rutas **conservando la
   URL completa del web service** (método y body originales) y ratifica cada
   respuesta contra **dos referencias**: la *baseline* válida y un **control de
   ruta inexistente**. Confirma lectura de archivos por **firma de contenido**
   (`root:x:`, `web.xml`, claves privadas, `tomcat-users.xml`…) → ALTO; y
   descarta falsos positivos típicos de un bus/ESB: si la respuesta sigue siendo
   un **sobre SOAP** (el gateway normalizó los `../` y enrutó a otra operación)
   o es un **error 4xx**, no se marca como hallazgo.
3. **Higiene de cabeceras** — revisa cabeceras de seguridad ausentes (HSTS,
   CSP, X-Content-Type-Options…), divulgación de tecnología (`Server`,
   `X-Powered-By`…) y CORS permisivo.
4. **PoC de inyección de comandos** (`--cmdi`, opcional) — inyecta comandos de
   lectura no destructivos (`id`, `ip a`) en el path, el query string y el
   body (incluido XML/SOAP), y **confirma RCE** buscando su salida en la
   respuesta.
5. **Inyección en etiquetas** (`--tags`, opcional) — recorre los valores de las
   etiquetas del body XML/SOAP (en `<headerIn>`, `<bodyIn>` o cualquier
   elemento con valor) y prueba:
   - **SQLi** con `' or '1'='1` — comparación diferencial verdadero/falso
     (`'1'='1` vs `'1'='2`) y detección de errores de motor SQL.
   - **Caracteres especiales / validación de tipo** — inyecta números, letras,
     símbolos y **strings gigantes** en **todos** los campos. En campos numéricos
     detecta falta de validación de tipo (MEDIO). En cualquier campo, si el
     payload provoca un **error interno divulgado** (broker IIB `WMB-####`/`CWF`,
     `BIP####`, CICS, trazas de pila Java/.NET, Spring, WebSphere/WebLogic),
     lo reporta como **BAJO — divulgación de información**.

Cada hallazgo de severidad **Alta/Media/Crítica** incluye una **justificación**
(por qué tiene esa severidad) y una **sugerencia de remediación**.

---

## Severidades

| Severidad   | Cuándo se asigna |
|-------------|------------------|
