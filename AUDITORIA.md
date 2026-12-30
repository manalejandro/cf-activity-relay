# Auditoría — cf-activity-relay (despliegue `relayap.com`)

Fecha: 2026-10-27 · Alcance: `src/**`, `public/**`, `test/**`, `wrangler.jsonc`, comportamiento en producción y contraste con specs (W3C AP, RFC 9421/9530, RFC 7033, NodeInfo 2.1, FEP-ae0c/8b32/521a/d556), implementaciones de referencia (yukimochi/thystra Activity-Relay, AodeRelay, pub-relay, buzzrelay, relays de Pleroma/Akkoma/GoToSocial) y requisitos reales de recepción (Mastodon, Misskey, Akkoma, Friendica, NodeBB, GoToSocial).

Metodología: lectura línea a línea del código, verificación de límites de plataforma en docs oficiales (D1/Queues/Workers), investigación primaria de fuentes (código de Mastodon/Misskey/Akkoma/Friendica/NodeBB/GtS, issues públicos, FEPs, RFCs) y contraste con el despliegue vivo en `https://relayap.com`.

---

## 0. Resumen ejecutivo

El proyecto está **muy por encima de la media** de relays del fediverso: verificación estricta de firmas (legacy y RFC 9421), binding de host clave/actor, nonces anti-replay reservados *después* de verificar, reenvío byte-a-byte de cuerpos con firma LD, normalización de Announce embebido (NodeBB), guard anti-bucle por ID canónico, y un `/status.json` schema v5 idéntico al de thystra. Los tests (56) y el typecheck pasan.

Se identificaron **5 hallazgos altos**, **10 medios** y **15 bajos/endurecimiento**. Ninguno compromete la identidad criptográfica ni permite forjar firmas. El más importante es operativo-moderación: **los dominios bloqueados/limitados siguen recibiendo tráfico relayado** (el fan-out no filtra), lo que contradice la propia documentación y el comportamiento de referencia.

| # | Severidad | Hallazgo | Ubicación |
|---|---|---|---|
| A1 | Alta | Bloqueados/limitados no se excluyen del fan-out | `src/ap/fanout.ts:22-34` |
| A2 | Alta | Lectura sin límite del cuerpo de error remoto (DoS memoria) | `src/utils/http.ts:72-80`, `src/ap/delivery.ts:71` |
| A3 | Alta | `/status.json` falla con >100 dominios receptores (límite D1 de 100 parámetros) | `src/store/repo.ts:392-405` |
| A4 | Alta | Replay cross-relay de POST legacy que no cubre `host` | `src/crypto/legacy.ts:93-96` |
| A5 | Alta | `createPayload` fuera del try + `MAX_ACTIVITY_BYTES` sin tope vs fila D1 de 2 MB | `src/ap/fanout.ts:47-58`, `src/config.ts:110` |
| M1 | Media | Announce referenciado ignora la política de audiencia (amplifica unlisted) | `src/ap/inbound.ts:392-424` |
| M2 | Media | `RELAY_PRIVATE_KEY_PEM` se ignora si ya hay identidad en D1 | `src/ap/identity.ts:27-35` |
| M3 | Media | `dual` nunca usa RFC 9421 para entregas; `planDeliveryProfile` es código muerto | `src/ap/remote.ts:84-131` |
| M4 | Media | `relayAnnounce` sin `published` y sin `cc` (interop Akkoma/FEP-ae0c) | `src/ap/builders.ts:14-23` |
| M5 | Media | WebFinger/NodeInfo discovery: content-type y CORS no conformes (RFC 7033) | `src/routes/wellknown.ts`, `src/utils/http.ts:8-13` |
| M6 | Media | Comparación del token admin no constante + sin rate-limit | `src/routes/admin.ts:53` |
| M7 | Media | SSRF: faltan CGNAT, IPv4-mapeado-IPv6, formas IPv4 abreviadas | `src/utils/domains.ts:47-69` |
| M8 | Media | `Follow(Public)` tradicional acepta actores `Person` | `src/ap/inbound.ts:440-461` |
| M9 | Media | Amplificación de escritura D1 en ruta caliente; `addressesRelay` eager | `src/ap/inbound.ts:538-556` |
| M10 | Media | Timeout de entrega 5 s corto para inboxes saturados | `src/config.ts:17` |
| B1-B15 | Baja | Endurecimiento y hygiene (detalle en §3) | varios |

---

## 1. Hallazgos altos

### A1 — Los dominios bloqueados/limitados siguen recibiendo fan-out (bypass de moderación)

`selectTargets` (`src/ap/fanout.ts:22-34`) solo excluye el dominio origen y URLs no entregables. No consulta `blocked_domains` ni `limited_domains`. Consecuencias:

- Un dominio **limitado** recibe todas las actividades relayadas, cuando el README promete *"Limit a domain (silently skipped, never receives reciprocal follows)"*.
- Un dominio **bloqueado** que ya estaba suscrito sigue recibiendo tráfico: el bloqueo solo endurece la entrada (`isBlocked` en inbound), no la salida.

Referencias de comportamiento: yukimochi `control/domain.go` al bloquear también desuscribe (encola `Undo`); thystra documenta limited como *"silently skipped"*; AodeRelay publica su blocklist. Ningún relay de referencia entrega a dominios bloqueados.

**Corrección sugerida:** cargar `blocked+limited` una vez por fan-out (o cachearlo en KV 60 s) y filtrar en `selectTargets`; opcionalmente, al bloquear un dominio, purgar sus filas de `subscribers`/`followers` y enviar `Undo{Follow}` a los follower-style (comportamiento yukimochi/AodeRelay).

### A2 — `readBoundedText` no acota nada: DoS de memoria desde receptores hostiles

`src/utils/http.ts:72-80` hace `await response.text()` (buffer completo) y *después* trunca el string. Se usa en la ruta de error de entrega (`src/ap/delivery.ts:71`). Un inbox que responda 500 con un cuerpo de 200 MB tumba el isolate (límite 128 MB, error 1102) y consume CPU. La función hermana `readTextBounded` (streaming con cancelación) ya existe y es la correcta.

**Corrección:** sustituir `readBoundedText` por `readTextBounded` en `delivery.ts` (y eliminarla o marcarla privada de diagnóstico).

### A3 — `/status.json` devuelve 500 al superar 100 dominios receptores

`listReceiverHealth` construye `WHERE domain IN (?,…)` con un placeholder por dominio (`src/store/repo.ts:392-405`). El límite oficial de D1 es **100 parámetros ligados por query** (docs D1 → Limits, verificado 2026-10-27). Un relay público exitoso cruza esa cifra con normalidad → el endpoint público (y directorios que lo sondean) cae con 500.

**Corrección:** trocear en lotes de ≤100 dominios y merges, o mantener un mapa de salud incremental. Añadir test con 150 dominios.

### A4 — Replay cross-relay de firmas legacy que no cubren `host`

`verifyLegacySignature` exige para POST: `digest` cubierto y (`(request-target)` o `digest`), pero **no exige `host`** (`src/crypto/legacy.ts:93-96`). El signing string de `(request-target)` solo incluye método + path (`/inbox`). Un atacante que capture POSTs firmados legítimos en *otro* relay (p. ej. operando su propio relay al que publican víctimas) puede reinyectarlos en `relayap.com/inbox` dentro de la ventana de 13 h: mismo path, mismo body, mismo digest → verificación correcta y fan-out spoofeado del publisher original.

El binding de host solo se aplica *si* el emisor cubrió `host`. Mastodon (`(request-target) host date digest content-type`), Misskey y Akkoma incluyen `host` en POST, así que exigirlo es seguro para interoperabilidad.

**Corrección:** para POST, requerir `host` (o `(created)`+host) en `headerList`; alternativamente rechazar firmas POST que no cubran ni `host` ni un componente de autoridad. El perfil RFC 9421 ya está a salvo (`expectedAuthority` en `src/ap/inbound.ts:195`).

### A5 — `createPayload` sin manejo de error y cuerpo sin tope efectivo contra el límite de fila D1

- `enqueueDeliveries` (`src/ap/fanout.ts:58`) llama `createPayload` **fuera** del `try`: cualquier error D1 propaga como 500 después de haber aceptado la actividad (el emisor reintenta en bucle).
- D1 limita cadenas/filas a **2 000 000 bytes** (docs D1). `MAX_ACTIVITY_BYTES` se acepta desde 1024 sin tope superior (`src/config.ts:110`); con un valor >~1,9 MB cada actividad grande falla al insertarse en `activity_payloads`. El límite de cuerpo de Cloudflare (100 MB en plan Free/Pro) no protege.

**Corrección:** (a) clamp de `maxActivityBytes` a ≤ 1 900 000 en `loadConfig` con aviso en log; (b) envolver `createPayload` en el `try` devolviendo `reason: 'broker'`; (c) a medio plazo, guardar payloads en R2/KV y dejar en D1 solo metadatos (elimina el techo y abarata filas).

---

## 2. Hallazgos medios

### M1 — El Announce referenciado ignora la política de audiencia (fuga de privacidad)

`executeRelayAddressedAnnounce` (`src/ap/inbound.ts:392-424`) fetcha la actividad referenciada y la re-anuncia **sin evaluar su `to`/`cc`**. Un suscriptor puede anunciar la URL de un post *unlisted* (Public solo en `cc`) o de audiencia restringida pero fetcheable; el relay lo amplifica a todos los receptores, justo el caso que `PUBLIC_ADDRESS_DISTRIBUTION_POLICY=explicit_public_only` pretende evitar. thystra añadió esa política por este mismo abuso; Mastodon degrada a unlisted según audiencia del objeto, pero la difusión ya ocurrió.

**Corrección:** tras fetchar `referenced`, aplicar `allowsPublicAddress(asStringArray(referenced.to), asStringArray(referenced.cc), policy)`; si no pasa, `202` sin fan-out (y sin consumir el canonical).

### M2 — `RELAY_PRIVATE_KEY_PEM` queda ignorado para siempre si D1 ya tiene identidad

`getRelayIdentity` (`src/ap/identity.ts:27-35`) solo usa el secreto cuando **no** existe par almacenado. Si el operador sube/rota el secreto después del primer arranque, no tiene efecto: el relay sigue firmando con la clave de D1. El README sugiere lo contrario ("To manage the key externally instead, upload it as a secret").

**Corrección:** si el secreto está presente, derivar su clave pública y, si difiere de la almacenada, reemplazar el par (o fallar ruidosamente); documentar la precedencia explícitamente.

### M3 — El modo `dual` nunca aprende capacidad de *delivery*: RFC 9421 no se usa jamás para entregar

La evidencia de capacidad con `scope='delivery'` nunca se escribe: `signedFetch` solo se invoca con `scope='fetch'`, y `delivery.ts` firma directamente con el perfil planificado. Resultado: `profileForDelivery` siempre devuelve `legacy` en modo dual y `planDeliveryProfile` (`src/ap/remote.ts:114`) es código muerto. No es un defecto de interoperabilidad hoy (NodeBB 4.15.1 rechaza entregas RFC 9421 con 400, issue #14732; legacy es el denominador común), pero el diseño anunciado ("capability evidence is cached per origin and scope") no se cumple.

**Corrección (elegir una):** (a) aprender capacidad de delivery desde la entrada: si un POST entrante verifica con RFC 9421, registrar `setCapability(origin,'delivery','rfc9421',TTL)` — el peer demuestra que *emite* 9421, y los que lo emiten suelen verificarlo; mantener fallback acotado a legacy ante 400/challenge, igual que en fetch; o (b) eliminar `planDeliveryProfile`/scope delivery y documentar "delivery = legacy salvo `OUTBOUND_SIGNATURE_PROFILE=rfc9421`".

### M4 — `relayAnnounce` sin `published` y sin `cc`

`src/ap/builders.ts:14-23` emite `{@context,id,actor,type,object,to}`. FEP-ae0c y la práctica de receptores: algunos rechazan Announce sin `published` (GoToSocial lo tolera y lo sustituye, pero otros no); el `AnnounceValidator` de Akkoma exige presencia de `to` **y** `cc` (`object_validators/announce_validator.ex`). Añadir ambos es barato y elimina una clase de rechazos silenciosos.

**Corrección:** `published: new Date().toISOString()` y `cc: []` (o `cc: [followers]`); mantener `to: [followers]`.

### M5 — WebFinger y NodeInfo discovery no conformes con RFC 7033

- Content-Type: RFC 7033 §4.2/§10.2 exige **`application/jrd+json`** (sin charset); servimos `application/json` (`jsonResponse`). Mastodon lo tolera, clientes estrictos y algunos directorios no.
- CORS: RFC 7033 §5 **MUST** `Access-Control-Allow-Origin: *` en respuestas WebFinger; no lo enviamos.
- `/.well-known/nodeinfo` también es un JRD (misma corrección); `/nodeinfo/2.1` puede añadir `profile="http://nodeinfo.diaspora.software/ns/schema/2.1#"` (SHOULD).

**Corrección:** helper `jrdResponse()` con `application/jrd+json` + ACAO `*` para ambos well-known.

### M6 — Autenticación de `/admin`: comparación no constante y sin control de fuerza bruta

`src/routes/admin.ts:53` compara el bearer con `!==`. Existe `timingSafeEqual` (`src/crypto/digest.ts:28`) sin usar aquí. Sobre HTTPS el riesgo de timing es pequeño, pero es gratuito cerrarlo. No hay ningún rate-limit de intentos fallidos: con token de 64 hex es impracticable online, pero un WAF/regla de rate-limit o un backoff en KV (p. ej. 10 intentos/min por IP) endurece sin coste.

### M7 — Guard SSRF incompleto

`isPrivateHost` (`src/utils/domains.ts:47-69`) omite: `100.64.0.0/10` (CGNAT), `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, IPv4-mapeado-IPv6 (`::ffff:127.0.0.1`), y formas IPv4 abreviadas (`http://127.1` → hostname `127.1`, que muchos resolvers tratan como loopback vía inet_aton; el regex de 4 octetos no lo captura). Workers no alcanza RFC1918 desde el edge, pero el guard es defensa en profundidad y `http:` está permitido.

**Corrección:** rechazar cualquier literal IPv4 que no sea quad completo normalizado por `URL` (comparar tras normalización a 4 octetos), añadir rangos faltantes y rechazar `::ffff:` mapeados a privados.

### M8 — `Follow(object=Public)` tradicional acepta actores `Person`

La rama tradicional de `executeFollowing` (`src/ap/inbound.ts:440-461`) no valida el tipo de actor: una cuenta personal podría suscribir su timeline al firehose completo — exactamente el abuso que la rama follower-style sí previene (`isActorAbleToBeFollower`). yukimochi comparte el hueco; no es un bug de interoperabilidad corregirlo, porque Mastodon suscribe con el actor `Application` de la instancia y Misskey con su cuenta de sistema `Service`/`Application`.

**Corrección:** reutilizar un chequeo "server actor" (tipo ∈ {Application, Service, Organization} o path `/relay`) también en la rama tradicional, con reject auditado.

### M9 — Ruta caliente con ~10-15 queries D1 secuenciales por POST entrante

Cada inbox POST hace: settings, blocked, limited, reserve nonce/actividad, publisher, health, log… D1 es single-threaded por base (docs: throughput ≈ 1/duración de query). Con firehose de varios publishers esto es el primer cuello de botella, antes que CPU o colas. Además `addressesRelay` (`src/ap/inbound.ts:542-543`) ejecuta dos `listFollowers` incluso cuando la actividad va por la rama pública.

**Corrección:** (a) mover `recordInbound`/`recordPublisher` a `ctx.waitUntil` (no afectan la semántica de respuesta); (b) evaluar `addressesRelay` perezosamente solo si la rama pública no aplica; (c) cachear settings/blocked/limited en KV 30-60 s.

### M10 — `DELIVERY_TIMEOUT_MS = 5000` corto

Inboxes compartidos saturados (Mastodon bajo carga) superan 5 s con regularidad → reintentos espurios, health ruidoso y duplicados at-least-once. Subir a 10-15 s mantiene el peor caso de batch (25 msgs × 15 s = 375 s) muy por debajo del wall-time de 15 min del consumer.

---

## 3. Hallazgos bajos y endurecimiento

| # | Hallazgo | Detalle / corrección |
|---|---|---|
| B1 | `decodeURIComponent` puede lanzar `URIError` en `/admin/pending/:dom/…` y `/admin/domains/…` → 500 | envolver en try/catch → 400 (`src/routes/admin.ts:134,159`) |
| B2 | `readJsonBody` (admin) lee cuerpo sin límite | acotar a p. ej. 64 KB (`src/routes/admin.ts:39-49`) |
| B3 | `executeUnfollowing` no valida `inner.actor === ctx.actor.id` | añadir chequeo; hoy es domain-scoped y explotable solo entre cuentas del mismo dominio (`src/ap/inbound.ts:498-513`) |
| B4 | Entrega exitosa no drena el cuerpo de respuesta | `discardBody(response)` tras `response.ok` para liberar conexión (`src/ap/delivery.ts:62-68`) |
| B5 | Sin `User-Agent` identificable en fetch firmados y entregas | añadir UA con nombre/versión y contacto (práctica fediverso; algunos servidores filtran UAs genéricos) |
| B6 | Sin `Cache-Control` en `/actor` y colecciones | `public, max-age=60` o `no-store` explícito evita heurísticas de intermediarios; `/status.json` ya tiene max-age=30 |
| B7 | Sin `public/_headers`: landing y dashboard sin CSP | añadir CSP estricta (default-src 'self'), `Referrer-Policy`, `X-Frame-Options DENY` en `/admin/` |
| B8 | `nodeInfoDocument` hardcodea nombre/versión en vez de `RELAY_SOFTWARE_*` | usar constantes de `src/config.ts` (evita drift) (`src/ap/actor.ts:73-76`) |
| B9 | `publishers.entries` de `/status.json` sin cota | crecerá para siempre; limitar a top-N por `activity_count` + `count` total |
| B10 | `MAX_QUEUE_JOBS` compara filas de payload, no mensajes | alinear semántica o renombrar variable |
| B11 | Fallo parcial de `sendBatch` borra el payload y pierde silenciosamente los ya encolados | reintentar el chunk fallido 1-2 veces antes de abandonar |
| B12 | `observability.enabled: false` en `wrangler.jsonc` | sin Workers Logs/métricas en producción un relay es ciego; habilitar o exponer métricas propias |
| B13 | Código muerto / config fantasma: `planDeliveryProfile`, `invalidateRemoteActor`, `BLOCKED_DOMAINS`, `LIMITED_DOMAINS` | implementar (sembrar listas al arranque) o eliminar de `env.ts` |
| B14 | `reserveActivity` deduplica por id elegido por el atacante | un publisher malicioso puede "reservar" un id ajeno conocido y censurar una actividad; riesgo bajo; opcional: clave = hash(actor‖id) |
| B15 | Al desuscribir (Undo o admin) no se envía `Undo{Follow}` a receptores follower-style | el peer mantiene al relay en su following; yukimochi/AodeRelay sí lo envían (`src/routes/admin.ts:93-101`, `src/ap/inbound.ts:498-513`) |

---

## 4. Conformidad e interoperabilidad (verificada)

Correcto y alineado con FEP-ae0c y los receptores reales:

- **Doble estilo de suscripción**: `Follow(Public)`→inbox y `Follow(actor)`→actor; `Accept`/`Reject` con el Follow embebido (Mastodon casa por `follow_activity_id`; Misskey resuelve el objeto y regex-machea el id del Follow — ambos satisfechos).
- **Follow recíproco + tracking mutual** (`finalizeMutuallyFollow`), reject de self-follow, reject de `Person` en follower-style.
- **Actor**: `Application` (Akkoma rechaza `Service`), `preferredUsername: relay`, `outbox/followers/following` presentes como colecciones vacías (yukimochi rompía clientes sin `outbox`, issue #102), `endpoints.sharedInbox`, `#main-key`.
- **WebFinger** con subject `acct:` (bug conocido de AodeRelay evitado) y **NodeInfo 2.1** con `software.name` válido según el regex del schema (`^[a-z0-9-]+$`).
- **GET firmados** con fragmento retirado del `@target-uri` (imprescindible para Mastodon secure-mode; yukimochi fallaba aquí, issue #94).
- **Reenvío byte-a-byte** de cuerpos con `RsaSignature2017` a suscriptores tradicionales (Mastodon/Misskey descartan silenciosamente si el body LD-firmado se modifica).
- **Normalización NodeBB** (Announce embebido mismo-dominio → Announce del id canónico) y **no fan-out de Announces embebidos de origen extranjero** (anti-amplificación, política thystra).
- **Guard de bucle** por hash canónico + exclusión de dominio proveedor y origen (mejor que yukimochi, que solo excluía el origen y permitía reflexión relay↔relay).
- **Nonces RFC 9421** reservados tras verificación criptográfica (un atacante no puede agotar nonces con tráfico sin firmar); ventana `created` 300 s + skew 30 s.
- **Aviso de borrado inverificable** (Delete con clave 404/410) → 202 sin efectos: decisión correcta y documentada.
- **Perfil dual** con fallback legacy acotado para GET tras challenge; **delivery legacy por defecto** (NodeBB 4.15.1 responde 400 a entregas RFC 9421, issue #14732).
- **Mastodon ≥4.7 emite RFC 9421 sin `tag`, sin `nonce`, sin `alg`** (`sig1=("@method" "@target-uri" "content-digest");created;keyid`): nuestro verificador acepta miembros sin tag y nonce opcional → compatible. (Confirmado desde `app/lib/request.rb` + Linzer.)
- **`/status.json` schema v5** idéntico en forma al de thystra (base del telemetry de directorios).
- **At-least-once** con `remain_count` compartido y TTL 900 s > horizonte de reintentos (131 s).

Divergencias conscientes o mejoras pendientes frente al ecosistema:

- **`published`/`cc` ausentes en el wrapper** (M4).
- **Delete/Move via Announce** no propagan efecto a receptores follower-style (el fetch del objeto da 404/410 y se descarta). Es el mismo comportamiento de yukimochi/thystra; AodeRelay reenvía Delete/Update verbatim (y avisa que se rechazan sin firma LD). Documentar como limitación inherente del modelo Announce.
- **Sin cliente de directorio** (protocolo thystra v3, `directory.argentwolf.org`) ni `/metrics` Prometheus (thystra, AodeRelay, buzzrelay lo exponen).
- **`software.name = cf-activity-relay`** en NodeInfo: los agregadores (FediDB, the-federation.info) categorizan por `activity-relay`; con este nombre el relay no aparece en esas listas. Decisión de marca, no defecto.
- **Sin modo allowlist/restringido** (AodeRelay `RESTRICTED_MODE`); `MANUALLY_ACCEPT` cubre el caso operativo común.

---

## 5. Plataforma Cloudflare (límites verificados 2026-10-27)

| Producto | Límite relevante | Impacto en este diseño |
|---|---|---|
| D1 | Fila/cadena máx 2 000 000 B | A5: payload de 1 MiB cabe; `MAX_ACTIVITY_BYTES` >1,9 MB no |
| D1 | 100 parámetros ligados/query | A3: `listReceiverHealth` con >100 dominios |
| D1 | `batch()` cuenta como 1 query | bien usado en schema y `decrementPayload` (atómico) |
| D1 | Single-threaded por base | M9: amplificación de queries en ruta caliente |
| Queues | Mensaje 128 KB; sendBatch ≤100 msgs/256 KB | correcto: los mensajes solo llevan ids; chunking de 100 ✓ |
| Queues | Retención configurable ≤14 d (default 4 d) | > horizonte de reintentos ✓ |
| Queues | Consumer wall 15 min; batch 25 × timeout | peor caso actual 125 s (375 s con M10) ✓ |
| Workers | CPU 30 s/invocación (paid), memoria 128 MB | A2 es el único camino realista a 1102 |
| Workers | 6 conexiones simultáneas en espera de cabeceras | entregas secuenciales por batch: sin riesgo |
| Workers | Cron ≥1 h → 15 min CPU | cleanup horario holgado |

---

## 6. Cobertura de tests

Buena base (crypto, dominios, política, fan-out unitario, superficie HTTP, inbound e2e con fetch stub). Faltan tests que habrían cazado hallazgos de esta auditoría:

1. Fan-out con dominios bloqueados/limitados (A1).
2. `/status.json` con >100 receptores (A3).
3. POST legacy sin `host` rechazado (A4).
4. Announce referenciado de objeto unlisted bajo política estricta (M1).
5. Límite de cuerpo de error remoto acotado (A2) — test con stub de cuerpo gigante.
6. Admin: token inválido en comparación constante + rutas con escapes inválidos (B1).
7. `Follow(Public)` desde actor `Person` rechazado tras M8.

---

## 7. Hoja de ruta sugerida

**Inmediato (semana 1):** A1 (filtro blocked/limited en fan-out + test), A2 (swap a `readTextBounded`), A3 (chunking + test), A5 (clamp + try/catch), M4 (`published`/`cc`), M5 (jrd+json + CORS).

**Corto plazo (semanas 2-3):** A4 (exigir `host` en POST legacy), M1 (política de audiencia en Announce referenciado), M2 (precedencia del secreto), M6 (comparación constante + rate-limit), M7 (SSRF), M8, B5/B6/B7.

**Medio plazo:** M3 (aprendizaje de capacidad de delivery o poda del código muerto), M9 (waitUntil + cachés KV), M10, B9/B11/B15, cliente de directorio opcional, métricas, payloads en R2 (elimina el techo de 2 MB y abarata D1).

---

## 8. Fuentes primarias consultadas

- Specs: RFC 9421 (+errata 8102/8103), RFC 9530, draft-cavage-12, RFC 7033, W3C ActivityPub REC, NodeInfo 2.1 schema, FEP-ae0c (FINAL, el FEP de relays), FEP-8b32, FEP-521a, FEP-d556, FEP-0151/f1d5, W3C SocialCG CG-Report "ActivityPub and HTTP Signatures".
- Receptores: Mastodon (`FEDERATION.md`, `app/lib/request.rb`, `signature_verification.rb`, `activity/announce.rb`, `accept.rb`, `status_reach_finder.rb`, `delivery_failure_tracker.rb`, docs spec/security y spec/webfinger), Misskey (`RelayService.ts`, `ApInboxService.ts`, `InboxProcessorService.ts`), Akkoma (`relay.ex`, `announce_validator.ex`, `transmogrifier.ex`), Friendica (`Receiver.php`, `APContact.php`, `Console/Relay.php`), NodeBB (issues #14477, #14531, #14732, #14797, #14931), GoToSocial (docs relay_subscriptions, `federatingdb/announce.go`, `filter/relay`).
- Relays: yukimochi/Activity-Relay (api/, models/, deliver/, issues #85/#90/#94/#96/#99/#102/#117), thystra/Activity-Relay (INTEROPERABILITY.md, ARCHITECTURE.md, FEP-AE0C-COMPATIBILITY.md, SECURITY.md, DIRECTORY-*.md, CHANGELOG), AodeRelay (Interstellar-Relay-Community/aode-relay), pub-relay, buzzrelay, pleroma/relay.
- Plataforma: developers.cloudflare.com — D1 `/platform/limits/`, Queues `/platform/limits/`, Workers `/platform/limits/` (consultadas 2026-10-27).
- Comunidad: SocialHub "Fediverse relays" (#4626), Mastodon PR #7998 / issue #7399, hometown #1434.

*Informe generado por auditoría asistida; los hallazgos marcados como inferencia (M4-Akkoma, M3-NodeBB) deben confirmarse empíricamente contra las versiones desplegadas de los receptores antes de cambiar comportamiento.*

---

## 9. Correcciones aplicadas (2026-10-27)

Todas las correcciones están implementadas, cubiertas por tests (64/64 en verde) y verificadas con `tsc --noEmit`. Investigaciones de apoyo archivadas en `docs/audit/`.

| ID | Corrección | Archivos |
|---|---|---|
| A1 | El fan-out excluye dominios bloqueados y limitados (`silencedDomains` + `selectTargets`); bloquear un dominio además purga sus receivers y envía `Undo{Follow}` | `src/ap/fanout.ts`, `src/routes/admin.ts` |
| A2 | `readBoundedText` eliminado; la ruta de error de delivery usa `readTextBounded` (streaming acotado) | `src/utils/http.ts`, `src/ap/delivery.ts` |
| A3 | `listReceiverHealth` pagina en lotes de ≤100 dominios (límite D1 de parámetros ligados) | `src/store/repo.ts` |
| A4 | Las firmas legacy de POST exigen `host` cubierto (cierra replay cross-relay) | `src/crypto/legacy.ts` |
| A5 | `MAX_ACTIVITY_BYTES` con techo de 1,9 MB (fila D1 ≤2 MB) y `createPayload` dentro de try/catch → `reason: 'broker'` | `src/config.ts`, `src/ap/fanout.ts` |
| M1 | El Announce referenciado evalúa `to`/`cc` del objeto contra la política de audiencia (`referenced-not-public`) | `src/ap/inbound.ts` |
| M2 | `RELAY_PRIVATE_KEY_PEM` tiene precedencia y rota la identidad almacenada (`setIdentity`) | `src/ap/identity.ts`, `src/store/repo.ts` |
| M3 | Capacidad de delivery aprendida desde POSTs entrantes RFC 9421 + fallback acotado a legacy en entrega con downgrade persistente; código muerto eliminado | `src/ap/inbound.ts`, `src/ap/delivery.ts`, `src/ap/remote.ts` |
| M4 | `relayAnnounce`/`relayUpdate` incluyen `published` y `cc` | `src/ap/builders.ts` |
| M5 | WebFinger y NodeInfo discovery en `application/jrd+json` con `Access-Control-Allow-Origin: *`; `/nodeinfo/2.1` con `profile=` | `src/utils/http.ts`, `src/routes/wellknown.ts` |
| M6 | Comparación del token admin en tiempo constante + rate-limit de intentos fallidos (KV, 20/5 min por IP, 429) | `src/routes/admin.ts` |
| M7 | SSRF: inet_aton completo (formas abreviadas y octal/hex bloqueadas), CGNAT, 192.0.2/24, 198.18/15, 203.0.113/24, ≥224/4, IPv6 ULA/link-local/mapped | `src/utils/domains.ts` |
| M8 | `Follow(Public)` tradicional exige actor de servidor (`isServerActor`) | `src/ap/inbound.ts` |
| M9 | `addressesRelay` perezoso (la ruta pública no toca `followers`) y flags blocked+limited en una sola query (`getDomainPolicyFlags`) | `src/ap/inbound.ts`, `src/store/repo.ts` |
| M10 | `DELIVERY_TIMEOUT_MS` 5 s → 10 s | `src/config.ts` |
| B1 | `decodeURIComponent` protegido → 400 en rutas admin | `src/routes/admin.ts` |
| B2 | Cuerpo JSON de admin acotado a 64 KB (`readBodyBounded`) | `src/routes/admin.ts` |
| B3 | `Undo` valida que el Follow interno pertenezca al firmante (`undo-actor-mismatch`) | `src/ap/inbound.ts` |
| B4 | Cuerpos de respuesta drenados (`discardBody`) en delivery | `src/ap/delivery.ts` |
| B5 | `User-Agent` identificable en fetch firmados y entregas | `src/ap/remote.ts`, `src/ap/delivery.ts` |
| B6 | `Cache-Control: public, max-age=60` en `/actor` y colecciones | `src/routes/actor.ts` |
| B7 | `public/_headers` con CSP, `Referrer-Policy`, `X-Frame-Options` y `no-store` en `/admin/` | `public/_headers` |
| B8 | NodeInfo usa las constantes `RELAY_SOFTWARE_*` | `src/ap/actor.ts` |
| B9 | `/status.json` limita `publishers.entries` a 100 (+`entries_truncated`) | `src/routes/status.ts` |
| B10 | `MAX_QUEUE_JOBS` compara jobs pendientes reales (`SUM(remain_count)`) | `src/store/repo.ts`, `src/ap/fanout.ts` |
| B11 | Reintento acotado del chunk de `sendBatch` antes de abandonar el payload | `src/ap/fanout.ts` |
| B12 | Observabilidad de Workers habilitada | `wrangler.jsonc` |
| B13 | `BLOCKED_DOMAINS`/`LIMITED_DOMAINS` sembrados al arranque (`ensureStartup`); código muerto eliminado | `src/index.ts`, `src/store/repo.ts`, `src/config.ts`, `src/ap/remote.ts` |
| B14 | Dedupe entrante con clave `hash(actor‖id)` (un id ajeno ya no censura) | `src/ap/inbound.ts` |
| B15 | `Undo{Follow}` con id determinista (`/follows/<domain>`) al desuscribir, bloquear o recibir Undo | `src/ap/builders.ts`, `src/ap/inbound.ts`, `src/routes/admin.ts` |

Tests añadidos: SSRF extendido, POST legacy sin `host`, exclusión de silenciados en `selectTargets`, `Follow(Public)` de `Person`, fan-out con dominio bloqueado, Announce referenciado unlisted, escapes inválidos en admin, JRD/CORS/cache-control, y `/status.json` con 110 receptores.

Pendiente deliberado (documentado, no defecto): propagación de `Delete`/`Move` vía Announce a receptores follower-style (limitación inherente del modelo, común a yukimochi/thystra); cliente de directorio thystra y `/metrics` como futuras funcionalidades.

---

## 10. Peering relay-to-relay y el incidente de los 400 (2026-10-28)

Se implementó la conexión a relays upstream (§4 del roadmap de interoperabilidad): tabla `peer_relays`, handshakes `follower` (mutuo) y `traditional`, encadenado de wrappers con re-verificación en origen, y administración vía `/admin/peers/*` y el dashboard.

Durante la puesta en producción se diagnosticó una tormenta de `400` al recibir Announces de `relay.toot.io` (yukimochi Activity-Relay 2.0.12):

1. **Causa raíz principal**: carrera de propagación. Los relays anuncian objetos milisegundos después de su publicación y el cache de edge del origen responde `404` hasta que el objeto propaga (verificado: 404 firmado desde el Worker, 200 minutos después desde fuera; los actores, longevos, daban 200 inmediato). Corrección: reintentos acotados (1 s, 2 s) en `fetchReferencedObject`.
2. **Causa secundaria**: los `Delete` relayados envuelven objetos ya borrados (404 permanente, p. ej. purgas de cuentas antiguas). Corrección: `202 referenced-unfetchable` en lugar de `400` (evita reintentos del emisor), y reenvío verbatim a suscriptores tradicionales cuando el `Delete`/`Move` llega con firma LD intacta (`forwarded-delete`/`forwarded-move`).
3. **Observabilidad**: todos los caminos silenciosos del encadenado llevan ahora reason en el audit trail (`chained`, `duplicate`, `origin-actor-unresolved`, `origin-not-relayable`, `referenced-not-public`, `referenced-bad-origin`, `referenced-unfetchable`), y `fetchRemoteJson` loguea host/url/status/cuerpo acotado en fallos.

Verificado en producción con dos peers activos (`relay.manalejandro.com`, `relay.toot.io`): encadenado operativo (entradas `chained`), dedupe cross-peer (`duplicate`), sin tormentas de reintentos, y el handshake mutuo estable (sin ping-pong Follow/Accept tras los fixes de `finalizeMutuallyFollow` y del Follow recíproco).

---

## 11. Reducción de escrituras D1 (2026-10-29)

Línea base medida: **386 323 filas escritas / 24 h** (y 3,7 M leídas) con ~19 k actividades relayadas/día: ≈20 escrituras por actividad. Desglose por actividad con 5 receptores: `receiver_health` 5 UPSERTs, `decrementPayload` 5 UPDATE + 1 DELETE, `publishers` 1, `inbound_log` 1, dedupe 2, payload 1, más DELETEs del cleanup.

Cambios aplicados (semántica crítica intacta):

| Escritura antes | Ahora |
|---|---|
| `receiver_health` por intento de entrega | Buffer por isolate con flush ≤60 s: 1 UPSERT por dominio y ventana (`bufferReceiverSuccess/Failure` + `flushBuffers`) |
| `decrementPayload` (UPDATE+DELETE) por entrega | Eliminado: los payloads los libera el cleanup por TTL (900 s > horizonte de reintentos 131 s); `countPendingJobs` cuenta solo filas frescas |
| `inbound_log` por cada POST | Solo rechazos (≥400) y razones operativas; los éxitos (`chained`, 202 limpios) van a Workers Logs (`recordInboundEvent`) |
| `publishers` por actividad | Buffer agregado con flush ≤60 s (`bufferPublisher`) |
| `signature_capabilities` por fetch/verificación | Throttle de 1 h por origen+scope salvo cambio de perfil (`rememberCapability`) |

Escrituras inherentes que se conservan (correctitud): `delivered_activities` y `canonical_activities` (dedupe/anti-bucle) y `activity_payloads` (cuerpo compartido), más sus DELETEs en el cleanup horaria.

Estimación resultante: ≈6 filas/actividad → **~110-120 k escrituras/día (−70 %)**, cerca del incluido en Workers Paid (100 k/día). El flush forzado ocurre en el cron horario y al cierre de cada batch de la cola; perder ≤60 s de estadísticas agregadas ante el reciclado de un isolate es aceptable y está documentado.

---

## 12. Reducción de operaciones KV (2026-12-28)

El índice KV (`CACHE`) se estaba usando como caché por defecto de toda la ruta caliente: cada resolución de actor hacía **2 lecturas** (`actor:<url>` + `actor-fail:<url>`) y cada fetch de actor fallido escribía el marcador, y el throttle de re-fetch hacía además 1 lectura + 1 escritura de `actor-refresh:<url>`. Con ~19 k actividades/día y cada verificación resolviendo el firmante, esto era el principal tráfico KV del relay (decenas de miles de lecturas diarias, muchas redundantes por reciclado de isolate).

Cambios aplicados (semántica conservada y verificada por `test/actor-cache.spec.ts`):

| Antes | Ahora |
|---|---|
| 2 lecturas KV por resolución de actor en caliente | 0: tier L1 en memoria por isolate (positivo 5 min, negativo 60 s); un miss frío hace **una sola lectura bulk** de documento + marcador |
| Escritura KV del marcador por cada fetch fallido (hasta 7 puntos de fallo) | El fetch y el seguimiento de redirecciones se unifican en `fetchActorDocument`: 1 escritura del marcador solo cuando el isolate realmente intentó el fetch y falló, **coalescido** por URL (`resolveOnce`) para que una ráfaga de verificaciones del mismo firmante produzca 1 fetch + 1 escritura |
| Escritura + borrado del marcador en cada fetch exitoso | El borrado se elimina: con TTL de 60 s del marcador y 5 min del documento, el documento vivo siempre vence al marcador caducado (stale-while-revalidate, igual que el orden de lectura original) |
| Throttle de re-fetch vía KV (`actor-refresh:<url>`: 1 lectura + 1 escritura por intento) | Throttle en memoria por isolate (`refreshThrottle`, 5 min por actor) |
| Rate-limit admin en KV | Se conserva el control compartido de la versión remota para mantener la protección entre isolates. |

Nota de límites: la lectura bulk (`get([docKey, failKey])`) cuenta como 1 operación de KV; en el plan Free el límite de 100 k lecturas/día ya no se acerca por la ruta caliente, y cada isolate solo recalienta una vez por actor. Los mapas L1 están acotados (8 MiB por presupuesto de bytes, 4096 entradas negativas), así que un documento hostil de 2 MiB no tumba el isolate.

Tests: `test/actor-cache.spec.ts` cuenta operaciones reales del binding KV (spy) y comprueba: calentamiento = 1 lectura + 1 escritura y luego 0 operaciones; la rotación de claves se resuelve desde el documento `raw` cacheado sin fetch; los actores inalcanzables no se re-fetchean; el throttle de re-fetch no toca KV; y un actor que recupera tras un 404 nunca emite `delete` del KV.
