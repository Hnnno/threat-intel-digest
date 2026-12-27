# Threat Intel Digest

Pipeline automatizado de recopilación, análisis y resumen de inteligencia de amenazas de ciberseguridad.

---

## Qué problema resuelve

Los analistas de seguridad necesitan mantenerse al día con un volumen enorme de información: nuevas vulnerabilidades, campañas de malware, IOCs (Indicators of Compromise) y alertas de threat intelligence que se publican diariamente en múltiples fuentes.

Revisar manualmente cada fuente todos los días es ineficiente y propenso a omisiones. **Threat Intel Digest** automatiza ese proceso: recopila información de fuentes confiables, la filtra, la resume con IA y la entrega en un reporte diario directo a tu email o canal de Telegram — listo para analizar.

---

## Qué hace exactamente

1. **Recopila** artículos y alertas desde feeds RSS de fuentes especializadas en ciberseguridad
2. **Consulta** APIs de threat intelligence para enriquecer la información con pulsos OTX, reputación de IPs y datos de Shodan
3. **Extrae** IPs públicas de artículos y pulsos, y las enriquece con VirusTotal, AbuseIPDB y Shodan cuando hay API keys
4. **Resume** el contenido usando un modelo de lenguaje (LLM), extrayendo los puntos críticos de cada ítem
5. **Entrega** un reporte diario consolidado vía email o Telegram

---

## Fuentes de información

### RSS Feeds

| Fuente | Descripcion |
|---|---|
| [The Hacker News](https://thehackernews.com) | Noticias de ciberseguridad de alto impacto |
| [Krebs on Security](https://krebsonsecurity.com) | Investigacion profunda sobre amenazas y fraude |
| [BleepingComputer](https://bleepingcomputer.com) | Vulnerabilidades, ransomware y malware |
| [CISA Alerts](https://www.cisa.gov/news-events/cybersecurity-advisories) | Advisories oficiales del gobierno de EE.UU. |

Los feeds se descargan con `requests` (timeout 15s) y se parsean con `feedparser`. Los resúmenes se limpian de HTML, las entradas sin fecha se descartan por defecto (`include_undated` en `config/sources.yaml`) y los artículos se deduplican por URL o título.

### APIs de Threat Intelligence

| API | Uso |
|---|---|
| [VirusTotal](https://virustotal.com) | Reputacion de IPs publicas extraidas de articulos y pulsos |
| [AbuseIPDB](https://abuseipdb.com) | Blacklist de IPs abusivas y consulta puntual de IPs |
| [AlienVault OTX](https://otx.alienvault.com) | Pulsos de threat intelligence con IOCs |
| [Shodan](https://shodan.io) | Puertos, servicios y organizacion de IPs publicas |

El enriquecimiento de IOCs esta limitado (`MAX_IOC_ENRICHMENT`, por defecto 5) para respetar rate limits. Solo se consultan APIs cuya key este configurada.

---

## Clasificacion por palabras clave

La severidad de cada articulo se decide con la seccion `keywords` de `config/sources.yaml`. El formato esperado es un mapa con los niveles `critical`, `high` y `medium`, y en cada nivel una lista de strings:

```yaml
keywords:
  critical:
    - "RCE"
    - "zero-day"
  high:
    - "CVE"
    - "malware"
  medium:
    - "patch"
    - "advisory"
```

Si la configuracion esta incompleta o mal formada, el pipeline no se aborta. Un nivel vacio (`high:` sin lista) se trata como lista vacia. Un string suelto (`high: "CVE"`) se interpreta como una lista de un elemento. Se descartan items que no son texto o que quedan vacios, y los niveles desconocidos se ignoran. Cada correccion deja un aviso en el log.

Si falta el archivo, `keywords` es null o no es un mapa, o no queda ninguna keyword valida, se registra un error y todos los articulos se clasifican como `low`. Un `title` o `summary` en `None` se trata como texto vacio.

---

## Stack tecnologico

- **Python 3.10+**
- `feedparser` — parseo de RSS feeds
- `requests` — descarga de feeds y consumo de APIs REST (Telegram y Shodan incluidos)
- `anthropic` — resumen con LLM (Claude)
- `smtplib` — envio de reportes por email
- `schedule` — ejecucion periodica automatizada
- `python-dotenv` — manejo seguro de credenciales
- `flask` — dashboard web opcional
- `pytest` / `ruff` — tests y lint

---

## Estructura del proyecto

```
threat-intel-digest/
├── src/
│   ├── collectors/
│   │   ├── rss_collector.py       # Recopila articulos desde feeds RSS
│   │   └── api_collector.py       # Consulta APIs de threat intel
│   ├── processors/
│   │   ├── summarizer.py          # Resume contenido con LLM
│   │   └── filter.py              # Filtra items relevantes por severidad
│   ├── notifiers/
│   │   ├── email_notifier.py      # Envia reporte por email
│   │   └── telegram_notifier.py   # Envia reporte por Telegram
│   ├── text_utils.py              # Limpieza HTML, escape y validacion de URLs
│   ├── main.py                    # Orquestador principal
│   └── dashboard.py               # Dashboard web opcional (Flask)
├── config/
│   └── sources.yaml               # Lista de feeds y APIs configurables
├── tests/
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

El repositorio Git es [Hnnno/threat-intel-digest](https://github.com/Hnnno/threat-intel-digest). El codigo vive en la subcarpeta `threat-intel-digest/`.

---

## Instalacion

### 1. Clonar el repositorio

```bash
git clone https://github.com/Hnnno/threat-intel-digest.git
cd threat-intel-digest/threat-intel-digest
```

### 2. Crear y activar entorno virtual

```bash
python -m venv venv
source venv/bin/activate        # Linux / macOS
venv\Scripts\activate           # Windows
```

### 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 4. Configurar variables de entorno

Copia el archivo de ejemplo y completa tus credenciales:

```bash
cp .env.example .env
```

Edita `.env` con tus datos:

```env
# API Keys
VIRUSTOTAL_API_KEY=tu_api_key
ABUSEIPDB_API_KEY=tu_api_key
OTX_API_KEY=tu_api_key
SHODAN_API_KEY=tu_api_key
ANTHROPIC_API_KEY=tu_api_key

# Email (si usas Gmail, activa "contrasenas de aplicacion")
EMAIL_SENDER=tu_email@gmail.com
EMAIL_PASSWORD=tu_contrasena_de_aplicacion
EMAIL_RECIPIENT=destino@email.com
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USE_SSL=true

# Telegram
TELEGRAM_BOT_TOKEN=tu_bot_token
TELEGRAM_CHAT_ID=tu_chat_id

# Scheduler
SCHEDULE_TIME=08:00

# Dashboard
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=5000
DASHBOARD_REFRESH_TOKEN=
```

**Nunca subas el archivo `.env` a GitHub.** Ya esta incluido en el `.gitignore`. El pipeline carga `.env` desde la raiz del proyecto, no desde el directorio de trabajo.

---

## Uso

### Ejecutar manualmente

```bash
python src/main.py
```

Si el pipeline falla, el proceso termina con codigo de salida distinto de 0.

### Programar ejecucion diaria

```bash
python src/main.py --scheduled
```

El proceso corre en segundo plano y envia el reporte todos los dias a la hora definida en `SCHEDULE_TIME` (`HH:MM`). Un fallo puntual se registra y el loop continua.

---

### Dashboard web (opcional)

```bash
python src/dashboard.py
```

Por defecto escucha en `http://127.0.0.1:5000`. El dashboard muestra articulos por severidad, IPs mas reportadas y pulsos de AlienVault OTX.

- `DASHBOARD_HOST` y `DASHBOARD_PORT` cambian la interfaz y el puerto.
- El boton **Actualizar** llama a `POST /api/refresh`.
- Si defines `DASHBOARD_REFRESH_TOKEN`, ese endpoint exige `Authorization: Bearer <token>` o `X-API-Token`.

---

## Tests y lint

Desde `threat-intel-digest/`:

```bash
ruff check .
pytest -q
```

El workflow de GitHub Actions en `.github/workflows/ci.yml` ejecuta ambos comandos.

---

## Ejemplo de reporte generado

```
THREAT INTEL DIGEST — 2026-04-19
==================================

[CRITICO] CVE-2026-XXXX — RCE sin autenticacion en Apache 2.4.x
Afecta versiones anteriores a 2.4.62. Parche disponible.
Fuente: https://thehackernews.com/...

[ALTO] Nueva campana de ransomware apunta a infraestructura critica en Europa
IOCs: 3 IPs, 2 dominios, 1 hash SHA-256 reportados.
Fuente: https://bleepingcomputer.com/...

[MEDIO] Incremento del 40% en escaneos desde AS en Europa del Este
IP con mayor actividad: 185.220.101.45 — 3.200 reportes en 24hs.
Fuente: AbuseIPDB

==================================
Items procesados: 47 | Relevantes: 3 | Tiempo: 12s
```

---

## Roadmap

- [x] Diseno de arquitectura
- [x] Collector de RSS feeds
- [x] Integracion con VirusTotal y AbuseIPDB
- [x] Modulo de resumen con LLM
- [x] Notificador por Telegram
- [x] Notificador por email
- [x] Filtrado por severidad y palabras clave
- [x] Tests unitarios para todos los modulos
- [x] Soporte para mas fuentes (AlienVault OTX, Shodan)
- [x] Dashboard web opcional
- [x] Enriquecimiento de IPs publicas extraidas de articulos y pulsos

---

## Consideraciones de seguridad

- Las credenciales se manejan exclusivamente mediante variables de entorno
- Ninguna API key o contraseña se almacena en el codigo fuente
- El archivo `.env` esta excluido del control de versiones via `.gitignore`
- Telegram y el email escapan el contenido HTML y solo enlazan URLs `http`/`https`
- El dashboard construye el DOM con `textContent` y escucha en localhost por defecto
- Los errores de Telegram y Shodan enmascaran tokens y API keys antes de loguearse

---

## Licencia

MIT License — libre para usar, modificar y distribuir con atribucion.

---

*Proyecto desarrollado como herramienta de practica en threat intelligence y automatizacion de seguridad.*
