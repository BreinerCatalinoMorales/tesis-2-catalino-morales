# Arquitectura y límites

Navegador (HTML/CSS/JavaScript) → consola Python y SQLite → webhook n8n → servicio Python → reglas explícitas, modelos supervisados fijados y LLM local → validación de evidencia → registro persistido → resultados y decisión del analista.

La base de consola guarda jobs, reviews, replays y arrivals. La base del servicio guarda events con huella del sobre y respuesta. Ambas se generan en work/, que no se versiona. El esquema se incluye en schema.sql.

n8n orquesta y registra la ejecución; no entrena modelos. Las tres ramas inspeccionan resultados previamente calculados, sin votación automática. El LLM produce una recomendación y citas estructuradas; el control literal no garantiza corrección semántica. Una puntuación ML no equivale a gravedad ni a probabilidad calibrada.

La reproducción usa datos públicos de desarrollo y tiempos de demostración. No es una conexión con Wazuh en vivo ni una evaluación de ahorro humano. Las decisiones del analista no ejecutan contención ni modifican los resultados del benchmark. Este es un prototipo local, sin autenticación multiusuario.
