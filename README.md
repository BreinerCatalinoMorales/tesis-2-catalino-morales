# Centinela: triaje de alertas de seguridad

Prototipo de investigación de Breiner Jhose Catalino Morales, Facultad de Ciencias, Universidad Nacional de Ingeniería. Compara reglas explícitas, aprendizaje automático y un modelo de lenguaje local sobre alertas públicas de AIT-ADS.

## Componentes que puede revisar el jurado

| Componente | Ubicación |
|---|---|
| Interfaz HTML, CSS y JavaScript | outputs/tesis/08_consola_soc/dist/ |
| Consola, cola y base SQLite | outputs/tesis/08_consola_soc/server.py |
| Esquema de las bases, sin datos privados | docs/schema.sql |
| API de análisis | outputs/tesis/04_experimentos/integracion_n8n/triage_service.py |
| Preparación y lectura del registro | outputs/tesis/04_experimentos/integracion_n8n_v02/orchestrator_service.py |
| Flujo importable de n8n | outputs/tesis/04_experimentos/integracion_n8n_v02/workflow-webhook-v02.json |
| Reglas, ML y configuración seleccionada | outputs/tesis/04_experimentos/modelos/ |
| Instrucciones y control del LLM | outputs/tesis/04_experimentos/llm_local/ |
| Entradas observables y referencia separada | outputs/tesis/03_datos/ |
| Resultados experimentales conservados | outputs/tesis/04_experimentos/prueba_reservada/ |

Se conservan las rutas relativas originales de los artefactos fijados. [Arquitectura](docs/ARQUITECTURA.md) · [Datos y licencias](docs/DATOS-Y-LICENCIAS.md).

## Instalación y ejecución local

Entorno de referencia: Python 3.12, Node.js 24.21.0 y n8n 2.44.5. Desde la raíz del repositorio:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
npm install
python scripts/verify_release.py
python scripts/run_local.py
```

En el primer arranque, abrir http://127.0.0.1:5679/ y configurar el propietario local de n8n. Detener el lanzador con Ctrl+C, ejecutar `python scripts/import_workflow.py` y volver a iniciar `python scripts/run_local.py`. Abrir el flujo importado y **publicarlo** en el editor. El importador conserva el identificador `tesisTriajeV01` y el webhook `/webhook/tesis-triaje-v01`. Esperar la inicialización completa antes de reproducir alertas. La consola está en http://127.0.0.1:8787/ y la API en http://127.0.0.1:8765/health.

Las bases, claves y registros se crean bajo `work/`, excluido de Git. `--without-n8n` permite usar una instancia local configurada por separado. El lanzador no inicia ni apaga una instancia de Ollama ya existente.

### LLM opcional

La configuración experimental verifica Ollama **0.40.6**, el modelo `qwen3:4b-instruct-2507-q4_K_M` y su digest. Descargar Ollama y los pesos de sus distribuidores oficiales; no se incluyen ejecutables ni pesos del LLM. Configurar `OLLAMA_HOST=127.0.0.1:11435`, ejecutar `ollama serve` y cargar el modelo indicado. Después:

```powershell
python scripts/run_local.py --llm
```

Una versión diferente no se presenta como reproducción exacta. Sin `--llm`, reglas y ML funcionan y el LLM queda explícitamente no disponible/revisión; no se simula su respuesta.

## Demostración y evaluación

La consola admite análisis manual y reproducción de 1 a 20 alertas públicas de **desarrollo** con intervalos configurables. No recibe Wazuh en vivo. Cada resultado enlaza su ejecución exacta de n8n y permite registrar una decisión del analista con justificación. Las ramas inspeccionan recomendaciones independientes: no son una votación ni tres inferencias adicionales.

Los modelos se entrenaron en desarrollo y se seleccionaron en validación, reservando escenarios completos para prueba. No ejecutar entrenamiento sobre prueba ni sobrescribir los resultados históricos para intentar mejorarlos. Los procesadores completos requieren recuperar fuentes públicas originales; se omiten archivos masivos, PCAP y logs de ejecución locales. Los manifiestos históricos pueden mencionar esos archivos omitidos; `scripts/verify_release.py` verifica los artefactos efectivamente distribuidos.

Una puntuación ML no es gravedad ni probabilidad calibrada. Una cita literal del LLM no garantiza interpretación correcta; se observó variación con solicitudes idénticas. Las referencias negativas de host y red no son equivalentes. El prototipo no certifica cierre seguro, no ejecuta contención y no mide ahorro humano.

Este código permite inspeccionar y ejecutar un prototipo local; no es monitoreo de malware en producción. No contiene bases de propietario, credenciales ni claves de activación. Las licencias de datos y componentes se documentan por separado.

Validación del paquete: se comprobaron las huellas de los artefactos distribuidos, la sintaxis Python y 22 condiciones del contrato del servicio. La instalación desde cero y el importador de n8n requieren comprobación en el entorno del revisor; no se presentan como ensayados en una máquina limpia.

El repositorio distribuye los componentes y las evidencias de evaluación necesarios para inspeccionar el proyecto. Las capturas de pantalla y los materiales de preparación del informe se conservan fuera del código publicado.
