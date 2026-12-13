import os
from pathlib import Path
from collections import Counter
import json,hashlib,shutil
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
ROOT=Path(os.environ.get('THESIS_PROJECT_OUTPUT',Path.cwd()/'outputs/tesis')).resolve();OUT=ROOT/'03_datos/viabilidad'
SCENARIOS=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']
def main():
 rows=[]
 for s in SCENARIOS:
  host=json.loads((OUT/f'{s}-auditoria-host.json').read_text(encoding='utf-8'));net=json.loads((OUT/f'{s}-calificacion-red.json').read_text(encoding='utf-8'));dns=json.loads((OUT/f'{s}-auditoria-dns.json').read_text(encoding='utf-8'))
  rows.append({'scenario':s,'host_positive_alerts':host['reference_classes'].get('attack',0),'host_negative_proxy_alerts':host['reference_classes'].get('benign_proxy',0),'host_negative_source_groups':host['unique_event_groups'].get('benign_proxy',0),'host_positive_source_groups':host['unique_event_groups'].get('attack',0),'network_explicit_benign_alerts':net['qualified_counts'].get('benign',0),'network_attack_flow_alerts':net['qualified_counts'].get('attack',0),'network_dns_source_positive_alerts':dns['counts'].get('positive_alerts',0),'dns_conflicts_excluded':net['excluded'].get('benign_nds_conflicts_with_ads_attack_label',0)})
 manifest=json.loads((OUT/'manifiesto-paneles-v01.json').read_text(encoding='utf-8'))
 total={k:sum(row[k] for row in rows) for k in rows[0] if k!='scenario'}
 host_strata=[s for s in manifest['strata'] if s['cohort']=='HOST-R1'];gate=all(sum(x['n_groups'] for x in s['strata'] if x['class']=='benign_proxy')==100 and sum(x['n_groups'] for x in s['strata'] if x['class']=='attack')==100 for s in host_strata)
 report={'date':'2026-10-20','state':'reference_feasible_for_bounded_descriptive_benchmark','core_reference_gate_passed':gate,'core_gate_definition':'100 distinct source-event groups per class and scenario in HOST-R1; positive/negative detector counts paired; no model outcomes used','gate_scope':'Practical support for the specified benchmark, not a statistical power calculation or deployment certification','primary_cohort':'HOST-R1: relation to scripted attack versus unmarked covered-source proxy','complementary_cohort':'NET-TRACE: explicit benign network flows and positive flow/DNS-source links, separately reported','scenarios':rows,'totals':total,'panel_cases':manifest['total_cases'],'panel_counts':manifest['counts'],'model_training_performed':False,'final_experiment_ready':False,'remaining_steps':'Input normalization, implementation, tuning in development/validation, frozen model configurations and reserved evaluation; negative-quantity uncertainty no longer blocks these steps','limitations':['HOST-R1 negatives are annotation-based proxies, not independent analyst verdicts','Network DNS labels have documented inconsistencies; conflicts and all unverified DNS negatives excluded','NET-TRACE shaw has no positive matches; only negative metrics are defined there','Groups reduce repetition but do not certify statistical independence','No precision, false-negative rate or analyst time savings established']}
 assert gate,'HOST-R1 did not reach intended panel support'
 (OUT/'viabilidad-resumen-v01.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
 header='| Escenario | Host positivos | Host negativos R1 | Grupos negativos host | Red benignos explícitos | Red positivos por flujo | DNS positivos por origen |\n|---|---:|---:|---:|---:|---:|---:|\n'
 table=header+'\n'.join('| '+row['scenario']+' | '+' | '.join(str(row[k]) for k in ['host_positive_alerts','host_negative_proxy_alerts','host_negative_source_groups','network_explicit_benign_alerts','network_attack_flow_alerts','network_dns_source_positive_alerts'])+' |' for row in rows)
 text='''# Viabilidad de la referencia de evaluación

20 de octubre de 2026. Trabajo empírico de auditoría, sin entrenar ni comparar modelos.

## Decisión

El proyecto es viable como estudio computacional descriptivo con referencia pública delimitada. Se conserva AIT-ADS, sin requerir datos privados, servicios de pago ni un laboratorio para fabricar negativos. La incertidumbre de cantidad se sustituyó por un inventario completo de fuentes cubiertas y dos paneles reproducibles. Esto no certifica descarte seguro en un SOC.

## Qué cambió respecto del diagnóstico anterior

El conteo inicial de 69 negativos de fox era incompleto. La auditoría anterior tenía un error en el mapeo de hosts con guiones; además, faltaba ampliar los ocho escenarios y tratar correctamente fuentes rotadas. Se corrigió ese mapeo, se conservaron todas las líneas de AMiner y se excluyeron negativos con evidencia agregada no comprobada. Fox tiene ahora 319 negativos R1, agrupados en 265 conjuntos de líneas de origen. El conteo anterior y las capturas se conservan como historial, no como estado vigente.

Se recuperaron 134 miembros de los ZIP originales por rangos HTTP: etiquetas, logs de origen y descripciones de los escenarios. No se descargaron todos los PCAP ni los archivos de decenas de GB. Los miembros recuperados ocupan aproximadamente 1,04 GB descomprimidos y tienen huellas de integridad registradas.

AIT-NDS v2 aporta otra evidencia: etiquetas benignas explícitas de flujos de los mismos testbeds. Se descargaron sus ocho ZIP, documentos y scripts publicados, con MD5 verificado. Se enlazaron alertas Suricata por protocolo, IP, puertos, inicio e intervalo temporal del flujo. Las coincidencias con clases desconocidas o contradictorias se excluyen.

## Inventario comprobado

'''+table+f'''

Totales: **{total['host_negative_proxy_alerts']} negativos R1 de host**, con **{total['host_negative_source_groups']} grupos de origen**; **{total['network_explicit_benign_alerts']} alertas de red con flujos benignos explícitos**. Las columnas de host y red son referencias diferentes y no se suman para anunciar una sola tasa operacional.

## Control de DNS

Se identificaron {total['dns_conflicts_excluded']} enlaces que AIT-NDS consideraba benignos pero AIT-ADS relacionaba con ataque. El procesador oficial ya advierte del problema de ciertos casos DNS. Esos registros no se aceptaron como negativos. Además, se excluyeron otros DNS negativos no verificados y etiquetas débiles de flujos incompletos.

Los positivos DNS se comprobaron aparte mediante el nombre consultado exacto y una ventana de dos segundos sobre líneas originales de dnsmasq explícitamente marcadas dnsteal. Se excluyen ventanas con mezcla de líneas marcadas y sin marca. Se recuperaron {total['network_dns_source_positive_alerts']} alertas positivas de ese tipo; no se infirieron por un sufijo de dominio ni por la respuesta del LLM.

## Diseño que queda habilitado

**Núcleo HOST-R1:** 100 positivos y 100 negativos por escenario, con igual cantidad de ambas clases dentro de cada detector. Son 1600 casos, seleccionados por grupos de líneas de origen y con tipos de ataque representados. La referencia negativa continúa siendo un proxy de ausencia de relación anotada en fuentes cubiertas. El benchmark responde a esa tarea explícita.

**Complemento NET-TRACE:** panel separado de red con negativos respaldados por etiquetas benignas explícitas y positivos por flujos o logs DNS marcados. El escenario shaw aporta solo negativos; no se inventa recall allí. Sus resultados no se mezclan con HOST-R1 para ocultar diferencias de referencia o detector.

Ambos paneles comparten las particiones ya fijadas: fox/santos desarrollo; harrison/russellmitchell validación; shaw/wardbeck/wheeler/wilson prueba. Se inspeccionó referencia, no desempeño de modelos, para fijar la muestra. La composición artificial se declara y las probabilidades/pesos por estrato se conservan para el análisis apropiado. No se usa balance para afirmar precisión con prevalencia operacional.

## Lo que sigue y lo que ya no bloquea

El manifiesto y los casos existen. Los siguientes pasos son normalización de entradas, implementación de reglas y ML, ajuste en desarrollo/validación y ejecución reservada con el LLM. No dependen de adivinar si existen suficientes negativos. Siguen requiriendo control de filtración, abstención, fidelidad de evidencias y soporte por estrato.

Se incluirán diagnósticos por detector, familia de log y descripción, y controles sencillos que usen esos campos, para detectar si el resultado se explica por atajos del corpus. Un rendimiento alto no se atribuirá automáticamente a razonamiento del LLM ni a generalización operacional.

La referencia no es un consenso independiente de expertos. El objetivo es una comparación reproducible sobre relación con ataques simulados, con dos clases de evidencia negativas informadas por separado. No se demostraron todavía eficacia, seguridad de cierre ni ahorro humano.

## Archivos de auditoría

- viabilidad-resumen-v01.json: inventario, decisión y límites.
- manifiesto-paneles-v01.json y paneles-referencia-v01.jsonl: casos fijados, estratos, IDs y huellas.
- Archivos por escenario: auditoría de host, referencia host CSV, calificación de red y auditoría DNS.
- Los ZIP y logs de gran tamaño permanecen en work/ait-audit; las huellas y scripts permiten reconstruir los enlaces.

Fuentes oficiales: [AIT-ADS](https://zenodo.org/records/8263181), [AIT-LDSv2](https://zenodo.org/records/5789064), [AIT-NDS v2](https://zenodo.org/records/13168643), [procesador AIT-ADS](https://github.com/ait-aecid/alert-data-set/blob/ce927ddaeaa674f6909e1de676fa7dc293e393bd/analyze.py).
'''
 (OUT/'informe-viabilidad-v01.md').write_text(text,encoding='utf-8')
 shutil.copy2(BASE/'all-source-download-manifest.json',OUT/'fuentes-lds-sha256.json');shutil.copy2(BASE/'nds/download-manifest.json',OUT/'fuentes-nds-integridad.json');shutil.copy2(BASE/'nds/label_info.txt',OUT/'etiquetas-oficiales-nds.txt')
 print(json.dumps({'gate':gate,'totals':total,'panel_cases':manifest['total_cases'],'panel_counts':manifest['counts']},ensure_ascii=False),flush=True)
if __name__=='__main__':main()
