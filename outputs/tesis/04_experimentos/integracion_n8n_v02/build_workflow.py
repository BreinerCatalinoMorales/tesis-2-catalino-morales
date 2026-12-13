from pathlib import Path
import json
O=Path(__file__).resolve().parent
nodes=[];connections={}
def node(name,kind,version,pos,params,**extra):
 nodes.append(dict(id='node-'+str(len(nodes)+1),name=name,type='n8n-nodes-base.'+kind,typeVersion=version,position=list(pos),parameters=params,**extra))
 return name
def link(a,b,out=0,inp=0):
 data=connections.setdefault(a,{'main':[]})['main']
 while len(data)<=out:data.append([])
 data[out].append({'node':b,'type':'main','index':inp})
def http(name,pos,path,body=None,method='POST'):
 params={'method':method,'url':'http://127.0.0.1:8765'+path,'options':{'timeout':240000,'response':{'response':{'fullResponse':True,'neverError':True,'responseFormat':'json'}}}}
 if body is not None:params.update(sendBody=True,specifyBody='json',jsonBody='={{ JSON.stringify('+body+') }}')
 return node(name,'httpRequest',4.2,pos,params,onError='continueRegularOutput')
def fields(name,pos,obj):
 return node(name,'set',3.4,pos,{'mode':'raw','jsonOutput':'={{ JSON.stringify('+obj+') }}','options':{}})
def branch(name,pos,expr):
 return node(name,'if',2.2,pos,{'conditions':{'options':{'caseSensitive':True,'leftValue':'','typeValidation':'strict','version':2},'conditions':[{'id':'condition','leftValue':'={{ '+expr+' }}','rightValue':True,'operator':{'type':'boolean','operation':'true','singleValue':True}}],'combinator':'and'},'options':{}})
def ref(name):return '$('+json.dumps(name,ensure_ascii=False)+').first().json'
web=node('01 · Recibir alerta','webhook',2,(-1120,0),{'httpMethod':'POST','path':'tesis-triaje-v01','responseMode':'responseNode','options':{}},webhookId='tesis-triaje-v01')
prepare=http('02 · Validar y normalizar',(-870,0),'/prepare','$json.body')
valid=branch('03 · ¿Entrada válida?',(-620,0),'$json.statusCode === 200 && $json.body?.valid === true')
trace=fields('04 · Fijar trazabilidad',(-370,-100),'{ request: '+ref(web)+'.body, preparation: $json.body, workflow_version: "v02" }')
infer=http('05 · Ejecutar enfoques congelados',(-100,-100),'/triage','$json.request')
ok=branch('06 · ¿Triaje confirmado?',(160,-100),'$json.statusCode === 200 && !!$json.body?.results')
r=ref(infer)+'.body.results'
rules=fields('07A · Inspeccionar reglas',(440,-360),'{ rule_check: { requested: !!'+r+'.rules, result: '+r+'.rules ?? null, consistent: !'+r+'.rules || ["investigar","descartar","revision"].includes('+r+'.rules.decision) } }')
ml=fields('07B · Comprobar umbral ML',(440,-100),'{ ml_check: { requested: !!'+r+'.ml, result: '+r+'.ml ?? null, consistent: !'+r+'.ml || (Number.isFinite('+r+'.ml.score) && '+r+'.ml.decision === ('+r+'.ml.score >= '+r+'.ml.threshold ? "investigar" : "descartar")) } }')
llm=fields('07C · Inspeccionar guardia LLM',(440,160),'{ llm_check: { requested: !!'+r+'.llm, result: '+r+'.llm ?? null, schema_valid: '+r+'.llm?.record?.schema_valid ?? null, citations_valid: '+r+'.llm?.record?.citations_valid ?? null, consistent: !'+r+'.llm || ('+r+'.llm.record ? '+r+'.llm.decision === ('+r+'.llm.record.effective_decision === "requiere_revision" ? "revision" : '+r+'.llm.record.effective_decision) : '+r+'.llm.decision === "revision") } }')
merge=node('08 · Reunir controles','merge',3.2,(740,-100),{'mode':'combine','combineBy':'combineByPosition','numberInputs':3,'options':{}})
lookup=http('09 · Leer registro persistido',(990,-100),'/records/unused',method='GET')
nodes[-1]['parameters']['url']='={{ "http://127.0.0.1:8765/records/" + encodeURIComponent('+ref(infer)+'.body.event_id) }}'
checks=ref(merge)
stored=branch('10 · ¿Registro y controles íntegros?',(1240,-100),'$json.statusCode === 200 && $json.body?.found === true && $json.body.response.request_sha256 === '+ref(infer)+'.body.request_sha256 && '+checks+'.rule_check.consistent && '+checks+'.ml_check.consistent && '+checks+'.llm_check.consistent')
uncertain=branch('11 · ¿Hay incertidumbre?',(1490,-180),'Object.values($json.body.response.results).some(r => r.decision === "revision" || r.status !== "ok")')
base='{ statusCode: 200, body: { ...'+ref(lookup)+'.body.response, replayed: '+ref(infer)+'.body.replayed, orchestration: { version: "v02", persisted_record_verified: true, checks: '+checks+', review_reason: '
review=fields('12A · Ficha con incertidumbre',(1760,-340),base+'"uncertainty_or_unavailable_method" } } }')
ordinary=fields('12B · Ficha para revisión humana',(1760,-40),base+'"mandatory_human_gate" } } }')
respond=node('13 · Responder con evidencia','respondToWebhook',1.4,(2040,-180),{'respondWith':'json','responseBody':'={{ $json.body }}','options':{'responseCode':'={{ $json.statusCode }}'}})
reject=fields('E1 · Registrar rechazo de entrada',(-350,540),'{ statusCode: $json.statusCode >= 400 ? $json.statusCode : 503, body: { ...($json.body ?? {error:"preparation_service_unavailable"}), triage_confirmed: false, human_review_required: true, stage: "input_validation" } }')
failure=fields('E2 · Registrar fallo o conflicto',(700,540),'{ statusCode: $json.statusCode >= 400 ? $json.statusCode : 503, body: { ...($json.body ?? {error:"triage_service_unavailable"}), triage_confirmed: false, human_review_required: true, stage: "triage_or_persistence" } }')
errrespond=node('E3 · Responder sin confirmar triaje','respondToWebhook',1.4,(1250,540),{'respondWith':'json','responseBody':'={{ $json.body }}','options':{'responseCode':'={{ $json.statusCode }}'}})
for a,b in [(web,prepare),(prepare,valid),(valid,trace),(trace,infer),(infer,ok),(ok,rules),(ok,ml),(ok,llm),(merge,lookup),(lookup,stored),(stored,uncertain),(uncertain,review),(review,respond),(ordinary,respond),(reject,errrespond),(failure,errrespond)]:link(a,b)
link(valid,reject,1);link(ok,failure,1);link(stored,failure,1);link(uncertain,ordinary,1)
for i,a in enumerate([rules,ml,llm]):link(a,merge,inp=i)
for name,pos,width,height,color,text in [
 ('Guía · entrada',(-1190,-650),930,1000,5,'## 1. Entrada y procedencia\nValidación estricta y normalización observable.\n\nEntradas inválidas pasan a la ruta inferior y no reciben una clasificación confirmada.'),
 ('Guía · comparación',(-240,-650),1120,1000,4,'## 2. Tres enfoques, resultados independientes\nEl servicio ejecuta reglas, ML y LLM congelados.\n\nLas tres ramas inspeccionan esas salidas; no son inferencias paralelas adicionales ni una votación.'),
 ('Guía · revisión',(900,-650),1440,1000,3,'## 3. Persistencia y revisión humana\nSe relee el registro y se comprueba su huella.\n\nLas fichas conservan recomendaciones, controles y estado de incertidumbre. Ninguna rama cierra alertas ni ejecuta contención.'),
 ('Guía · errores',(-560,440),2160,400,2,'## Ruta de excepciones\nRechazo, conflicto o indisponibilidad → respuesta explícita sin confirmar triaje.\n\nCada ejecución conserva su recorrido en n8n. El estado de ejecución exitoso puede corresponder a un rechazo HTTP gestionado.')]:
 node(name,'stickyNote',1,pos,{'content':text,'width':width,'height':height,'color':color})
workflow={'id':'tesisTriajeV01','name':'Tesis — triaje local con registro','active':False,'nodes':nodes,'connections':connections,'settings':{'executionOrder':'v1','saveDataSuccessExecution':'all','saveDataErrorExecution':'all','executionTimeout':300,'timezone':'America/Lima'},'pinData':{},'tags':[]}
(O/'workflow-webhook-v02.json').write_text(json.dumps(workflow,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'operational_nodes':len(nodes)-4,'explanatory_notes':4,'workflow_id':workflow['id']}))

