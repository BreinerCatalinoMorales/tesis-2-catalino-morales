"""Frozen inference runner: receives observable inputs only; never loads labels or fits."""
from pathlib import Path
import sys,json,hashlib,datetime,time,copy
R=Path('outputs/tesis');E=R/'04_experimentos';O=E/'prueba_reservada'
for folder in ['modelos','modelos_contexto','llm_local','llm_contexto']:sys.path.insert(0,str((E/folder).resolve()))
import triage_core as isolated,context_core as contextual,llm_core as il,context_llm_core as cl
import joblib,numpy as np
from threadpoolctl import threadpool_limits
CONDITIONS={'isolated':'entradas_comunes','context':'entradas_contexto_presupuesto','masked_history':'control_contexto_vacio'}
COHORTS=['HOST-R1','NET-TRACE']
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()] if p.exists() else []
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def selection(condition):return read(E/('modelos' if condition=='isolated' else 'modelos_contexto')/'ejecucion-v01'/('seleccion-con-salvaguarda-v02.json' if condition=='isolated' else 'resumen-validacion-v01.json'))['selection']
def configs(condition,cohort):
 s=selection(condition)[cohort];out={'ML':s['main']}
 for family,v in s.get('best_by_family',{}).items():
  if v is not None:out['family_'+family]=v
 out.update(s.get('controls',{}));return out

def module(condition):return isolated if condition=='isolated' else contextual

def llm(condition,cohort):return (il,read(E/'llm_local/ejecucion-v01/configuracion-fijada-v01.json')['selection'][cohort]['prompt']) if condition=='isolated' else (cl,'context_fixed')
def inputs(condition,cohort,part):return rows(R/'03_datos'/CONDITIONS[condition]/f'{cohort}-{part}-v01.jsonl')
def assert_pins():
 p=read(O/'plan-prueba-v01.json')
 for name,h in p['files_sha256'].items():assert sha(Path(name))==h,name
 return p

def smoke():
 checks=0
 with threadpool_limits(limits=1):
  for condition in CONDITIONS:
   for cohort in COHORTS:
    rr=inputs(condition,cohort,'validation');V=[x['input'] for x in rr];core=module(condition);base='modelos' if condition=='isolated' else 'modelos_contexto';scores=rows(E/base/'ejecucion-v01/predicciones-validacion-v01.jsonl');lookup={(x['id'],x['method']):x for x in scores}
    for method,cfg in configs(condition,cohort).items():
     model=joblib.load(E/base/'ejecucion-v01'/f"{cohort}-{cfg['name']}.joblib");actual=model.predict_proba(V)[:,1]
     if condition!='masked_history':
      for row,score in zip(rr,actual):assert abs(float(score)-lookup[(row['id'],cfg['name'])]['score'])<1e-12;checks+=1
     elif method=='ML':
      old={x['id']:x for x in rows(E/'modelos_contexto/ejecucion-v01/predicciones-control-vacio-validacion-v01.jsonl') if x['cohort']==cohort}
      for row,score in zip(rr,actual):assert abs(float(score)-old[row['id']]['masked_score'])<1e-12;checks+=1
    lm,prompt=llm(condition,cohort)
    for row in rr:
     request,_,budget=lm.payload(row['input'],prompt);assert budget<=8192;assert request['options']=={'num_ctx':8192,'num_predict':256,'temperature':0,'seed':20261020};checks+=1
    for kind in ['always_investigate','severity','explicit']:
     for row in rr:
      d,_=core.rule(row['input'],kind);assert d in ['investigar','descartar','revision'];checks+=1
 save(O/'verificacion-preprueba-v01.json',{'status':'passed','checks_passed':checks,'partition':'validation_only','final_test_inference':False,'no_fit':True});print('SMOKE PASSED',checks,flush=True)

def run():
 plan=assert_pins();run=O/'ejecucion-v01';run.mkdir(exist_ok=True);assert not (run/'completado.json').exists(),'Preserve completed test'
 assert il.api('version')=={'version':'0.40.6'};assert any(x['digest']==il.DIGEST for x in il.api('tags')['models'])
 evidence=Path('work/ollama-final-stage.stderr.log').read_text(encoding='utf-8');assert 'library=CUDA' in evidence and 'libdirs=ollama,cuda_v12' in evidence
 out=run/'predicciones-reglas-ml.jsonl'
 if not out.exists():
  with out.open('w',encoding='utf-8') as f,threadpool_limits(limits=1):
   for condition in CONDITIONS:
    for cohort in COHORTS:
     rr=inputs(condition,cohort,'final_test');core=module(condition);base='modelos' if condition=='isolated' else 'modelos_contexto'
     for method,cfg in configs(condition,cohort).items():
      model=joblib.load(E/base/'ejecucion-v01'/f"{cohort}-{cfg['name']}.joblib")
      for row in rr:
       t=time.perf_counter();score=float(model.predict_proba([row['input']])[0,1]);elapsed=time.perf_counter()-t;x={'id':row['id'],'cohort':cohort,'condition':condition,'method':method,'model_name':cfg['name'],'score':score,'threshold':cfg['threshold'],'decision':'investigar' if score>=cfg['threshold'] else 'descartar','wall_seconds':elapsed};f.write(json.dumps(x)+'\n');f.flush()
     for kind in ['always_investigate','severity','explicit']:
      for row in rr:
       t=time.perf_counter();d,why=core.rule(row['input'],kind);f.write(json.dumps({'id':row['id'],'cohort':cohort,'condition':condition,'method':'rule_'+kind,'decision':d,'reason':why,'wall_seconds':time.perf_counter()-t})+'\n');f.flush()
  save(run/'reglas-ml-completado.json',{'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'sha256':sha(out),'no_fit':True})
 else:assert sha(out)==read(run/'reglas-ml-completado.json')['sha256'],'Incomplete ML/rules file: diagnose, do not silently overwrite'
 result=run/'respuestas-llm.jsonl';existing=rows(result);done={(x['condition'],x['cohort'],x['id']) for x in existing};cache={x['request_sha256']:x for x in existing if 'reused_from_final' not in x and 'technical_error' not in x};calls=sum('reused_from_final' not in x for x in existing);consecutive=0
 with result.open('a',encoding='utf-8') as f:
  for condition in CONDITIONS:
   for cohort in COHORTS:
    lm,prompt=llm(condition,cohort)
    for row in inputs(condition,cohort,'final_test'):
     key=(condition,cohort,row['id'])
     if key in done:continue
     req,_,budget=lm.payload(row['input'],prompt);h=il.sha(il.canonical(req))
     if h in cache:
      x=copy.deepcopy(cache[h]);x['reused_from_final']={'condition':x['condition'],'cohort':x['cohort'],'id':x['id'],'request_sha256':h}
     else:
      x=lm.query(row['input'],prompt);x['cold_first_request']=calls==0;calls+=1;consecutive=consecutive+1 if 'technical_error' in x else 0
     x.update(id=row['id'],cohort=cohort,condition=condition,phase='final_test');f.write(json.dumps(x,ensure_ascii=False)+'\n');f.flush();done.add(key)
     if 'reused_from_final' not in x and 'technical_error' not in x:cache[h]=x
     save(run/'progreso.json',{'logical_completed':len(done),'logical_expected':3756,'new_inference_calls':calls,'condition':condition,'cohort':cohort,'last_error':x.get('technical_error'),'utc':datetime.datetime.now(datetime.timezone.utc).isoformat()})
     if len(done)%50==0:print('FINAL PROGRESS',len(done),'/3756 new',calls,flush=True)
     if consecutive>=3:raise RuntimeError('Three consecutive technical errors: preserve attempts and diagnose')
 assert len(done)==3756
 save(run/'completado.json',{'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'logical_llm_cases':len(done),'new_llm_calls':calls,'runtime':il.api('version'),'model_loaded':il.api('ps'),'plan_sha256':sha(O/'plan-prueba-v01.json'),'predictions_sha256':sha(out),'llm_sha256':sha(result),'no_fit':True,'no_reselection':True});print('FINAL INFERENCE COMPLETE',flush=True)
if __name__=='__main__':smoke() if sys.argv[1]=='smoke' else run()
