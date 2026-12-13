"""Independent integrity and reproduction audit of the frozen reserved run."""
from pathlib import Path
import sys,json,hashlib,datetime
import numpy as np
O=Path(__file__).parent;sys.path.insert(0,str(O.resolve()));import run_reserved as r

def main():
 plan=r.assert_pins();run=O/'ejecucion-v01';complete=r.read(run/'completado.json');checks=0
 def ck(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 ck(complete['plan_sha256']==r.sha(O/'plan-prueba-v01.json'),'Registered plan unchanged');ck(complete['runtime']=={'version':'0.40.6'},'Runtime version');ck(complete['no_fit'] and complete['no_reselection'],'No adjustment')
 pred=r.rows(run/'predicciones-reglas-ml.jsonl');llm=r.rows(run/'respuestas-llm.jsonl');by={(x['condition'],x['cohort'],x['method'],x['id']):x for x in pred};ck(len(by)==len(pred),'Unique model/rule predictions');llook={(x['condition'],x['cohort'],x['id']):x for x in llm};ck(len(llook)==len(llm)==3756,'All unique logical LLM cases');ck(r.sha(run/'respuestas-llm.jsonl')==complete['llm_sha256'] and r.sha(run/'predicciones-reglas-ml.jsonl')==complete['predictions_sha256'],'Raw predictions unchanged')
 expected=0
 with r.threadpool_limits(limits=1):
  for condition in r.CONDITIONS:
   for c in r.COHORTS:
    rr=r.inputs(condition,c,'final_test');V=[x['input'] for x in rr];core=r.module(condition);base='modelos' if condition=='isolated' else 'modelos_contexto'
    for method,cfg in r.configs(condition,c).items():
     model=r.joblib.load(r.E/base/'ejecucion-v01'/f"{c}-{cfg['name']}.joblib");scores=model.predict_proba(V)[:,1]
     for row,score in zip(rr,scores):
      x=by[(condition,c,method,row['id'])];ck(abs(x['score']-float(score))<1e-12,'Reloaded prediction');ck(x['threshold']==cfg['threshold'] and x['model_name']==cfg['name'],'Frozen configuration');ck((x['decision']=='investigar')==(score>=cfg['threshold']),'Fixed threshold');expected+=1
    for kind in ['always_investigate','severity','explicit']:
     for row in rr:
      x=by[(condition,c,'rule_'+kind,row['id'])];ck((x['decision'],x['reason'])==core.rule(row['input'],kind),'Rule reproduced');expected+=1
    lm,prompt=r.llm(condition,c)
    for row in rr:
     x=llook[(condition,c,row['id'])];request,items,budget=lm.payload(row['input'],prompt);h=r.il.sha(r.il.canonical(request));ck(h==x['request_sha256'],'Exact complete request reproduced');ck(x['input_sha256']==r.il.sha(r.il.canonical(row['input'])),'Observable view hash');ck(budget<=8192,'Input budget')
     if 'reused_from_final' in x:
      source=x['reused_from_final'];original=llook[(source['condition'],source['cohort'],source['id'])];ck('reused_from_final' not in original and 'technical_error' not in original,'Reuse original successful final call');ck(original['request_sha256']==h and original['response']==x['response'] and original['effective_decision']==x['effective_decision'],'Exact request and response reuse')
     elif 'response' in x:
      ck(datetime.datetime.fromisoformat(x['response']['created_at'].replace('Z','+00:00'))>=datetime.datetime.fromisoformat(plan['registered_utc']),'Fresh final response after registration')
     if 'parsed' in x:
      audit=lm.validate(x['parsed'],items,x['response'].get('done_reason','unknown'));ck(all(x[k]==v for k,v in audit.items()),'Evidence guard reproduced')
     else:ck('technical_error' in x and x['effective_decision']=='requiere_revision','Failed attempt retained as review')
 ck(expected==len(pred),'Complete expected method/ID grid');ck(sum('reused_from_final' not in x for x in llm)==complete['new_llm_calls'],'New calls count')
 log=Path('work/ollama-final-stage.stderr.log').read_text(encoding='utf-8');ck(any('loaded CUDA backend' in x and 'cuda_v12' in x for x in log.splitlines()),'Actually loaded CUDA v12');ck('offloaded 37/37 layers to GPU' in log,'Actually used GPU')
 result={'status':'passed','checks_passed':checks,'model_rule_predictions':len(pred),'logical_llm_predictions':len(llm),'final_test_verified':True,'models_refit':False,'configurations_reselected':False};r.save(run/'verificacion-inferencia-v01.json',result);print(json.dumps(result),flush=True)
if __name__=='__main__':main()
