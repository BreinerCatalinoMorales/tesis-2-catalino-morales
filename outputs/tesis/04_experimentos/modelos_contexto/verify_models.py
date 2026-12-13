from pathlib import Path
from collections import defaultdict
import json,sys,hashlib
import numpy as np,joblib
from train_context import load_data,choose
from context_core import rates,rule
R=Path('outputs/tesis');O=R/'04_experimentos/modelos_contexto';RUN=O/'ejecucion-v01'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def main():
 checks=0
 def check(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 summary=read(RUN/'resumen-validacion-v01.json');plan=read(O/'plan-ejecucion-v01.json');fits=read(RUN/'ajustes-y-huellas-v01.json');search=read(RUN/'busqueda-umbrales-v01.json')
 for path,h in plan['sha256'].items():check(hashlib.sha256((R/path).read_bytes()).hexdigest()==h,'Registered artifact '+path)
 check(not summary['final_test_executed'] and all('final_test' not in p for p in summary['input_files_read']),'No final-test performance queried')
 try:load_data('HOST-R1','final_test',[]);raise AssertionError('Test loader allowed')
 except AssertionError as exc:check(str(exc)=='Final test is intentionally unavailable.','Final loader rejected')
 predictions=defaultdict(dict)
 for line in (RUN/'predicciones-validacion-v01.jsonl').read_text(encoding='utf-8').splitlines():
  x=json.loads(line);predictions[(x['cohort'],x['method'])][x['id']]=x
 for cohort in ['HOST-R1','NET-TRACE']:
  tr,T,ty,tm,tw=load_data(cohort,'development',[]);va,V,y,meta,w=load_data(cohort,'validation',[])
  for f in [x for x in fits if x['cohort']==cohort]:
   check(set(f['training_ids'])=={r['id'] for r in tr},'Training IDs development only');p=RUN/f['model_file'];check(hashlib.sha256(p.read_bytes()).hexdigest()==f['sha256'],'Model hash')
   model=joblib.load(p);score=model.predict_proba(V)[:,1];expected=np.array([predictions[(cohort,f['name'])][r['id']]['score'] for r in va]);check(np.array_equal(score,expected),'Reload predictions')
   for e in [x for x in search if x['cohort']==cohort and x['name']==f['name']]:
    check(rates(y,score>=e['threshold'],meta,w)==e['weighted'],'Weighted rate reproduced');check(rates(y,score>=e['threshold'],meta,np.ones(len(y)))==e['unweighted'],'Panel rate reproduced')
  selected=choose([e for e in search if e['cohort']==cohort and not e['kind'].startswith('control_')]);check(selected==summary['selection'][cohort]['main'],'Joint-constraint selection reproduced')
  for kind in plan['rules']:
   actual=[rule(v,kind) for v in V];check(all(predictions[(cohort,kind)][r['id']]['decision']==d for r,(d,why) in zip(va,actual)),'Rule decisions reproduced')
 result={'status':'passed','checks_passed':checks,'models_reloaded':len(fits),'threshold_entries_reproduced':len(search),'final_test_executed':False,'no_validation_refit':True}
 (RUN/'verificacion-completa-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
