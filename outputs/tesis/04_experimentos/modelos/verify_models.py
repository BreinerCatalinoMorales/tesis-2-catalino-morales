"""Independent checks of persisted predictions, metrics and frozen selection."""
from pathlib import Path
from collections import defaultdict
import json,hashlib
import numpy as np
import joblib
from triage_core import rates,rule,texts
from train_validate import load_data,balanced_weights
from select_guarded import select
from inference import FrozenTriage
ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/modelos';RUN=OUT/'ejecucion-v01'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 checks=[]
 def check(name,v):
  if not v:raise AssertionError(name)
  checks.append(name)
 try:load_data('HOST-R1','final_test',[]);raise AssertionError('Final test loader allowed')
 except AssertionError as e:check('Training loader rejects final-test partition',str(e)=='Final test is intentionally unavailable.')
 example=[{'scenario':'a'},{'scenario':'a'},{'scenario':'b'},{'scenario':'b'}]
 m=rates([1,1,1,0],[True,False,True,False],example,[1000,1,1,1])
 check('Weighted macro computed within scenario/class',abs(m['macro_recall']-((1000/1001+1)/2))<1e-12 and m['false_negatives_panel']==1 and m['macro_correct_discard']==1)
 v={'detector':'wazuh','description':'unknown','level':None,'groups':[],'log':'nothing interpretable','log_truncated':False,'structured':{}}
 check('Unknown evidence stays review in explicit rule',rule(v,'explicit')[0]=='revision')
 v['log']='sudo: user : USER=root ; COMMAND=/bin/bash';check('Privilege threat routed to investigate',rule(v,'explicit')[0]=='investigar')
 check('Features consume view only',all(k not in texts([v])[0] for k in ['reference_class','attack_labels','source_lines']))
 summary=json.loads((RUN/'resumen-validacion-v01.json').read_text(encoding='utf-8'))
 check('No normalized final-test file in training read log',all('final_test' not in p for p in summary['input_files_read']))
 search=json.loads((RUN/'busqueda-umbrales-v01.json').read_text(encoding='utf-8'))
 frozen=json.loads((RUN/'seleccion-con-salvaguarda-v02.json').read_text(encoding='utf-8'))
 fits=json.loads((RUN/'ajustes-y-huellas-v01.json').read_text(encoding='utf-8'))
 for cohort in ['HOST-R1','NET-TRACE']:
  tr,X,y,meta,w=load_data(cohort,'development',[]);va,V,vy,vm,vw=load_data(cohort,'validation',[])
  bw=balanced_weights(y,meta,w)
  totals=[]
  for scenario in sorted({m['scenario'] for m in meta}):
   for c in [0,1]:totals.append(float(bw[np.array([m['scenario']==scenario for m in meta])&(y==c)].sum()))
  check(cohort+' training scenario/class weights balanced',np.allclose(totals,totals[0]))
  for f in [x for x in fits if x['cohort']==cohort]:
   check(cohort+' '+f['name']+' fit IDs development only',set(f['training_ids'])=={r['id'] for r in tr})
   check(cohort+' '+f['name']+' artifact SHA256',digest(RUN/f['model_file'])==f['sha256'])
  chosen=select([e for e in search if e['cohort']==cohort and not e['kind'].startswith('control_')]);check(cohort+' safeguarded selection reproduced',chosen==frozen['selection'][cohort]['main'])
  model=joblib.load(RUN/f"{cohort}-{chosen['name']}.joblib");score=model.predict_proba(V)[:,1];pos=score>=chosen['threshold']
  interface=FrozenTriage(cohort);prediction=interface.predict(V[:1])[0]
  check(cohort+' shared inference matches frozen model',prediction['score']==float(score[0]) and (prediction['decision']=='investigar')==bool(pos[0]))
  try:interface.predict([{**V[0],'reference_class':'attack'}]);raise AssertionError('Metadata accepted')
  except ValueError:check(cohort+' inference rejects evaluator metadata',True)
  check(cohort+' weighted metrics reproduced',rates(vy,pos,vm,vw)==chosen['weighted'])
  check(cohort+' panel metrics reproduced',rates(vy,pos,vm,np.ones(len(vy)))==chosen['unweighted'])
  check(cohort+' guarded model hash',digest(RUN/f"{cohort}-{chosen['name']}.joblib")==frozen['selection'][cohort]['model_sha256'])
 result={'status':'passed','checks_passed':len(checks),'checks':checks,'final_test_evaluated':False,'guard_amendment_explicit':True,'limits':['Validation is used for selection; not unbiased final efficacy','Guard does not guarantee recall for each rare attack type','No production deployment or analyst-time claim']}
 (RUN/'verificacion-independiente-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
