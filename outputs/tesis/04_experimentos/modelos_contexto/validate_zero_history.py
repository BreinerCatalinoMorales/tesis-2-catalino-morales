"""Paired validation ablation using identical frozen context model and rules."""
from pathlib import Path
import json,hashlib
import numpy as np,joblib
from train_context import load_data
from context_core import rule,rates
R=Path('outputs/tesis');O=R/'04_experimentos/modelos_contexto';RUN=O/'ejecucion-v01'
def main():
 target=RUN/'control-historia-vacia-validacion-v01.json';assert not target.exists(),'Preserve completed control'
 selected=json.loads((RUN/'resumen-validacion-v01.json').read_text(encoding='utf-8'))['selection'];results={};saved=[]
 for cohort in ['HOST-R1','NET-TRACE']:
  rows,V,y,meta,w=load_data(cohort,'validation',[]);p=R/'03_datos/control_contexto_vacio'/f'{cohort}-validation-v01.jsonl';z={x['id']:x['input'] for x in map(json.loads,p.read_text(encoding='utf-8').splitlines())};assert set(z)=={r['id'] for r in rows};Z=[z[r['id']] for r in rows]
  cfg=selected[cohort]['main'];model=joblib.load(RUN/f"{cohort}-{cfg['name']}.joblib");full=model.predict_proba(V)[:,1];empty=model.predict_proba(Z)[:,1];same=np.array([not v['prior_alerts'] for v in V]);assert np.array_equal(full[same],empty[same]);metrics={}
  for name,score in [('retained_history',full),('masked_history',empty)]:metrics[name]={'weighted':rates(y,score>=cfg['threshold'],meta,w),'unweighted':rates(y,score>=cfg['threshold'],meta,np.ones(len(y)))}
  policies={}
  for kind in ['always_investigate','severity','explicit']:
   a=[rule(v,kind)[0] for v in V];b=[rule(v,kind)[0] for v in Z];assert all(x==z for x,z,m in zip(a,b,same) if m)
   policies[kind]={name:{'weighted':rates(y,np.array(values)!='descartar',meta,w),'unweighted':rates(y,np.array(values)!='descartar',meta,np.ones(len(y))),'reviews':sum(x=='revision' for x in values)} for name,values in [('retained_history',a),('masked_history',b)]}
  results[cohort]={'same_model':cfg['name'],'same_threshold':cfg['threshold'],'focal_cases':len(V),'identical_empty_history_cases':int(same.sum()),'same_input_predictions_identical':True,'ML':metrics,'rules':policies,'masked_input_sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
  saved += [{'id':r['id'],'cohort':cohort,'retained_score':float(a),'masked_score':float(b),'threshold':cfg['threshold']} for r,a,b in zip(rows,full,empty)]
 result={'stage':'validation_only_paired_input_ablation','configuration_reselected':False,'models_refit':False,'final_test_executed':False,'analysis_plan':'01_planificacion/enmienda-contexto-v02-control-pareado.md','results':results}
 target.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');(RUN/'predicciones-control-vacio-validacion-v01.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in saved),encoding='utf-8');print(json.dumps({c:{k:z['unweighted'] for k,z in x['ML'].items()} for c,x in results.items()}))
if __name__=='__main__':main()
