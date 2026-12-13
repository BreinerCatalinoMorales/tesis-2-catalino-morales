"""Re-score frozen validation decisions under R1/R2-T/R3; no new model fitting."""
from pathlib import Path
from collections import defaultdict
import sys,json,hashlib
import numpy as np
R=Path('outputs/tesis');E=R/'04_experimentos';O=R/'03_datos/sensibilidades'
sys.path.insert(0,str((E/'modelos_contexto').resolve()))
from train_context import load_data
from context_core import rates,rule
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines()]
def main():
 control=read(E/'llm_control_vacio_v03/ejecucion-v01/resumen-control-v01.json');assert control['cases']==788 and control['server_runtime']=={'version':'0.40.6'}
 refs={x['id']:x for x in rows(O/'referencias-sensibilidad-v01.jsonl') if x['partition']=='validation'};decisions=defaultdict(dict)
 for condition,folder,config in [('isolated',E/'modelos',read(E/'modelos/ejecucion-v01/seleccion-con-salvaguarda-v02.json')['selection']),('context',E/'modelos_contexto',read(E/'modelos_contexto/ejecucion-v01/resumen-validacion-v01.json')['selection'])]:
  for x in rows(folder/'ejecucion-v01/predicciones-validacion-v01.jsonl'):
   selected=config[x['cohort']]['main']
   if x['method']==selected['name']:decisions[(condition,'ML',x['cohort'])][x['id']]=x['score']>=selected['threshold']
   elif 'decision' in x:decisions[(condition,'rule_'+x['method'],x['cohort'])][x['id']]=x['decision']!='descartar'
 for condition,folder,filename in [('isolated',E/'llm_local','respuestas-validacion.jsonl'),('context',E/'llm_contexto','respuestas-validacion.jsonl'),('masked_history',E/'llm_control_vacio_v03','respuestas-control-v01.jsonl')]:
  for x in rows(folder/'ejecucion-v01'/filename):
   if x.get('phase','validation')=='validation':decisions[(condition,'LLM',x['cohort'])][x['id']]=x['effective_decision']!='descartar'
 for x in rows(E/'modelos_contexto/ejecucion-v01/predicciones-control-vacio-validacion-v01.jsonl'):decisions[('masked_history','ML',x['cohort'])][x['id']]=x['masked_score']>=x['threshold']
 results=[]
 for cohort in ['HOST-R1','NET-TRACE']:
  rr,V,y,meta,w=load_data(cohort,'validation',[]);ids=[x['id'] for x in rr];Z={x['id']:x['input'] for x in rows(R/'03_datos/control_contexto_vacio'/f'{cohort}-validation-v01.jsonl')}
  for kind in ['always_investigate','severity','explicit']:decisions[('masked_history','rule_'+kind,cohort)]={i:rule(Z[i],kind)[0]!='descartar' for i in ids}
  for (condition,method,c),pred in decisions.items():
   if c!=cohort:continue
   assert set(pred)==set(ids)
   for reference in ['R1','R2_T','R3']:
    indices=[i for i,ident in enumerate(ids) if refs[ident][reference] is not None];yy=np.array([refs[ids[i]][reference] for i in indices]);pp=np.array([pred[ids[i]] for i in indices],dtype=bool);mm=[meta[i] for i in indices];weights=w[indices]
    if reference=='R2_T':assert all(refs[ids[i]]['R1']==refs[ids[i]][reference] for i in indices)
    matrix={'TP':int(((yy==1)&pp).sum()),'FN':int(((yy==1)&~pp).sum()),'TN':int(((yy==0)&~pp).sum()),'FP':int(((yy==0)&pp).sum())}
    result={'cohort':cohort,'condition':condition,'method':method,'reference':reference,'original_cases':len(ids),'covered_cases':len(indices),'excluded':len(ids)-len(indices),'confusion_panel':matrix,'unweighted':rates(yy,pp,mm,np.ones(len(yy))),'original_design_weighted':rates(yy,pp,mm,weights)};results.append(result)
 sources=[O/'referencias-sensibilidad-v01.jsonl',R/'01_planificacion/enmienda-sensibilidades-v01.md',E/'modelos/ejecucion-v01/seleccion-con-salvaguarda-v02.json',E/'modelos_contexto/ejecucion-v01/resumen-validacion-v01.json',E/'modelos/ejecucion-v01/predicciones-validacion-v01.jsonl',E/'modelos_contexto/ejecucion-v01/predicciones-validacion-v01.jsonl',E/'modelos_contexto/ejecucion-v01/predicciones-control-vacio-validacion-v01.jsonl',E/'llm_local/ejecucion-v01/respuestas-validacion.jsonl',E/'llm_contexto/ejecucion-v01/respuestas-validacion.jsonl',E/'llm_control_vacio_v03/ejecucion-v01/respuestas-control-v01.jsonl',E/'llm_control_vacio_v03/ejecucion-v01/resumen-control-v01.json']+[R/'03_datos/control_contexto_vacio'/f'{c}-validation-v01.jsonl' for c in ['HOST-R1','NET-TRACE']]
 provenance={p.relative_to(R).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
 (O/'evaluacion-validacion-v01.json').write_text(json.dumps({'evaluation_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'input_files_sha256':provenance,'stage':'frozen_validation_predictions_only','models_refit':False,'thresholds_or_prompts_reselected':False,'final_test_performance_queried':False,'R2_intersection_labels_identical_to_R1':True,'entries':results},ensure_ascii=False,indent=2),encoding='utf-8');print('Re-scored frozen validation conditions:',len(results))
if __name__=='__main__':main()
