"""Registered local run: development candidates, freeze, repeats, validation.
Resume preserves attempted responses and never silently retries failed cases.
"""
from pathlib import Path
from collections import Counter,defaultdict
import json,sys,hashlib,time,datetime,statistics
import numpy as np
from context_llm_core import query,api,PROMPTS,MODEL,DIGEST
ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/llm_contexto';RUN=OUT/'ejecucion-v01'
sys.path.insert(0,str((ROOT/'04_experimentos/modelos').resolve()))
from triage_core import rates
sys.path.insert(0,str((ROOT/'04_experimentos/modelos_contexto').resolve()))
from train_context import load_data

def save(path,x):path.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def existing(path):return [json.loads(s) for s in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []
def evaluate(results,y,meta,weights):
 effective=np.array([r['effective_decision']!='descartar' for r in results]);raw=np.array([r.get('raw_decision')!='descartar' for r in results])
 return {'cases':len(results),'weighted':rates(y,effective,meta,weights),'unweighted':rates(y,effective,meta,np.ones(len(y))),'raw_unweighted':rates(y,raw,meta,np.ones(len(y))),'raw_weighted':rates(y,raw,meta,weights),'effective_reviews':sum(r['effective_decision']=='requiere_revision' for r in results),'raw_reviews':sum(r.get('raw_decision')=='requiere_revision' for r in results),'schema_invalid':sum(not r['schema_valid'] for r in results),'citation_invalid':sum(r['schema_valid'] and not r['citations_valid'] for r in results),'technical_errors':sum('technical_error' in r for r in results),'guard_changed_decision':sum(r.get('raw_decision')!=r['effective_decision'] for r in results),'warm_median_seconds':statistics.median(r['wall_seconds'] for r in results if not r.get('cold_first_request')) if any(not r.get('cold_first_request') for r in results) else None}
def main():
 RUN.mkdir(exist_ok=True);assert not (RUN/'resumen-llm-v01.json').exists(),'Preserve completed run'
 plan=json.loads((OUT/'plan-llm-v01.json').read_text(encoding='utf-8'));assert digest(OUT/'context_llm_core.py')==plan['prompt_source_sha256'] and plan['prompts']==PROMPTS
 for path,h in plan['registered_files'].items():assert digest(ROOT/path)==h,path
 assert any(x['name']==MODEL and x['digest']==DIGEST for x in api('tags')['models'])
 run_start=time.perf_counter();readlog=[];counter=0
 def batch(rows,prompt,cohort,phase,path,repeat=0):
  nonlocal counter
  old=existing(path);lookup={(x['cohort'],x['id'],x['prompt'],x.get('repeat',0)):x for x in old}
  output=[];consecutive_errors=0
  with path.open('a',encoding='utf-8') as f:
   for row in rows:
    key=(cohort,row['id'],prompt,repeat)
    if key in lookup:output.append(lookup[key]);continue
    r=query(row['input'],prompt);r.update(id=row['id'],cohort=cohort,phase=phase,repeat=repeat,cold_first_request=counter==0 and not old)
    counter+=1;f.write(json.dumps(r,ensure_ascii=False)+'\n');f.flush();output.append(r)
    counts=Counter(x['effective_decision'] for x in output)
    save(RUN/'progreso.json',{'phase':phase,'cohort':cohort,'prompt':prompt,'batch_completed':len(output),'batch_total':len(rows),'new_calls_this_process':counter,'elapsed_seconds':time.perf_counter()-run_start,'batch_decisions':dict(counts),'last_error':r.get('technical_error'),'updated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()})
    if counter%10==0:print('PROGRESS',phase,cohort,prompt,len(output),'/',len(rows),'new_calls',counter,'last_seconds',round(r['wall_seconds'],2),flush=True)
    consecutive_errors=consecutive_errors+1 if 'technical_error' in r else 0
    if consecutive_errors>=3:raise RuntimeError('Three consecutive technical errors; preserve attempts and diagnose before resume')
  return output
 selection_path=RUN/'configuracion-fijada-v01.json';dev_results={};dev_rows={}
 for cohort in plan['development_ids']:
  rows,X,y,meta,w=load_data(cohort,'development',readlog);chosen=set(plan['development_ids'][cohort]);idx=[i for i,row in enumerate(rows) if row['id'] in chosen];rows=[rows[i] for i in idx];yy=y[idx];mm=[meta[i] for i in idx]
  assert len(rows)==len(chosen);dev_rows[cohort]=rows;dev_results[cohort]={}
  for prompt in PROMPTS:
   results=batch(rows,prompt,cohort,'development',RUN/'respuestas-desarrollo.jsonl');dev_results[cohort][prompt]=evaluate(results,yy,mm,np.ones(len(yy)))
 if selection_path.exists():selected=json.loads(selection_path.read_text(encoding='utf-8'))
 else:
  selected={'stage':'prompt_frozen_before_full_validation_and_final_test','model':MODEL,'digest':DIGEST,'plan_sha256':digest(OUT/'plan-llm-v01.json'),'fixed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'selection':{},'development_metrics':dev_results,'final_test_executed':False}
  for cohort,candidates in dev_results.items():
   feasible=[p for p,m in candidates.items() if m['unweighted']['macro_recall'] is not None and m['unweighted']['macro_recall']>=.95 and all(s['recall_support'] and s['correct_discard_support'] for s in m['unweighted']['by_scenario'])]
   pool=feasible or list(candidates)
   def rank(p):
    m=candidates[p];return (-(m['unweighted']['macro_recall'] or 0) if not feasible else 0,-(m['unweighted']['macro_correct_discard'] or 0),m['schema_invalid']+m['citation_invalid']+m['technical_errors'],m['effective_reviews'],m['warm_median_seconds'] or 1e99,p)
   prompt=sorted(pool,key=rank)[0];selected['selection'][cohort]={'prompt':prompt,'development_constraint_met':bool(feasible),'metrics':candidates[prompt]}
  save(selection_path,selected)
 print('FROZEN',json.dumps({c:x['prompt'] for c,x in selected['selection'].items()}),flush=True)
 save(RUN/'model-loaded-after-development.json',api('ps'))
 for cohort,choice in selected['selection'].items():batch(dev_rows[cohort][:4],choice['prompt'],cohort,'repeat',RUN/'respuestas-repeticion.jsonl',repeat=1)
 validation={}
 for cohort,choice in selected['selection'].items():
  rows,X,y,meta,w=load_data(cohort,'validation',readlog)
  results=batch(rows,choice['prompt'],cohort,'validation',RUN/'respuestas-validacion.jsonl');validation[cohort]=evaluate(results,y,meta,w)
  validation[cohort]['constraints_met']=(validation[cohort]['weighted']['macro_recall']>=.95 and validation[cohort]['unweighted']['macro_recall']>=.95)
  save(RUN/'metricas-validacion-parcial.json',validation)
 repeated=existing(RUN/'respuestas-repeticion.jsonl');original={(r['cohort'],r['id'],r['prompt']):r for r in existing(RUN/'respuestas-desarrollo.jsonl')}
 stability={'pairs':len(repeated),'changed_effective_decision':sum(r['effective_decision']!=original[(r['cohort'],r['id'],r['prompt'])]['effective_decision'] for r in repeated),'scope':'Same settings, 8 development cases; not independent observations or broad stability guarantee'}
 summary={'stage':'development_prompt_selection_and_validation_only','completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'model':MODEL,'digest':DIGEST,'num_ctx':8192,'num_predict':256,'cloud_inference':False,'final_test_executed':False,'input_files_read':readlog,'development':dev_results,'selected_prompts':selected['selection'],'validation':validation,'repeat_check':stability,'total_saved_calls':len(existing(RUN/'respuestas-desarrollo.jsonl'))+len(repeated)+len(existing(RUN/'respuestas-validacion.jsonl')),'selected_configuration_sha256':digest(selection_path),'model_loaded':api('ps'),'note':'Literal citation checking is not semantic validation; review is routed to investigation and reported separately.'}
 save(RUN/'resumen-llm-v01.json',summary);print('COMPLETED',json.dumps({c:{'recall_panel':m['unweighted']['macro_recall'],'discard_panel':m['unweighted']['macro_correct_discard'],'reviews':m['effective_reviews'],'constraints_met':m['constraints_met']} for c,m in validation.items()}),flush=True)
if __name__=='__main__':main()
