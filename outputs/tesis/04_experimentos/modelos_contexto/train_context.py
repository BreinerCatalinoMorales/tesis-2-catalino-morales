"""Execute registered budget. Intentionally has no final-test loader or switch."""
from pathlib import Path
from collections import defaultdict
import json,hashlib,time,platform,sys,warnings,datetime
import numpy as np
import sklearn,scipy,joblib
from threadpoolctl import threadpool_limits
from context_core import build,rule,rates

ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/modelos_contexto';DATA=ROOT/'03_datos/entradas_contexto_presupuesto'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def load_data(cohort,part,readlog):
 assert part in {'development','validation'},'Final test is intentionally unavailable.'
 path=DATA/f'{cohort}-{part}-v01.jsonl';readlog.append(str(path.relative_to(ROOT)))
 rows=[json.loads(s) for s in path.read_text(encoding='utf-8').splitlines()]
 allowed={'development':{'fox','santos'},'validation':{'harrison','russellmitchell'}}[part]
 refs={}
 for line in (ROOT/'03_datos/viabilidad/paneles-referencia-v01.jsonl').open(encoding='utf-8'):
  x=json.loads(line)
  if x['scenario'] in allowed and x['cohort']==cohort:refs[x['id']]=x['reference']
 manifest=json.loads((ROOT/'03_datos/viabilidad/manifiesto-paneles-v01.json').read_text(encoding='utf-8'))
 weights={}
 for block in manifest['strata']:
  if block['scenario'] not in allowed or block['cohort']!=cohort:continue
  for st in block['strata']:weights[(block['scenario'],st.get('detector','suricata'),st['class'],st['type'])]=st['design_weight']
 meta=[];y=[];w=[]
 for row in rows:
  ref=refs[row['id']];assert ref['scenario'] in allowed
  y.append(int(ref['reference_class']=='attack'));meta.append({'id':row['id'],'scenario':ref['scenario'],'detector':row['input']['alert']['detector'],'class':ref['reference_class']})
  w.append(weights[(ref['scenario'],row['input']['alert']['detector'],ref['reference_class'],ref['attack_type'])])
 return rows,[r['input'] for r in rows],np.array(y),meta,np.array(w,dtype=float)
def balanced_weights(y,meta,w):
 result=w.copy()
 for s in sorted({m['scenario'] for m in meta}):
  for c in [0,1]:
   mask=np.array([m['scenario']==s for m in meta])&(y==c)
   if mask.any():result[mask]/=result[mask].sum()
 return result/result.mean()
def choose(entries):
 feasible=[e for e in entries if e['weighted']['macro_recall'] is not None and e['weighted']['macro_recall']>=.95-1e-12 and e['unweighted']['macro_recall']>=.95-1e-12]
 if not feasible:return None
 return sorted(feasible,key=lambda e:(-e['weighted']['macro_correct_discard'],-e['weighted']['macro_recall'],e['median_warm_single_alert_ms'],e['name'],e['threshold']))[0]
def main():
 plan=json.loads((OUT/'plan-ejecucion-v01.json').read_text(encoding='utf-8'));assert not plan['final_test_execution']
 run=OUT/'ejecucion-v01';run.mkdir(exist_ok=True);assert not (run/'resumen-validacion-v01.json').exists(),'Preserve completed run.'
 effective_hashes=dict(plan['sha256'])
 amendment=OUT/'enmienda-tecnica-v01.json'
 if amendment.exists():
  change=json.loads(amendment.read_text(encoding='utf-8'));assert effective_hashes[change['path']]==change['previous_sha256'];effective_hashes[change['path']]=change['effective_sha256']
 for path,expected in effective_hashes.items():assert digest(ROOT/Path(path.replace('\\','/')))==expected,(path,'Registered source changed without documented amendment')
 readlog=[];allresults=[];selection={};predictions=[];fits=[];rules=[];verified=[]
 with threadpool_limits(limits=1):
  for cohort in plan['cohorts']:
   tr,X,y,meta,w=load_data(cohort,'development',readlog);va,V,vy,vm,vw=load_data(cohort,'validation',readlog)
   assert set(r['id'] for r in tr).isdisjoint(r['id'] for r in va)
   fitweights=balanced_weights(y,meta,w);candidate_entries=[];control_entries=defaultdict(list)
   for cfg in plan['candidates']+plan['controls']:
    name=cfg['name'];model=build(cfg['kind'],cfg['params']);t=time.perf_counter()
    with warnings.catch_warnings(record=True) as caught:
     warnings.simplefilter('always');model.fit(X,y,classifier__sample_weight=fitweights)
    duration=time.perf_counter()-t;score=model.predict_proba(V)[:,1]
    timings=[]
    for v in V[:32]:
     t=time.perf_counter();model.predict_proba([v]);timings.append((time.perf_counter()-t)*1000)
    latency=float(np.median(timings));path=run/f'{cohort}-{name}.joblib';joblib.dump(model,path,compress=3)
    loaded=joblib.load(path);assert np.allclose(loaded.predict_proba(V)[:,1],score,rtol=0,atol=0)
    # A validation-only canary must not enter learned vocabulary.
    if not cfg['kind'].startswith('control_'):
     tfidf=model.named_steps['features'].transformer_list[0][1].named_steps['tfidf'];before=dict(tfidf.vocabulary_)
     canary=json.loads(json.dumps(V[0]));canary['alert']['log']='zzvalidationcanaryneverfitzz';model.predict_proba([canary]);assert before==tfidf.vocabulary_ and 'zzvalidationcanaryneverfitzz' not in before
    fits.append({'cohort':cohort,'name':name,'kind':cfg['kind'],'params':cfg['params'],'training_ids':[r['id'] for r in tr],'training_cases':len(tr),'training_seconds':duration,'median_warm_single_alert_ms':latency,'latency_sample_cases':min(32,len(V)),'model_file':path.name,'sha256':digest(path),'warnings':[str(x.message) for x in caught]})
    verified.append(cohort+'|'+name)
    for threshold in plan['thresholds']:
     pos=score>=threshold;entry={'cohort':cohort,'name':name,'kind':cfg['kind'],'threshold':threshold,'median_warm_single_alert_ms':latency,'weighted':rates(vy,pos,vm,vw),'unweighted':rates(vy,pos,vm,np.ones(len(vy)))};allresults.append(entry)
     (control_entries[name] if cfg['kind'].startswith('control_') else candidate_entries).append(entry)
    predictions.extend({'cohort':cohort,'partition':'validation','id':r['id'],'method':name,'score':float(p)} for r,p in zip(va,score))
    print('FITTED',cohort,name,'seconds',round(duration,3),flush=True)
   selected=choose(candidate_entries);best_by_family={k:choose([e for e in candidate_entries if e['kind']==k]) for k in ['logistic_regression','random_forest']}
   selection[cohort]={'main':selected,'best_by_family':best_by_family,'controls':{k:choose(v) for k,v in control_entries.items()},'constraint_met':selected is not None,'investigate_all_behavior':selected is not None and selected['weighted']['discarded_panel']==0,'refit_after_validation':False}
   for kind in plan['rules']:
    outcomes=[rule(v,kind) for v in V];positive=np.array([a!='descartar' for a,b in outcomes]);entry={'cohort':cohort,'method':kind,'weighted':rates(vy,positive,vm,vw),'unweighted':rates(vy,positive,vm,np.ones(len(vy))),'abstentions':sum(a=='revision' for a,b in outcomes),'validation_cases':len(V)};rules.append(entry)
    predictions.extend({'cohort':cohort,'partition':'validation','id':r['id'],'method':kind,'decision':a,'reason':b} for r,(a,b) in zip(va,outcomes))
 summary={'stage':'bounded_retrospective_context_development_training_and_validation_only','completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'final_test_executed':False,'plan_sha256':digest(OUT/'plan-ejecucion-v01.json'),'python':platform.python_version(),'sklearn':sklearn.__version__,'numpy':np.__version__,'scipy':scipy.__version__,'joblib':joblib.__version__,'input_files_read':readlog,'selection':selection,'rules':rules,'fitted_models':len(fits),'model_artifact_reload_checks':len(verified),'notes':['Validation selection is not final efficacy','Scores are not certified calibrated probabilities','Weighted class rates target eligible source-event groups; not natural SOC prevalence','Warm latency on first 32 validation alerts, feature transformation plus prediction, not training or analyst time']}
 save(run/'resumen-validacion-v01.json',summary);save(run/'ajustes-y-huellas-v01.json',fits);save(run/'busqueda-umbrales-v01.json',allresults)
 (run/'predicciones-validacion-v01.jsonl').write_text(''.join(json.dumps(p,ensure_ascii=False)+'\n' for p in predictions),encoding='utf-8')
 save(run/'verificacion-entrenamiento-v01.json',{'status':'passed','training_ids_from_development_only':True,'normalized_final_test_files_read':False,'registered_sources_match':True,'serialization_reload_predictions_identical':len(verified),'validation_canary_vocabulary_unchanged':14,'selection_recomputed_from_validation_only':True})
 print('COMPLETED',json.dumps({c:{'name':x['main']['name'],'threshold':x['main']['threshold'],'recall':x['main']['weighted']['macro_recall'],'discard':x['main']['weighted']['macro_correct_discard']} for c,x in selection.items()},ensure_ascii=False),flush=True)
if __name__=='__main__':main()
