"""Documented post-validation amendment; never evaluates final test."""
from pathlib import Path
import json,hashlib,datetime
from collections import Counter,defaultdict
ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/modelos';RUN=OUT/'ejecucion-v01'
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def select(entries):
 ok=[e for e in entries if e['weighted']['macro_recall']>=.95-1e-12 and e['unweighted']['macro_recall']>=.95-1e-12]
 return sorted(ok,key=lambda e:(-e['weighted']['macro_correct_discard'],-e['weighted']['macro_recall'],e['median_warm_single_alert_ms'],e['name'],e['threshold']))[0] if ok else None
def main():
 target=RUN/'seleccion-con-salvaguarda-v02.json';assert not target.exists(),'Preserve frozen selection.'
 amendment={'version':'0.2','registered_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'timing':'After development/validation inspection; before final test. Not claimed preregistered from outset.','trigger':'HOST-R1 original selection weighted recall .9961345 but panel recall .55, 90 positive cases discarded. Frequent attack strata dominate design weights.','change':'Require BOTH weighted scenario-macro recall and unweighted panel scenario-macro recall >=.95; same objective and tie rules afterward.','unchanged':'Same trained models, development/validation split, sample, labels, threshold grid and search budget. No additional fitting.','original_selection_preserved':'resumen-validacion-v01.json','status':'Prospective guard for reserved test; no final-test outcome used; no operational safety certification'}
 save(OUT/'enmienda-metodologica-v02.json',amendment)
 search=json.loads((RUN/'busqueda-umbrales-v01.json').read_text(encoding='utf-8'))
 refs={x['id']:x['reference'] for x in map(json.loads,(ROOT/'03_datos/viabilidad/paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines()) if x['scenario'] in {'harrison','russellmitchell'}}
 preds=[json.loads(s) for s in (RUN/'predicciones-validacion-v01.jsonl').read_text(encoding='utf-8').splitlines()]
 selected={}
 for cohort in ['HOST-R1','NET-TRACE']:
  es=[e for e in search if e['cohort']==cohort]
  main=select([e for e in es if not e['kind'].startswith('control_')]);assert main is not None
  diagnostics=defaultdict(Counter);errors=[]
  for p in preds:
   if p['cohort']!=cohort or p['method']!=main['name']:continue
   ref=refs[p['id']];positive=p['score']>=main['threshold'];truth=ref['reference_class']=='attack';typ=ref['attack_type'];d=diagnostics[typ];d['cases']+=1;d['investigate']+=int(positive)
   if truth!=positive:errors.append({'id':p['id'],'scenario':ref['scenario'],'type':typ,'error':'false_negative' if truth else 'false_positive','score':p['score']})
  selected[cohort]={'main':main,'best_by_family':{k:select([e for e in es if e['kind']==k]) for k in ['logistic_regression','random_forest']},'controls':{k:select([e for e in es if e['name']==k]) for k in ['control_detector','control_family','control_description']},'validation_type_support':{k:dict(v) for k,v in diagnostics.items()},'validation_errors':errors,'model_sha256':digest(RUN/f"{cohort}-{main['name']}.joblib")}
 result={'version':'0.2','state':'isolated_ML_and_rule_configuration_frozen_before_final_test','amendment_sha256':digest(OUT/'enmienda-metodologica-v02.json'),'selection':selected,'final_test_executed':False,'refit_after_validation':False,'rule_source_sha256':digest(OUT/'triage_core.py'),'rules':['always_investigate','severity','explicit']}
 save(target,result);print(json.dumps({c:v['main'] for c,v in selected.items()},ensure_ascii=False,indent=2))
if __name__=='__main__':main()
