"""Check final metrics independently from per-case predictions and original weights."""
from pathlib import Path
import json,math,hashlib
from collections import defaultdict
R=Path('outputs/tesis');O=R/'04_experimentos/prueba_reservada';RUN=O/'ejecucion-v01'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 checks=0
 def ck(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 def equal(a,b,msg):ck(a is None and b is None or a is not None and b is not None and math.isclose(a,b,rel_tol=1e-12,abs_tol=1e-12),msg)
 result=read(RUN/'resultados-reservados-v01.json');registered=read(O/'registro-evaluador-v01.json')
 for p,h in registered['source_files_sha256'].items():ck(sha(Path(p))==h,'Scorer/source registration')
 refs={x['id']:x for x in rows(R/'03_datos/sensibilidades/referencias-sensibilidad-v01.jsonl') if x['partition']=='final_test'};raw={x['id']:x['reference'] for x in rows(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl') if x['id'] in refs};strata=read(R/'03_datos/viabilidad/manifiesto-paneles-v01.json')['strata'];weights={}
 for b in strata:
  for s in b['strata']:weights[(b['cohort'],b['scenario'],s.get('detector','suricata'),s['class'],s['type'])]=s['design_weight']
 predictions=rows(RUN/'predicciones-reglas-ml.jsonl')+[dict(x,method='LLM',decision=x['effective_decision']) for x in rows(RUN/'respuestas-llm.jsonl')];groups=defaultdict(list)
 for x in predictions:groups[(x['condition'],x['cohort'],x['method'])].append(x)
 ck(len(result['entries'])==len(groups)*3,'Complete reference grid')
 for entry in result['entries']:
  group=groups[(entry['condition'],entry['cohort'],entry['method'])];ref=entry['reference'];kept=[x for x in group if refs[x['id']][ref] is not None];ck(len(kept)==entry['covered_cases'],'Coverage')
  counts={'TP':0,'FN':0,'TN':0,'FP':0};by=defaultdict(list)
  for x in kept:
   v=refs[x['id']];positive=x['decision']!='descartar';counts[('TP' if positive else 'FN') if v[ref]==1 else ('FP' if positive else 'TN')]+=1;by[v['scenario']].append(x)
   if ref=='R2_T':ck(v['R1']==v['R2_T'],'R2-T preserves intersection labels')
  ck(counts==entry['confusion_panel'],'Independent confusion counts')
  for weighted in ['unweighted','original_design_weighted']:
   stored={x['scenario']:x for x in entry[weighted]['by_scenario']};macros={'recall':[],'correct_discard':[]}
   for scenario,items in by.items():
    ck(scenario in stored,'Scenario coverage')
    for value,name in [(1,'recall'),(0,'correct_discard')]:
     selected=[x for x in items if refs[x['id']][ref]==value];den=0;num=0
     for x in selected:
      rr=raw[x['id']];w=1 if weighted=='unweighted' else weights[(x['cohort'],scenario,rr['detector'],rr['reference_class'],rr['attack_type'])];den+=w
      if (x['decision']!='descartar')==(value==1):num+=w
     actual=num/den if den else None;equal(actual,stored[scenario][name],'Independent scenario rate');ck(stored[scenario][name+'_support']==len(selected),'Class support')
     if actual is not None:macros[name].append(actual)
   for name,values in macros.items():equal(sum(values)/len(values) if values else None,entry[weighted]['macro_'+name],'Independent macro')
 entries={(x['condition'],x['cohort'],x['method'],x['reference']):x for x in result['entries']}
 for x in result['contrasts']:
  a=entries[(*x['a'],x['reference'])][x['weighting']];b=entries[(*x['b'],x['reference'])][x['weighting']]
  for name in ['recall','correct_discard']:equal(b['macro_'+name]-a['macro_'+name],x['delta_macro_'+name+'_b_minus_a'],'Contrast arithmetic')
 ck(not result['models_refit'] and not result['configurations_reselected'],'No tuning')
 save={'status':'passed','checks_passed':checks,'metric_entries':len(result['entries']),'paired_contrasts':len(result['contrasts']),'independent_confusion_and_rates':True};(RUN/'verificacion-metricas-v01.json').write_text(json.dumps(save,indent=2),encoding='utf-8');print(json.dumps(save),flush=True)
if __name__=='__main__':main()
