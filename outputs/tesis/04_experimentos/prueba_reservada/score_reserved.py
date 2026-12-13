"""Score immutable completed predictions, never fits or queries a predictor."""
from pathlib import Path
from collections import defaultdict,Counter
from itertools import combinations
import sys,json,hashlib,statistics,datetime
import numpy as np
R=Path('outputs/tesis');E=R/'04_experimentos';O=E/'prueba_reservada';RUN=O/'ejecucion-v01'
sys.path.insert(0,str((E/'modelos').resolve()));from triage_core import rates

def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def matrix(y,p):
 y=np.asarray(y);p=np.asarray(p,dtype=bool);return {k:int(v.sum()) for k,v in {'TP':(y==1)&p,'FN':(y==1)&~p,'TN':(y==0)&~p,'FP':(y==0)&p}.items()}
def metrics(items,reference):
 kept=[x for x in items if x[reference] is not None];y=np.array([x[reference] for x in kept]);p=np.array([x['decision']!='descartar' for x in kept]);m=[{'scenario':x['scenario']} for x in kept];w=np.array([x['weight'] for x in kept]);cm=matrix(y,p)
 return {'original_cases':len(items),'covered_cases':len(kept),'excluded':len(items)-len(kept),'confusion_panel':cm,'unweighted':rates(y,p,m,np.ones(len(y))),'original_design_weighted':rates(y,p,m,w),'review_count':sum(x['decision'] in ['revision','requiere_revision'] for x in kept),'precision_panel':cm['TP']/(cm['TP']+cm['FP']) if cm['TP']+cm['FP'] else None,'discard_risk_panel':cm['FN']/(cm['FN']+cm['TN']) if cm['FN']+cm['TN'] else None}

def main():
 complete=read(RUN/'completado.json');assert sha(RUN/'predicciones-reglas-ml.jsonl')==complete['predictions_sha256'];assert sha(RUN/'respuestas-llm.jsonl')==complete['llm_sha256'];assert complete['no_fit'] and complete['no_reselection']
 refs={x['id']:x for x in rows(R/'03_datos/sensibilidades/referencias-sensibilidad-v01.jsonl') if x['partition']=='final_test'};raw={x['id']:x['reference'] for x in rows(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl') if x['id'] in refs};novel={x['id']:x for x in rows(R/'03_datos/entradas_comunes/marcas-solapamiento-evaluador-v01.jsonl') if x['partition']=='final_test'};manifest=read(R/'03_datos/viabilidad/manifiesto-paneles-v01.json');weights={}
 for block in manifest['strata']:
  for s in block['strata']:weights[(block['cohort'],block['scenario'],s.get('detector','suricata'),s['class'],s['type'])]=s['design_weight']
 allpred=rows(RUN/'predicciones-reglas-ml.jsonl');llm=rows(RUN/'respuestas-llm.jsonl');assert len(llm)==3756
 for x in llm:allpred.append({**x,'method':'LLM','decision':x['effective_decision']})
 grouped=defaultdict(list);errors=[]
 for source in allpred:
  x=dict(source);ident=x['id'];ref=refs[ident];rr=raw[ident];assert x['cohort']==ref['cohort'];x.update({k:ref[k] for k in ['R1','R2_T','R3','scenario']});x['detector']=rr['detector'];x['attack_type']=rr['attack_type'];x['weight']=weights[(x['cohort'],ref['scenario'],rr['detector'],rr['reference_class'],rr['attack_type'])];x['novel_normalized']=not novel[ident]['normalized_hash_seen_earlier_partition'];x['novel_template']=not novel[ident]['template_hash_seen_earlier_partition'];grouped[(x['condition'],x['cohort'],x['method'])].append(x)
  if x['R1']==1 and x['decision']=='descartar':errors.append({k:x[k] for k in ['id','cohort','condition','method','scenario','detector','attack_type']})
 entries=[];subgroups=[];resources=[]
 for (condition,c,method),items in grouped.items():
  assert len(items)==(800 if c=='HOST-R1' else 452) and len({x['id'] for x in items})==len(items)
  for reference in ['R1','R2_T','R3']:entries.append({'condition':condition,'cohort':c,'method':method,'reference':reference,**metrics(items,reference)})
  for field in ['detector','attack_type','novel_normalized','novel_template']:
   for value in sorted({str(x[field]) for x in items}):subgroups.append({'condition':condition,'cohort':c,'method':method,'field':field,'value':value,**metrics([x for x in items if str(x[field])==value],'R1')})
  fresh=[x for x in items if 'reused_from_final' not in x];warm=[x['wall_seconds'] for x in fresh if not x.get('cold_first_request')];resources.append({'condition':condition,'cohort':c,'method':method,'logical_cases':len(items),'new_evaluations':len(fresh),'reused_identical_final_requests':len(items)-len(fresh),'median_new_warm_seconds':statistics.median(warm) if warm else None,'new_total_wall_seconds':sum(x['wall_seconds'] for x in fresh),'technical_errors':sum('technical_error' in x for x in items),'schema_invalid':sum(not x.get('schema_valid',True) for x in items),'citation_invalid':sum(x.get('schema_valid',False) and not x.get('citations_valid',True) for x in items),'guard_changed_decision':sum(x.get('raw_decision')!=x['decision'] for x in items) if method=='LLM' else 0})
 contrasts=[]
 def contrast(c,a,b,label):
  aa=grouped[a];bb=grouped[b];assert {x['id'] for x in aa}=={x['id'] for x in bb}
  for reference in ['R1','R2_T','R3']:
   ma=metrics(aa,reference);mb=metrics(bb,reference);byb={x['id']:x for x in bb};changed=sum(x['decision']!=byb[x['id']]['decision'] for x in aa)
   for weighted in ['unweighted','original_design_weighted']:
    sa={x['scenario']:x for x in ma[weighted]['by_scenario']};sb={x['scenario']:x for x in mb[weighted]['by_scenario']};delta=[]
    for scenario in sorted(sa):delta.append({'scenario':scenario,'delta_recall_b_minus_a':sb[scenario]['recall']-sa[scenario]['recall'] if sa[scenario]['recall'] is not None and sb[scenario]['recall'] is not None else None,'delta_correct_discard_b_minus_a':sb[scenario]['correct_discard']-sa[scenario]['correct_discard'] if sa[scenario]['correct_discard'] is not None and sb[scenario]['correct_discard'] is not None else None,'a':sa[scenario],'b':sb[scenario]})
    contrasts.append({'contrast':label,'cohort':c,'a':list(a),'b':list(b),'reference':reference,'weighting':weighted,'delta_macro_recall_b_minus_a':mb[weighted]['macro_recall']-ma[weighted]['macro_recall'],'delta_macro_correct_discard_b_minus_a':mb[weighted]['macro_correct_discard']-ma[weighted]['macro_correct_discard'],'changed_three_way_decisions':changed,'by_scenario':delta})
 for c in ['HOST-R1','NET-TRACE']:
  for a,b in combinations(['ML','LLM','rule_explicit'],2):contrast(c,('isolated',c,a),('isolated',c,b),'H1')
  for method in ['ML','LLM','rule_explicit']:contrast(c,('masked_history',c,method),('context',c,method),'H2')
 save(RUN/'resultados-reservados-v01.json',{'stage':'reserved_final_test','generated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'entries':entries,'resources':resources,'contrasts':contrasts,'models_refit':False,'configurations_reselected':False,'inference_complete_sha256':sha(RUN/'completado.json'),'scorer_sha256':sha(Path(__file__)),'notes':['Four reserved scenarios, no independence or significance claims per row','NET-TRACE shaw has no positive class; recall undefined and excluded only from recall macro','R2-T excludes cases, preserves R1 labels; R3 changes construct','Label sources never supplied to prediction runner; prevalence not operational']});save(RUN/'subgrupos-reservados-v01.json',subgroups);save(RUN/'positivos-omitidos-v01.json',errors);print('FINAL SCORED',len(entries),'metrics',len(contrasts),'paired contrasts',flush=True)
if __name__=='__main__':main()
