"""Descriptive H2 support check, including identical-input controls and failures."""
from pathlib import Path
import sys,json,hashlib,datetime
R=Path('outputs/tesis');O=R/'04_experimentos/prueba_reservada';RUN=O/'ejecucion-v01';sys.path.insert(0,str(O.resolve()));from score_reserved import metrics,read,rows,save

def main():
 assert read(RUN/'verificacion-metricas-v01.json')['status']=='passed';reg=read(O/'registro-soporte-h2-v01.json');assert hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==reg['source_sha256']
 refs={x['id']:x for x in rows(R/'03_datos/sensibilidades/referencias-sensibilidad-v01.jsonl') if x['partition']=='final_test'};raw={x['id']:x['reference'] for x in rows(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl') if x['id'] in refs};weights={}
 for b in read(R/'03_datos/viabilidad/manifiesto-paneles-v01.json')['strata']:
  for s in b['strata']:weights[(b['cohort'],b['scenario'],s.get('detector','suricata'),s['class'],s['type'])]=s['design_weight']
 views={}
 for c in ['HOST-R1','NET-TRACE']:
  for cond,folder in [('context','entradas_contexto_presupuesto'),('masked_history','control_contexto_vacio')]:
   for x in rows(R/'03_datos'/folder/f'{c}-final_test-v01.jsonl'):views[(cond,c,x['id'])]=x['input']
 pred=rows(RUN/'predicciones-reglas-ml.jsonl')+[dict(x,method='LLM',decision=x['effective_decision']) for x in rows(RUN/'respuestas-llm.jsonl')];lookup={(x['condition'],x['cohort'],x['method'],x['id']):x for x in pred};support=[];controls=[]
 for c in ['HOST-R1','NET-TRACE']:
  ids=[i for i,v in refs.items() if v['cohort']==c]
  for method in ['ML','LLM','rule_explicit']:
   for has_history in [False,True]:
    selected=[i for i in ids if bool(views[('context',c,i)]['context_count'])==has_history]
    for cond in ['context','masked_history']:
     items=[]
     for i in selected:
      x=dict(lookup[(cond,c,method,i)]);rr=raw[i];x.update({k:refs[i][k] for k in ['R1','R2_T','R3','scenario']});x['weight']=weights[(c,refs[i]['scenario'],rr['detector'],rr['reference_class'],rr['attack_type'])];items.append(x)
     support.append({'cohort':c,'method':method,'condition':cond,'has_retained_history':has_history,**metrics(items,'R1')})
   identical=[i for i in ids if views[('context',c,i)]==views[('masked_history',c,i)]];changed=[]
   for i in identical:
    a=lookup[('context',c,method,i)];b=lookup[('masked_history',c,method,i)]
    if a['decision']!=b['decision']:changed.append({'id':i,'retained':a['decision'],'masked':b['decision'],'retained_technical_error':a.get('technical_error'),'masked_technical_error':b.get('technical_error')})
   if method!='LLM':assert not changed,'Identical-input deterministic control must agree'
   controls.append({'cohort':c,'method':method,'identical_input_pairs':len(identical),'changed_decisions':changed,'note':'A failed LLM call is preserved and not cached; a later identical request on another ID may be a fresh call. Such differences do not measure added history.'})
 save(RUN/'soporte-h2-v01.json',{'stage':'reserved_H2_descriptive_support','registered_source':reg,'subgroups':support,'identical_input_controls':controls,'thresholds_changed':False,'models_queried':False});print('H2 support and identical-input controls saved',flush=True)
if __name__=='__main__':main()
