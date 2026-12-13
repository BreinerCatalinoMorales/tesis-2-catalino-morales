"""Preplanned complementary metrics; no threshold selection or model queries."""
from pathlib import Path
from collections import defaultdict
import json,hashlib,datetime
import numpy as np
from sklearn.metrics import roc_auc_score,average_precision_score,precision_recall_curve,roc_curve
R=Path('outputs/tesis');O=R/'04_experimentos/prueba_reservada';RUN=O/'ejecucion-v01'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 assert read(RUN/'verificacion-metricas-v01.json')['status']=='passed';reg=read(O/'registro-complementarias-v01.json');assert sha(Path(__file__))==reg['source_sha256'];primary=read(RUN/'resultados-reservados-v01.json');f1=[]
 for x in primary['entries']:
  m=x['confusion_panel'];den=2*m['TP']+m['FP']+m['FN'];f1.append({k:x[k] for k in ['cohort','condition','method','reference']}|{'covered_cases':x['covered_cases'],'precision_panel':x['precision_panel'],'F1_panel':2*m['TP']/den if den else None,'false_negative_rate_panel':m['FN']/(m['TP']+m['FN']) if m['TP']+m['FN'] else None,'false_positive_rate_panel':m['FP']/(m['TN']+m['FP']) if m['TN']+m['FP'] else None,'discard_risk_panel':x['discard_risk_panel']})
 refs={x['id']:x for x in rows(R/'03_datos/sensibilidades/referencias-sensibilidad-v01.jsonl') if x['partition']=='final_test'};raw={x['id']:x['reference'] for x in rows(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl') if x['id'] in refs};weights={}
 for block in read(R/'03_datos/viabilidad/manifiesto-paneles-v01.json')['strata']:
  for st in block['strata']:weights[(block['cohort'],block['scenario'],st.get('detector','suricata'),st['class'],st['type'])]=st['design_weight']
 groups=defaultdict(list)
 for x in rows(RUN/'predicciones-reglas-ml.jsonl'):
  if 'score' in x:groups[(x['condition'],x['cohort'],x['method'])].append(x)
 curves=[];summaries=[]
 for (condition,c,method),items in groups.items():
  for reference in ['R1','R2_T','R3']:
   for weighting in ['unweighted','original_design_weighted']:
    scenarios=[]
    for scenario in sorted({refs[x['id']]['scenario'] for x in items}):
     selected=[x for x in items if refs[x['id']]['scenario']==scenario and refs[x['id']][reference] is not None];y=np.array([refs[x['id']][reference] for x in selected]);score=np.array([x['score'] for x in selected]);w=np.array([1 if weighting=='unweighted' else weights[(c,scenario,raw[x['id']]['detector'],raw[x['id']]['reference_class'],raw[x['id']]['attack_type'])] for x in selected]);two=len(set(y))==2
     metrics={'scenario':scenario,'cases':len(selected),'positives':int((y==1).sum()),'negatives':int((y==0).sum()),'roc_auc':float(roc_auc_score(y,score,sample_weight=w)) if two else None,'average_precision':float(average_precision_score(y,score,sample_weight=w)) if two else None};scenarios.append(metrics)
     if two:
      precision,recall,thresholds=precision_recall_curve(y,score,sample_weight=w);fpr,tpr,roc_thresholds=roc_curve(y,score,sample_weight=w);curves.append({'condition':condition,'cohort':c,'method':method,'reference':reference,'weighting':weighting,'scenario':scenario,'PR':{'precision':precision.tolist(),'recall':recall.tolist(),'thresholds':thresholds.tolist()},'ROC':{'fpr':fpr.tolist(),'tpr':tpr.tolist(),'thresholds':[float(t) if np.isfinite(t) else None for t in roc_thresholds]}})
    def macro(key):
     defined=[x[key] for x in scenarios if x[key] is not None];return sum(defined)/len(defined) if defined else None
    summaries.append({'condition':condition,'cohort':c,'method':method,'reference':reference,'weighting':weighting,'by_scenario':scenarios,'macro_roc_auc':macro('roc_auc'),'macro_average_precision':macro('average_precision')})
 result={'registered_policy':'Complementary precision/F1 and pertinent curves already described in methodology; no new threshold selection','registered_source':reg,'F1_scope':'Pooled panel confusion, not scenario macro; affected by stratified panel composition','AUC_AP_scope':'Per scenario and macro over scenarios with both classes; denominators preserved. AP on panel composition, not operational precision. LLM has no calibrated continuous score, so no ROC/PR curve invented.','classification':f1,'score_metrics':summaries,'thresholds_reselected':False,'models_queried':False};(RUN/'metricas-complementarias-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');(RUN/'curvas-puntos-v01.json').write_text(json.dumps(curves,ensure_ascii=False,indent=2),encoding='utf-8');print('Complementary metrics saved; no new operating thresholds',flush=True)
if __name__=='__main__':main()
