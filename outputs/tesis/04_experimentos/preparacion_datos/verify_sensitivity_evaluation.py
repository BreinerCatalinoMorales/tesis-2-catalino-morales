from pathlib import Path
import json,math,hashlib
R=Path('outputs/tesis');O=R/'03_datos/sensibilidades'
s=json.loads((O/'evaluacion-validacion-v01.json').read_text());refs={x['id']:x for x in map(json.loads,(O/'referencias-sensibilidad-v01.jsonl').read_text().splitlines())};checks=0
def ck(v,msg):
 global checks
 assert v,msg;checks+=1
for path,h in s['input_files_sha256'].items():ck(hashlib.sha256((R/path).read_bytes()).hexdigest()==h,'Source fingerprint '+path)
ck(hashlib.sha256(Path('outputs/tesis/04_experimentos/preparacion_datos/evaluate_sensitivity_validation.py').read_bytes()).hexdigest()==s['evaluation_source_sha256'],'Evaluation source fingerprint')
ck(not s['models_refit'] and not s['thresholds_or_prompts_reselected'] and not s['final_test_performance_queried'],'Frozen validation only')
ck(len(s['entries'])==90,'Two cohorts, three conditions, five methods, three references')
ck(len({(x['cohort'],x['condition'],x['method'],x['reference']) for x in s['entries']})==90,'No duplicate result')
for x in s['entries']:
 rr=[v for v in refs.values() if v['partition']=='validation' and v['cohort']==x['cohort'] and v[x['reference']] is not None];matrix=x['confusion_panel'];ck(sum(matrix.values())==len(rr)==x['covered_cases'],'Coverage denominator');ck(matrix['TP']+matrix['FN']==sum(v[x['reference']]==1 for v in rr),'Positive denominator');ck(matrix['TN']+matrix['FP']==sum(v[x['reference']]==0 for v in rr),'Negative denominator');ck(matrix['FN']==x['unweighted']['false_negatives_panel'],'FN count');ck(matrix['FN']+matrix['TN']==x['unweighted']['discarded_panel'],'Discard count')
 for weighted in ['unweighted','original_design_weighted']:
  u=x[weighted]
  for metric,field in [('recall','macro_recall'),('correct_discard','macro_correct_discard')]:
   defined=[v[metric] for v in u['by_scenario'] if v[metric] is not None];ck(math.isclose(sum(defined)/len(defined),u[field],abs_tol=1e-12),'Macro over defined scenarios')
 for v in rr:
  if x['reference']=='R2_T':ck(v['R1']==v['R2_T'],'R1 unchanged in R2-T intersection')
ck(all(x['reference']!='R3' or x['covered_cases']==x['original_cases'] for x in s['entries']),'Full R3 coverage')
report={'status':'passed','checks_passed':checks,'entries':90,'final_test_performance_queried':False,'R1_R2_intersection_labels_equal':True}
(O/'verificacion-evaluacion-validacion-v01.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report))
