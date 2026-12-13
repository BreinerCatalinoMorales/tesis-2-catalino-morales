"""Citation guard regressions; completed-run checks added when results exist."""
from pathlib import Path
import json,hashlib,sys,datetime
from llm_core import fields,payload,validate,PROMPTS,sha,canonical
ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/llm_local';RUN=OUT/'ejecucion-v01'
def main():
 checks=[]
 def check(name,v):
  if not v:raise AssertionError(name)
  checks.append(name)
 view={'detector':'wazuh','description':'test','level':3,'groups':[],'log':'Accepted password for root from <IP_PRIVATE_1>','log_truncated':False,'structured':{}}
 fs=fields(view);log=next(f for f in fs if f['path']=='/log');fid=log['field_id']
 obj={'decision':'investigar','evidence':[{'field_id':fid,'quote':'Accepted password'}],'missing_context':['authorization']}
 check('Exact excerpt accepted',validate(obj,fs)['effective_decision']=='investigar')
 forged={**obj,'evidence':[{'field_id':fid,'quote':'authorized administrator'}]}
 check('Fabricated excerpt remitted to review',validate(forged,fs)['effective_decision']=='requiere_revision' and not validate(forged,fs)['citations_valid'])
 check('Uncited discard remitted to review',validate({**obj,'decision':'descartar','evidence':[]},fs)['effective_decision']=='requiere_revision')
 check('Review with no citations retained',validate({**obj,'decision':'requiere_revision','evidence':[]},fs)['citations_valid'])
 check('Truncated generation never accepted',validate(obj,fs,'length')['effective_decision']=='requiere_revision')
 check('Unexpected response fields rejected',not validate({**obj,'external_reputation':'benign'},fs)['schema_valid'])
 check('Mistyped evidence rejected',not validate({**obj,'evidence':'text'},fs)['schema_valid'])
 check('Unknown field ID rejected',not validate({**obj,'evidence':[{'field_id':'F999','quote':'root'}]},fs)['schema_valid'])
 for bad in [{**view,'reference_class':'attack'},{**view,'structured':{'reference_class':'attack'}}]:
  try:fields(bad);raise AssertionError('Reference accepted')
  except ValueError:check('Reference fields rejected',True)
 for prompt in PROMPTS:
  request,items,budget=payload(view,prompt)
  check(prompt+' context fits conservative budget',budget<=8192)
  check(prompt+' no caller tools or commands',not any(k in request for k in ['tools','tool_choice']))
 allcase_count=0
 for name in ['HOST-R1-development-v01.jsonl','NET-TRACE-development-v01.jsonl','HOST-R1-validation-v01.jsonl','NET-TRACE-validation-v01.jsonl']:
  for line in (ROOT/'03_datos/entradas_comunes'/name).read_text(encoding='utf-8').splitlines():
   v=json.loads(line)['input']
   for prompt in PROMPTS:payload(v,prompt)
   allcase_count+=1
 check('Every development/validation input fits both registered budgets',allcase_count==1444)
 complete=RUN/'resumen-llm-v01.json'
 if complete.exists():
  summary=json.loads(complete.read_text(encoding='utf-8'));check('Final test unexecuted',not summary['final_test_executed'] and all('final_test' not in p for p in summary['input_files_read']))
  fixed=RUN/'configuracion-fijada-v01.json';check('Selection unchanged through validation',hashlib.sha256(fixed.read_bytes()).hexdigest()==summary['selected_configuration_sha256'])
  chosen=json.loads(fixed.read_text(encoding='utf-8'));fixed_time=datetime.datetime.fromisoformat(chosen['fixed_utc'])
  check('Runtime model digest/context match registered setup',any(m['digest']==summary['digest'] and m.get('context_length')==8192 for m in summary['model_loaded']['models']))
  val=[json.loads(s) for s in (RUN/'respuestas-validacion.jsonl').read_text(encoding='utf-8').splitlines()]
  check('Validation has exactly 724 unique cohort/IDs',len(val)==len({(r['cohort'],r['id']) for r in val})==724)
  check('Every available validation response postdates prompt freeze',all(datetime.datetime.fromisoformat(r['response']['created_at'].replace('Z','+00:00'))>=fixed_time for r in val if 'response' in r))
  expected={}
  for cohort in ['HOST-R1','NET-TRACE']:
   for s in (ROOT/'03_datos/entradas_comunes'/f'{cohort}-validation-v01.jsonl').read_text(encoding='utf-8').splitlines():
    row=json.loads(s);expected[(cohort,row['id'])]=row['input']
  for r in val:
   v=expected[(r['cohort'],r['id'])];check('Input hash '+r['id'],r['input_sha256']==sha(canonical(v)))
   check('Selected prompt '+r['id'],r['prompt']==summary['selected_prompts'][r['cohort']]['prompt'])
   req,items,_=payload(v,r['prompt']);check('Request reproduction '+r['id'],r['request_sha256']==sha(canonical(req)))
   if 'parsed' in r:
    actual=validate(r['parsed'],items,r['response'].get('done_reason','unknown'))
    check('Guard reproduced '+r['id'],all(r[k]==actual[k] for k in actual))
  sys.path.insert(0,str((ROOT/'04_experimentos/modelos').resolve()));from train_validate import load_data
  from run_llm import evaluate
  for cohort in ['HOST-R1','NET-TRACE']:
   rows,X,y,meta,w=load_data(cohort,'validation',[]);byid={r['id']:r for r in val if r['cohort']==cohort};metrics=evaluate([byid[r['id']] for r in rows],y,meta,w)
   check(cohort+' metrics reproduced',all(summary['validation'][cohort][k]==v for k,v in metrics.items()))
 result={'status':'passed','completed_run_verified':complete.exists(),'checks_passed':len(checks),'development_validation_input_budget_cases':allcase_count,'regressions':checks[:15],'final_test_executed':False,'limits':['Literal citation support is not semantic correctness','No guarantee against all embedded instructions','Validation does not establish final efficacy']}
 RUN.mkdir(exist_ok=True);(RUN/('verificacion-completa-v01.json' if complete.exists() else 'verificacion-previa-v01.json')).write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
