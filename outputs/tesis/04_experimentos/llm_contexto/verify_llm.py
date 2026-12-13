from pathlib import Path
import json,hashlib,datetime,sys
from context_llm_core import fields,payload,validate,sha,canonical,DIGEST
from run_context_llm import evaluate,load_data
R=Path('outputs/tesis');O=R/'04_experimentos/llm_contexto';RUN=O/'ejecucion-v01'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines()]
def main():
 checks=0
 def check(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 plan=read(O/'plan-llm-v01.json');s=read(RUN/'resumen-llm-v01.json');fixed=RUN/'configuracion-fijada-v01.json';f=read(fixed)
 for path,h in plan['registered_files'].items():check(hashlib.sha256((R/path).read_bytes()).hexdigest()==h,'Registered artifact '+path)
 check(hashlib.sha256(fixed.read_bytes()).hexdigest()==s['selected_configuration_sha256'],'Prompt freeze unchanged')
 check(any(m['digest']==DIGEST and m['context_length']==8192 for m in s['model_loaded']['models']),'Runtime digest and context')
 check(not s['final_test_executed'] and all('final_test' not in p for p in s['input_files_read']),'Reserved test unexecuted')
 source={}
 for cohort in ['HOST-R1','NET-TRACE']:
  for part in ['development','validation']:
   for x in rows(R/'03_datos/entradas_contexto_presupuesto'/f'{cohort}-{part}-v01.jsonl'):source[(cohort,x['id'])]=x['input']
 saved=[]
 for filename in ['respuestas-desarrollo.jsonl','respuestas-repeticion.jsonl','respuestas-validacion.jsonl']:
  saved+=rows(RUN/filename)
 check(len(saved)==s['total_saved_calls']==796,'All expected calls retained')
 for x in saved:
  v=source[(x['cohort'],x['id'])];req,items,b=payload(v,x['prompt']);check(sha(canonical(v))==x['input_sha256'],'Input reproduced');check(sha(canonical(req))==x['request_sha256'],'Request reproduced');check(b<=8192,'Input budget')
  if 'parsed' in x:
   actual=validate(x['parsed'],items,x['response'].get('done_reason','unknown'));check(all(x[k]==z for k,z in actual.items()),'Guard reproduced')
  else:
   check(x['effective_decision']=='requiere_revision' and not x['schema_valid'] and 'technical_error' in x,'Failed attempts retained as review')
   if 'response' in x:
    try:json.loads(x['response']['message']['content']);raise AssertionError('Valid JSON unexpectedly not parsed')
    except json.JSONDecodeError:check(True,'Original parse failure reproduced')
  if x['phase']=='validation' and 'response' in x:check(datetime.datetime.fromisoformat(x['response']['created_at'].replace('Z','+00:00'))>=datetime.datetime.fromisoformat(f['fixed_utc']),'Validation response after freeze')
 val=[x for x in saved if x['phase']=='validation'];check(len(val)==len({(x['cohort'],x['id']) for x in val})==724,'724 unique validation cases')
 for cohort in ['HOST-R1','NET-TRACE']:
  cases,V,y,meta,w=load_data(cohort,'validation',[]);byid={x['id']:x for x in val if x['cohort']==cohort};check(set(byid)=={x['id'] for x in cases},'Identical common validation IDs');m=evaluate([byid[x['id']] for x in cases],y,meta,w);check(all(s['validation'][cohort][k]==v for k,v in m.items()),'Metrics reproduced')
 result={'status':'passed','checks_passed':checks,'saved_calls':len(saved),'validation_cases':len(val),'final_test_executed':False,'literal_support_is_not_semantic_correctness':True}
 (RUN/'verificacion-completa-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
