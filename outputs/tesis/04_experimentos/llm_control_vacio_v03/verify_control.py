from pathlib import Path
import sys,json,hashlib,datetime
R=Path('outputs/tesis');O=R/'04_experimentos/llm_control_vacio_v03';RUN=O/'ejecucion-v01';BASE=R/'04_experimentos/llm_contexto';sys.path.insert(0,str(BASE.resolve()))
from context_llm_core import payload,validate,sha,canonical,DIGEST
from run_context_llm import evaluate,load_data
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines()]
def main():
 checks=0
 def ck(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 plan=read(O/'plan-control-v01.json');s=read(RUN/'resumen-control-v01.json');saved=rows(RUN/'respuestas-control-v01.jsonl');ck(s['server_runtime']=={'version':'0.40.6'},'Same runtime version');ck(not s['models_refit'] and not s['configuration_reselected'] and not s['final_test_executed'],'No fitting/selection/final test');ck(len(saved)==len({(x['phase'],x['cohort'],x['id']) for x in saved})==788,'Unique logical evaluations')
 for p,h in plan['registered_files'].items():ck(hashlib.sha256((R/p).read_bytes()).hexdigest()==h,'Pinned source/input '+p)
 ck(any(m['digest']==DIGEST and m['context_length']==8192 for m in s['model_loaded']['models']),'Runtime model/context')
 ck(hashlib.sha256(Path('work/tools/ollama-0.40.6/portable/ollama.exe').read_bytes()).hexdigest()==plan['portable_executable_sha256'],'Pinned executable')
 environment=read(O/'entorno-portable-verificado.json');ck(environment['backend']=='CUDA' and environment['library']=='cuda_v12','Registered backend matches contextual source')
 log=Path('work/ollama-control-v03-stage.stderr.log').read_text();ck(environment['evidence_line'] in log,'Discovery evidence preserved');ck(any('loaded CUDA backend' in x and 'cuda_v12' in x for x in log.splitlines()),'Actual loaded CUDA v12 library');ck('offloaded 37/37 layers to GPU' in log,'Actual model offload')
 originals={}
 for name in ['respuestas-desarrollo.jsonl','respuestas-validacion.jsonl']:
  for x in rows(BASE/'ejecucion-v01'/name):originals[(x['cohort'],x['id'])]=x
 for part in ['development','validation']:
  for cohort in ['HOST-R1','NET-TRACE']:
   rr,V,y,meta,w=load_data(cohort,part,[]);z={x['id']:x['input'] for x in rows(R/'03_datos/control_contexto_vacio'/f'{cohort}-{part}-v01.jsonl')};selected=set(plan['development_ids'][cohort]);idx=[i for i,x in enumerate(rr) if part=='validation' or x['id'] in selected];actual=[x for x in saved if x['phase']==part and x['cohort']==cohort];byid={x['id']:x for x in actual};ck(set(byid)=={rr[i]['id'] for i in idx},'Expected IDs')
   for i in idx:
    ident=rr[i]['id'];x=byid[ident];req,items,b=payload(z[ident],'context_fixed');ck(sha(canonical(req))==x['request_sha256'] and sha(canonical(z[ident]))==x['input_sha256'],'Full request/input reproduction');ck(b<=8192,'Common budget')
    if 'reused_from' in x:
     old=originals[(cohort,ident)];ck(x['request_sha256']==old['request_sha256'] and x['response']==old['response'] and x['effective_decision']==old['effective_decision'],'Reuse identical request and exact original response')
    else:ck(datetime.datetime.fromisoformat(x['response']['created_at'].replace('Z','+00:00'))>=datetime.datetime.fromisoformat(plan['registered_utc']),'New response after registration')
    if 'parsed' in x:
     v=validate(x['parsed'],items,x['response'].get('done_reason','unknown'));ck(all(x[k]==val for k,val in v.items()),'Evidence control reproduced')
    else:ck('technical_error' in x and x['effective_decision']=='requiere_revision','Failed attempt retained')
   weights=w[idx] if part=='validation' else w[idx]*0+1;m=evaluate([byid[rr[i]['id']] for i in idx],y[idx],[meta[i] for i in idx],weights);ck(m==s['metrics'][part+'|'+cohort],'Metrics reproduced')
 ck(s['new_inference_calls']==sum('reused_from' not in x for x in saved),'New-call count');ck(s['reused_identical_requests']==sum('reused_from' in x for x in saved),'Reuse count')
 result={'status':'passed','checks_passed':checks,'logical_evaluations':len(saved),'runtime':'0.40.6','final_test_executed':False,'reuse_does_not_add_independent_observations':True};(RUN/'verificacion-completa-v01.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
