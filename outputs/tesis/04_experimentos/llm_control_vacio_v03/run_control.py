"""Paired empty-history validation; no fitting, prompt selection or final test."""
from pathlib import Path
import sys,json,hashlib,datetime,time,statistics
R=Path('outputs/tesis');O=R/'04_experimentos/llm_control_vacio_v03';RUN=O/'ejecucion-v01';BASE=R/'04_experimentos/llm_contexto'
sys.path.insert(0,str(BASE.resolve()))
from context_llm_core import payload,query,api,MODEL,DIGEST,canonical,sha
from run_context_llm import evaluate,load_data
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def rows(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines()] if p.exists() else []
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def main():
 O.mkdir(exist_ok=True);RUN.mkdir(exist_ok=True);assert not (RUN/'resumen-control-v01.json').exists(),'Preserve completed run'
 runtime=api('version');assert runtime=={'version':'0.40.6'},runtime
 environment=read(O/'entorno-portable-verificado.json');assert environment['backend']=='CUDA' and environment['library']=='cuda_v12'
 live_log=Path('work/ollama-control-v03-stage.stderr.log').read_text();assert environment['evidence_line'] in live_log
 fixed=read(BASE/'plan-llm-v01.json');source=read(BASE/'ejecucion-v01/resumen-llm-v01.json');assert source['digest']==DIGEST
 old={}
 for name in ['respuestas-desarrollo.jsonl','respuestas-validacion.jsonl']:
  for x in rows(BASE/'ejecucion-v01'/name):old[(x['cohort'],x['id'])]=(x,name)
 selected=fixed['development_ids'];readlog=[];batches=[];inputs={}
 for part in ['development','validation']:
  for cohort in ['HOST-R1','NET-TRACE']:
   rr,V,y,meta,w=load_data(cohort,part,readlog);p=R/'03_datos/control_contexto_vacio'/f'{cohort}-{part}-v01.jsonl';inputs[str(p.resolve().relative_to(R.resolve()))]=digest(p);z={x['id']:x['input'] for x in rows(p)};assert set(z)=={x['id'] for x in rr}
   idx=[i for i,x in enumerate(rr) if part=='validation' or x['id'] in selected[cohort]]
   batches.append((part,cohort,[rr[i] for i in idx],[z[rr[i]['id']] for i in idx],y[idx],[meta[i] for i in idx],w[idx] if part=='validation' else w[idx]*0+1))
 files={**fixed['registered_files'],**inputs}
 for p in [O/'entorno-portable-verificado.json',O/'start-local.ps1',Path(__file__),R/'01_planificacion/enmienda-contexto-v02-control-pareado.md',BASE/'ejecucion-v01/resumen-llm-v01.json',BASE/'ejecucion-v01/respuestas-desarrollo.jsonl',BASE/'ejecucion-v01/respuestas-validacion.jsonl']:
  files[str(p.resolve().relative_to(R.resolve()))]=digest(p)
 planpath=O/'plan-control-v01.json'
 if not planpath.exists():save(planpath,{'registered_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'mode':'Same fixed contextual model, instruction, schema and parameters, zero prior history; no refit or candidate selection','registered_files':files,'model':MODEL,'digest':DIGEST,'development_ids':selected,'final_test_executed':False,'reuse':'Only identical canonical complete request hash; source response preserved, not a new independent observation or new latency measurement','expected_cases':788,'server_runtime_required':'0.40.6','server_runtime_observed':runtime,'portable_executable_sha256':digest(Path('work/tools/ollama-0.40.6/portable/ollama.exe')),'portable_package_verified':read(Path('work/tools/ollama-0.40.6/verified-download.json'))})
 plan=read(planpath)
 for p,h in plan['registered_files'].items():assert digest(R/p)==h,p
 assert any(x['name']==MODEL and x['digest']==DIGEST for x in api('tags')['models'])
 resultpath=RUN/'respuestas-control-v01.jsonl';existing={(x['cohort'],x['id'],x['phase']):x for x in rows(resultpath)};newcalls=0;reused=0;consecutive=0;metrics={};start=time.perf_counter()
 with resultpath.open('a',encoding='utf-8') as f:
  for part,cohort,rr,V,y,meta,w in batches:
   current=[]
   for row,v in zip(rr,V):
    key=(cohort,row['id'],part)
    if key in existing:x=existing[key]
    else:
     req,items,b=payload(v,'context_fixed');requesthash=sha(canonical(req));previous,name=old[(cohort,row['id'])]
     if previous['request_sha256']==requesthash:
      x=json.loads(json.dumps(previous));x['reused_from']={'file':'04_experimentos/llm_contexto/ejecucion-v01/'+name,'id':row['id'],'request_sha256':requesthash};reused+=1
     else:
      x=query(v,'context_fixed');x['cold_first_request']=newcalls==0;newcalls+=1;consecutive=consecutive+1 if 'technical_error' in x else 0
     x.update(id=row['id'],cohort=cohort,phase=part,control='masked_history');f.write(json.dumps(x,ensure_ascii=False)+'\n');f.flush()
    current.append(x);save(RUN/'progreso.json',{'phase':part,'cohort':cohort,'batch_completed':len(current),'batch_total':len(rr),'new_calls_this_process':newcalls,'reused_this_process':reused,'elapsed_seconds':time.perf_counter()-start,'updated_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'last_error':x.get('technical_error')})
    if consecutive>=3:raise RuntimeError('Three consecutive new technical errors; diagnose without silently retrying')
   metrics[part+'|'+cohort]=evaluate(current,y,meta,w)
   print('BATCH COMPLETE',part,cohort,len(current),'new',newcalls,'reused',reused,flush=True)
 allrows=rows(resultpath);new=[x for x in allrows if 'reused_from' not in x];save(RUN/'resumen-control-v01.json',{'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'model':MODEL,'digest':DIGEST,'same_context_configuration':True,'server_runtime':api('version'),'configuration_reselected':False,'models_refit':False,'final_test_executed':False,'input_files_read':readlog+list(inputs),'cases':len(allrows),'new_inference_calls':len(new),'reused_identical_requests':len(allrows)-len(new),'new_calls_median_seconds':statistics.median(x['wall_seconds'] for x in new),'stored_metric_latency_note':'Per-group warm_median_seconds includes old latency for reused responses; it is not new masked-arm elapsed compute. New-call latency reported separately.','metrics':metrics,'model_loaded':api('ps'),'plan_sha256':digest(planpath)});print('COMPLETE',len(allrows),'new',len(new),'reused',len(allrows)-len(new),flush=True)
if __name__=='__main__':main()
