"""Local context inference; fixed observable contract and literal evidence guard."""
from pathlib import Path
import sys,json,time
sys.path.insert(0,str((Path(__file__).parent.parent/'preparacion_datos').resolve()))
from context_contract import fields,budget,PROMPT,LIMIT
from llm_core import MODEL,DIGEST,api,schema,validate,canonical,sha
PROMPTS={'context_fixed':PROMPT}
def payload(view,prompt):
 assert prompt=='context_fixed'
 items=fields(view);b=budget(view)
 if b>LIMIT:raise ValueError('Registered common context budget exceeded')
 user=canonical([{'field_id':f['field_id'],'path':f['path'],'value':f['value']} for f in items])
 return {'model':MODEL,'messages':[{'role':'system','content':PROMPT},{'role':'user','content':user}],'format':schema(items),'stream':False,'think':False,'keep_alive':'10m','options':{'num_ctx':8192,'num_predict':256,'temperature':0,'seed':20261020}},items,b
def query(view,prompt):
 t=time.perf_counter();r={'input_sha256':sha(canonical(view)),'prompt':prompt,'schema_valid':False,'citations_valid':False,'effective_decision':'requiere_revision'}
 try:
  req,items,b=payload(view,prompt);r['request_sha256']=sha(canonical(req));r['conservative_context_budget']=b
  response=api('chat',req);r['response']=response;r['parsed']=json.loads(response['message']['content']);r.update(validate(r['parsed'],items,response.get('done_reason','unknown')));r['actual_prompt_tokens']=response.get('prompt_eval_count');r['actual_output_tokens']=response.get('eval_count')
 except Exception as exc:r['technical_error']=type(exc).__name__+': '+str(exc)
 r['wall_seconds']=time.perf_counter()-t;return r
