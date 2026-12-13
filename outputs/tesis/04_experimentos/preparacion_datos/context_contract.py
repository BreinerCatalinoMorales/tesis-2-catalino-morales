"""Shared context representation contract; no references, labels or model calls."""
import sys,json
from pathlib import Path
sys.path.insert(0,str((Path(__file__).parent.parent/'llm_local').resolve()))
from llm_core import FORBIDDEN,schema,canonical,validate,BASE
ALLOWED={'alert','prior_alerts','domain_shapes','window_seconds','max_prior_alerts','context_count'}
PROMPT=BASE+''' The supplied data contains one focal alert and a bounded chronological history from the same collecting host. Classify the focal alert, not the entire history. Prior activity may support or weaken a suspicion but does not prove authorization. An absent or empty history is not evidence of benignity. Routine-looking login or privilege events can occur during attacks. If the focal relationship remains unclear, use requiere_revision. Cite an exact supplied field value and do not invent connections or missing events.'''
LIMIT=8192
def fields(view):
 if set(view)!=ALLOWED:raise ValueError('Unexpected context input keys')
 out=[]
 def walk(v,path):
  if isinstance(v,dict) and v:
   for k in sorted(v):
    if k in FORBIDDEN:raise ValueError('Reference key in context input')
    walk(v[k],path+'/'+k.replace('~','~0').replace('/','~1'))
  elif isinstance(v,list) and v:
   for i,x in enumerate(v):walk(x,path+'/'+str(i))
  else:out.append({'field_id':f'F{len(out)+1:03d}','path':path,'value':v,'text':v if isinstance(v,str) else canonical(v)})
 walk(view,'');return out
def budget(view):
 items=fields(view);user=canonical([{'field_id':f['field_id'],'path':f['path'],'value':f['value']} for f in items])
 return len((PROMPT+user+canonical(schema(items))).encode('utf-8'))+512+256
