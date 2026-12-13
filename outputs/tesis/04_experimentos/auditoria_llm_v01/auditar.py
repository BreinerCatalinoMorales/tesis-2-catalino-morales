from pathlib import Path
import sqlite3,json,collections,hashlib
root=Path.cwd(); out=root/'outputs/tesis/04_experimentos/auditoria_llm_v01'
p=root/'outputs/tesis/04_experimentos/prueba_reservada/ejecucion-v01/respuestas-llm.jsonl'
reserved=[json.loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
index={(r['cohort']+':'+r['id']):r for r in reserved if r['condition']=='isolated'}
c=sqlite3.connect((root/'work/soc-local/console.sqlite').as_uri()+'?mode=ro',uri=True); c.row_factory=sqlite3.Row
comparisons=[]
for row in c.execute("select * from jobs where status='completed' order by rowid"):
 r=dict(row); response=json.loads(r['response']); q=response.get('results',{}).get('llm',{}).get('record'); old=index.get(r['alert_id'])
 if not q or not old:continue
 comparisons.append({'alert_id':r['alert_id'],'execution_id':r['execution_id'],'event_id':r['event_id'],'same_input':q.get('input_sha256')==old.get('input_sha256'),'same_request':q.get('request_sha256')==old.get('request_sha256'),'reserved_request_sha256':old.get('request_sha256'),'live_request_sha256':q.get('request_sha256'),'reserved_raw':old.get('raw_decision'),'live_raw':q.get('raw_decision'),'reserved_effective':old.get('effective_decision'),'live_effective':q.get('effective_decision'),'reserved_errors':old.get('errors',[]),'live_errors':q.get('errors',[]),'reserved_missing':old.get('parsed',{}).get('missing_context',[]),'live_missing':q.get('parsed',{}).get('missing_context',[]),'same_generated_text':old.get('response',{}).get('message',{}).get('content')==q.get('response',{}).get('message',{}).get('content'),'reserved_cached_tokens':old.get('response',{}).get('prompt_eval_cached_count'),'live_cached_tokens':q.get('response',{}).get('prompt_eval_cached_count')})
stats={}
for cohort in ['HOST-R1','NET-TRACE']:
 rows=[r for r in reserved if r['condition']=='isolated' and r['cohort']==cohort]
 stats[cohort]={'n':len(rows),'raw':dict(collections.Counter(r.get('raw_decision') for r in rows)),'effective':dict(collections.Counter(r['effective_decision'] for r in rows)),'guard_to_review':sum(r.get('raw_decision') in ['investigar','descartar'] and r['effective_decision']=='requiere_revision' for r in rows),'errors':dict(collections.Counter(e for r in rows for e in r.get('errors',[]))),'missing_context':dict(collections.Counter(e for r in rows for e in r.get('parsed',{}).get('missing_context',[])))}
report={'scope':'Read-only audit. Live examples are a convenience sample, not an independent performance estimate.','reserved_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'reserved_isolated':stats,'comparisons':comparisons,'comparison_n':len(comparisons),'same_request_n':sum(r['same_request'] for r in comparisons),'different_effective_n':sum(r['reserved_effective']!=r['live_effective'] for r in comparisons),'same_request_different_effective_n':sum(r['same_request'] and r['reserved_effective']!=r['live_effective'] for r in comparisons)}
(out/'resultados-auditoria.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(report,ensure_ascii=True,indent=2))
