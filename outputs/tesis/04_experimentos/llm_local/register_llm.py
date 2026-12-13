"""Register bounded development selection and subsequent validation before queries."""
from pathlib import Path
from collections import defaultdict
import json,hashlib,datetime,sys
from llm_core import MODEL,DIGEST,PROMPTS,api,sha,canonical,payload

ROOT=Path('outputs/tesis');OUT=ROOT/'04_experimentos/llm_local';DATA=ROOT/'03_datos/entradas_comunes'
def main():
 target=OUT/'plan-llm-v01.json';assert not target.exists(),'Preserve registration'
 tags=api('tags');assert any(x['name']==MODEL and x['digest']==DIGEST for x in tags['models'])
 show=api('show',{'model':MODEL});version=api('version')
 selection={};hashes={};budgets=[]
 for cohort in ['HOST-R1','NET-TRACE']:
  path=DATA/f'{cohort}-development-v01.jsonl';hashes[path.name]=hashlib.sha256(path.read_bytes()).hexdigest();rows=[json.loads(s) for s in path.read_text(encoding='utf-8').splitlines()]
  # Scenario metadata only routes sampling; labels are not used to choose IDs.
  index={x['id']:x for x in map(json.loads,(DATA/'indice-evaluador-v01.jsonl').read_text(encoding='utf-8').splitlines()) if x['cohort']==cohort and x['partition']=='development'}
  chosen=[]
  for scenario in ['fox','santos']:
   buckets=defaultdict(list)
   for row in rows:
    if index[row['id']]['scenario']==scenario:buckets[(row['input']['detector'],row['input']['description'])].append(row)
   for key in buckets:buckets[key].sort(key=lambda r:sha('20261020|'+r['id']))
   order=sorted(buckets,key=lambda k:sha('20261020|'+canonical(k)));local=[]
   while len(local)<16 and any(buckets.values()):
    for key in order:
     if buckets[key] and len(local)<16:local.append(buckets[key].pop(0))
   chosen+=local
  selection[cohort]=[r['id'] for r in chosen]
  for row in chosen:
   for prompt in PROMPTS:budgets.append(payload(row['input'],prompt)[2])
 plan={'registered_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'model':MODEL,'digest':DIGEST,'server_version':version,'model_show':show,'num_ctx':8192,'num_predict':256,'temperature':0,'seed':20261020,'prompts':PROMPTS,'prompt_source_sha256':hashlib.sha256((OUT/'llm_core.py').read_bytes()).hexdigest(),'development_ids':selection,'development_sampling':'16/scenario/cohort, round robin detector+description buckets, hash priority 20261020; reference labels not used for selection. Diversity sample, not probability-representative population.','development_candidates':2,'selection':'Per cohort on development diversity sample: require macro recall of effective conservative flow >=.95; maximize macro correct discard, tie fewer unsupported/schema/technical outputs, lower review frequency, lower warm median latency, prompt name. If none feasible record failure and freeze lowest-miss candidate, explicitly not satisfying target. No population weighting on diversity subset.','validation':'Evaluate selected prompt once on every isolated validation case (400 HOST-R1, 324 NET-TRACE); report original design-weighted and unweighted rates. No prompt changes or selection on these validation outcomes.','repeat_check':'First 4 development IDs per cohort, selected prompt, same settings; report changes, not independent samples.','evidence_guard':'Require exact excerpt from cited supplied field. Invalid schema, absent/unsupported quote or incomplete/technical response maps to review. Raw/effective decisions both retained. Literal support is not semantic correctness.','final_test_executed':False,'cloud_inference':False,'endpoint':'127.0.0.1:11435','context_byte_budget_max_development':max(budgets),'input_hashes':hashes}
 target.write_text(json.dumps(plan,ensure_ascii=False,indent=2),encoding='utf-8');print('REGISTERED',plan['registered_utc'],'development cases',sum(map(len,selection.values())),'max byte budget',max(budgets))
if __name__=='__main__':main()
