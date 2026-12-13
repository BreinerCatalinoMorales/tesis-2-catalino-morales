"""Independent sorted-source audit and full reproduction of context inputs."""
from pathlib import Path
from collections import defaultdict,Counter
from bisect import bisect_left
import json,hashlib,zipfile,copy,sys
from build_context_inputs import temporal,input_view,norm_window
from prepare_common_inputs import canonical
from context_contract import budget,fields,LIMIT
R=Path('outputs/tesis');FULL=R/'03_datos/entradas_contexto';CAPPED=R/'03_datos/entradas_contexto_presupuesto'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def lines(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines()]
def main():
 checks=0
 def check(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 fullmeta=lines(FULL/'procedencia-contexto-v01.jsonl');capmeta={r['id']:r for r in lines(CAPPED/'procedencia-contexto-v01.jsonl')}
 expected={};focal={};raw={};sourceindex=defaultdict(list);wanted=set()
 for r in fullmeta:
  wanted.add((r['anchor_member'],r['anchor_line']));wanted.update((x['member'],x['line']) for x in r['context'])
 groups={(r['scenario'],r['host']) for r in fullmeta}
 with zipfile.ZipFile('work/ait-audit/ait_ads-verified.zip') as z:
  for name in z.namelist():
   scenario=name.rsplit('_',1)[0]
   for n,line in enumerate(z.open(name),1):
    obj=json.loads(line);t=temporal(obj)
    if t and (scenario,t[0]) in groups:sourceindex[(scenario,t[0])].append((t[1],name,n))
    if (name,n) in wanted:
     check(t is not None,'Required record has host/clock');raw[(name,n)]={'view':input_view(obj),'time':t[1],'host':t[0],'sha256':hashlib.sha256(line).hexdigest()}
   print('SOURCE VERIFIED',name,flush=True)
 for rows in sourceindex.values():rows.sort()
 actual={};counts=Counter();maxbudget=0
 for directory in [FULL,CAPPED]:
  report=read(directory/'resumen-contexto-v01.json')
  for name,h in report['files_sha256'].items():check(sha(directory/name)==h,'Frozen file hash '+name)
  for p in directory.glob('*-v01.jsonl'):
   if p.name.startswith('procedencia'):continue
   for row in lines(p):
    check((directory.name,row['id']) not in actual,'Unique input ID');actual[(directory.name,row['id'])]=row['input']
 for r in fullmeta:
  loc=(r['anchor_member'],r['anchor_line']);a=raw[loc];idx=sourceindex[(r['scenario'],r['host'])];lo=bisect_left(idx,(r['anchor_time']-60,''));hi=bisect_left(idx,(r['anchor_time'],''));allprior=idx[lo:hi];selected=allprior[-20:]
  expected_locs=[(t,n,l) for t,n,l in selected];got=[(x['time'],x['member'],x['line']) for x in r['context']]
  check(expected_locs==got,'Independent 20 most recent selection '+r['id']);check(len(allprior)==r['eligible_prior_alerts'],'Eligible count '+r['id'])
  check(a['host']==r['host'] and a['time']==r['anchor_time'],'Anchor source reproduction')
  prior=[]
  for x in r['context']:
   item=raw[(x['member'],x['line'])];delta=round(a['time']-item['time'],6)
   check(item['sha256']==x['sha256'] and item['host']==a['host'],'Source hash/host');check(0<delta<=60 and delta==x['seconds_before'],'No equal/future/out-of-window record');prior.append((delta,item['view']))
  rebuilt=norm_window(a['view'],prior);check(canonical(rebuilt)==canonical(actual[(FULL.name,r['id'])]),'Full view reproduction')
  # Find maximal suffix of full history fitting the fixed representation budget.
  chosen=None;removed=None
  for drop in range(len(prior)+1):
   candidate=norm_window(a['view'],prior[drop:])
   if budget(candidate)<=LIMIT:chosen=candidate;removed=drop;break
  check(chosen is not None,'Focal alert fits intact');cm=capmeta[r['id']]
  check(cm['context']==r['context'][removed:],'Budget removes oldest records only');check(cm['budget_removed_oldest']==removed,'Removed count')
  check(canonical(chosen)==canonical(actual[(CAPPED.name,r['id'])]),'Budgeted view reproduction');check(hashlib.sha256(canonical(chosen).encode()).hexdigest()==cm['input_sha256'],'Normalized input hash')
  maxbudget=max(maxbudget,budget(chosen));counts[str(chosen['context_count'])]+=1
  check(chosen['alert']==norm_window(a['view'],[])['alert'],'Focal alert retained intact')
  check(chosen['context_count']==len(cm['context'])<=20,'Context count')
  fields(chosen)
 # Meaningful regressions: joint aliases preserve shared and distinct entities.
 v={'detector':'wazuh','description':'Test','level':3,'groups':[],'log':'Accepted password for alice from 10.0.0.1','log_truncated':False,'structured':{}}
 older={**v,'log':'Accepted password for bob from 10.0.0.2'};same={**v,'log':'Accepted password for alice from 10.0.0.1'}
 n=norm_window(v,[(2,older),(1,same)])
 check('<IP_PRIVATE_1>' in n['prior_alerts'][1]['alert']['log'],'Shared IP alias preserved');check('<IP_PRIVATE_2>' in n['prior_alerts'][0]['alert']['log'],'Different IP alias separated')
 bad=copy.deepcopy(n);bad['alert']['structured']['reference_class']='attack'
 try:fields(bad);raise AssertionError('Reference accepted')
 except ValueError:check(True,'Reference fields rejected')
 check(len(fullmeta)==len(capmeta)==2696,'No cases discarded');check(sum(counts.values())==2696,'Full case support')
 result={'status':'passed','checks_passed':checks,'cases':2696,'all_source_records_indexed':sum(map(len,sourceindex.values())),'selection_independently_verified':True,'source_hashes_host_time_and_normalization_reproduced':True,'budgeted_context_count_distribution':dict(sorted(counts.items(),key=lambda x:int(x[0]))),'maximum_conservative_budget':maxbudget,'focal_alerts_truncated':0,'models_executed':False,'final_test_executed':False,'limits':['Recorded dataset time is not verified online arrival','Exact collecting-host identity does not resolve multihomed aliases','Budget cap reduces context; missing history is not benignity evidence']}
 (CAPPED/'verificacion-contexto-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
