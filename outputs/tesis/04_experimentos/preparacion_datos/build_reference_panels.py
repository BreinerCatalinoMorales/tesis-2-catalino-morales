import os
from pathlib import Path
from collections import defaultdict,Counter
import json,csv,hashlib,zipfile
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve()
SCENARIOS=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']
SEED=20261020
PRIORITY=['webshell_cmd','crack_passwords','online_cracking','escalated_sudo_command','attacker_change_user','service_scan','dnsteal','wpscan','dirb']
def attack_type(labels):
 for label in PRIORITY:
  if label in labels:return label
 return 'other_annotated_attack'
class Pool:
 def __init__(self):self.top={};self.seen=set();self.worst_rank=None
 def add(self,row):
  group=row['event_group_id'];self.seen.add(group)
  rank=hashlib.sha256(f'{SEED}|{group}'.encode()).hexdigest()
  if group in self.top:
   if row['id']<self.top[group][1]['id']:self.top[group]=(rank,row)
  elif len(self.top)<100:
   self.top[group]=(rank,row)
   if len(self.top)==100:self.worst_rank=max(v[0] for v in self.top.values())
  else:
   if rank>=self.worst_rank:return
   worst=max(self.top,key=lambda k:self.top[k][0])
   if rank<self.top[worst][0]:
    del self.top[worst];self.top[group]=(rank,row);self.worst_rank=max(v[0] for v in self.top.values())
 def rows(self):return [row for _,row in sorted(self.top.values(),key=lambda p:p[0])]
def spread(pools,total):
 quotas={k:0 for k in pools}
 while sum(quotas.values())<total:
  changed=False
  for k in sorted(pools):
   if quotas[k]<len(pools[k].top) and sum(quotas.values())<total:quotas[k]+=1;changed=True
  if not changed:break
 return quotas
def make_host(scenario):
 pools=defaultdict(Pool)
 with (OUT/f'{scenario}-referencia-host.csv').open(encoding='utf-8',newline='') as f:
  for row in csv.DictReader(f):
   cls=row['reference_class'];typ=attack_type(json.loads(row['attack_labels'])) if cls=='attack' else 'negative';row['attack_type']=typ;pools[(row['detector'],cls,typ)].add(row)
 available={d:len(pools[(d,'benign_proxy','negative')].seen) for d in ['wazuh','aminer']};targets={d:0 for d in available}
 while sum(targets.values())<100:
  changed=False
  for d in sorted(targets):
   positive=sum(len(p.seen) for k,p in pools.items() if k[0]==d and k[1]=='attack')
   if targets[d]<min(available[d],positive) and sum(targets.values())<100:targets[d]+=1;changed=True
  if not changed:break
 selected=[];strata=[]
 for detector,number in targets.items():
  neg=pools[(detector,'benign_proxy','negative')]
  selected.extend(neg.rows()[:number]);strata.append({'detector':detector,'class':'benign_proxy','type':'negative','N_groups':len(neg.seen),'n_groups':number})
  pp={k:p for k,p in pools.items() if k[0]==detector and k[1]=='attack'};qq=spread(pp,number)
  for k,n in qq.items():
   selected.extend(pp[k].rows()[:n]);strata.append({'detector':detector,'class':'attack','type':k[2],'N_groups':len(pp[k].seen),'n_groups':n})
 return selected,{'cohort':'HOST-R1','scenario':scenario,'target_per_class':100,'detector_pairing':targets,'strata':strata}
def make_network(scenario):
 pools=defaultdict(Pool)
 with (OUT/f'{scenario}-referencia-red-calificada.jsonl').open(encoding='utf-8') as f:
  for line in f:
   a=json.loads(line);cls=a['reference_class'];labs={x['label'] for x in a['join']['matched_flows']};typ=attack_type(labs) if cls=='attack' else 'negative'
   row={'id':a['id'],'scenario':scenario,'raw_file':a['raw_alert_file'],'raw_line':a['raw_alert_line'],'detector':'suricata','reference_class':cls,'event_group_id':a['network_event_id'],'attack_type':typ,'reference_kind':'explicit_nds_flow'};pools[(cls,typ)].add(row)
 with (OUT/f'{scenario}-positivos-dns.csv').open(encoding='utf-8',newline='') as f:
  for a in csv.DictReader(f):
   a['detector']='suricata';a['attack_type']='dnsteal';a['reference_kind']='marked_dns_source';pools[('attack','dnsteal')].add(a)
 selected=pools[('benign','negative')].rows()[:100];strata=[{'class':'benign','type':'negative','N_groups':len(pools[('benign','negative')].seen),'n_groups':len(selected)}]
 pp={k:p for k,p in pools.items() if k[0]=='attack'};qq=spread(pp,100)
 for k,n in qq.items():selected.extend(pp[k].rows()[:n]);strata.append({'class':'attack','type':k[1],'N_groups':len(pp[k].seen),'n_groups':n})
 return selected,{'cohort':'NET-TRACE','scenario':scenario,'strata':strata,'negative_only_scenario':not bool(pp)}
def view(raw,detector):
 if detector=='aminer':
  logs=raw['LogData'].get('RawLogData',[]);text='\n'.join(logs);component=raw['AnalysisComponent'];return {'detector':detector,'description':component['AnalysisComponentName'],'level':None,'groups':[],'log':text[:6000],'log_truncated':len(text)>6000,'structured':{'analysis_component_type':component.get('AnalysisComponentType'),'message':component.get('Message')}}
 return {'detector':detector,'description':raw['rule']['description'],'level':raw['rule'].get('level'),'groups':raw['rule'].get('groups',[]),'log':raw.get('full_log','')[:6000],'log_truncated':len(raw.get('full_log',''))>6000,'structured':raw.get('data',{})}
if __name__=='__main__':
 manifest={'version':'0.1','seed':SEED,'state':'reference_panels_frozen_before_model_training; input normalization pending','partition':{'development':['fox','santos'],'validation':['harrison','russellmitchell'],'final_test':['shaw','wardbeck','wheeler','wilson']},'reference_populations_separate':True,'sampling_unit':'source-event group with hash-seeded priority; minimum-ID alert represents selected group','host_sampling':'Up to 100 per class/scenario, equal class counts within detector; positive types round-robin with finite support','network_sampling':'Up to 100 negatives and 100 positives/scenario; all scarce positive groups; shaw negative-only, no fabricated recall','input_policy':'Observable raw view only; reference, source line numbers and scenario outside input. Timestamp/IP/domain normalization is a later preprocessing step, before model evaluation.','strata':[],'files':[]}
 selected=defaultdict(dict)
 for scenario in SCENARIOS:
  for cohort,fn in [('HOST-R1',make_host),('NET-TRACE',make_network)]:
   rows,summary=fn(scenario);manifest['strata'].append(summary)
   for row in rows:
    row['cohort']=cohort;row['raw_line']=int(row['raw_line']);selected[row['raw_file']][row['raw_line']]=row
   print('SELECTED',scenario,cohort,Counter(r['reference_class'] for r in rows),flush=True)
 counts=Counter();ids=set();final=OUT/'paneles-referencia-v01.jsonl'
 with zipfile.ZipFile(BASE/'ait_ads-verified.zip') as z,final.open('w',encoding='utf-8') as out:
  for member,wanted in sorted(selected.items()):
   for lineno,line in enumerate(z.open(member),1):
    if lineno not in wanted:continue
    row=wanted[lineno];key=(row['cohort'],row['scenario'],row['id']);assert key not in ids;ids.add(key);raw=json.loads(line)
    expected=hashlib.sha256(line).hexdigest()[:20] if row['detector']=='suricata' else hashlib.sha256((member+':'+str(lineno)).encode()+line).hexdigest()[:24]
    assert row['id']==expected
    item={'id':row['id'],'cohort':row['cohort'],'scenario':row['scenario'],'reference':row,'input_stage':'observable_raw_view_normalization_pending','input':view(raw,row['detector'])};out.write(json.dumps(item,ensure_ascii=False)+'\n');counts[row['cohort']+'|'+row['reference_class']]+=1
 for block in manifest['strata']:
  for st in block['strata']:
   N=st['N_groups'];n=st['n_groups'];st['inclusion_probability']=n/N if N else None;st['design_weight']=N/n if n else None
 manifest['counts']=dict(counts);manifest['total_cases']=sum(counts.values());manifest['files'].append({'name':final.name,'sha256':hashlib.sha256(final.read_bytes()).hexdigest()})
 (OUT/'manifiesto-paneles-v01.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8');print('FROZEN',manifest['total_cases'],dict(counts),flush=True)
