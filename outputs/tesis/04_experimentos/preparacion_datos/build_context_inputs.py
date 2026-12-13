"""Label-free retrospective context. No inference; never changes isolated inputs."""
from pathlib import Path
from collections import defaultdict,Counter
from bisect import bisect_right,bisect_left
import json,zipfile,hashlib,datetime,math,heapq,copy,time,sys
from prepare_common_inputs import Normalizer,canonical,PART
from build_reference_panels import view
ROOT=Path('outputs/tesis');OUT=ROOT/'03_datos/entradas_contexto';ARCHIVE=Path('work/ait-audit/ait_ads-verified.zip')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def temporal(raw):
 if 'AMiner' in raw:
  host=raw['AMiner'].get('ID');data=raw['LogData'];det=data.get('DetectionTimestamp',[]);event=data.get('Timestamps',[])
  det=det if isinstance(det,list) else [det];event=event if isinstance(event,list) else [event]
  nums=[float(x) for x in det+event if isinstance(x,(int,float)) and math.isfinite(x)]
  if not host or not det or not nums:return None
  return str(host),max(nums),'aminer_max_detection_and_constituent_time'
 host=raw.get('agent',{}).get('ip');stamp=raw.get('@timestamp')
 if not host or not stamp:return None
 try:
  d=datetime.datetime.fromisoformat(stamp.replace('Z','+00:00'))
  if d.tzinfo is None:return None
  return str(host),d.timestamp(),'wazuh_dataset_timestamp'
 except (ValueError,TypeError):return None
def detector(raw):return 'aminer' if 'AMiner' in raw else ('suricata' if 'suricata' in raw.get('rule',{}).get('groups',[]) or raw.get('data',{}).get('event_type') else 'wazuh')
def input_view(raw):return view(raw,detector(raw))
def norm_window(focal,prior):
 n=Normalizer();current=copy.deepcopy(n.view(focal));context=[]
 for delta,raw in prior:
  v=copy.deepcopy(n.view(raw));v.pop('domain_shapes',None);context.append({'seconds_before':delta,'alert':v})
 current.pop('domain_shapes',None)
 # Shared shape dictionary is copied only after normalizing all records.
 return {'alert':current,'prior_alerts':context,'domain_shapes':copy.deepcopy(n.shapes),'window_seconds':60,'max_prior_alerts':20,'context_count':len(context)}
def main():
 global OUT
 budgeted='--budgeted' in sys.argv
 if budgeted:
  OUT=ROOT/'03_datos/entradas_contexto_presupuesto'
  from context_contract import budget,LIMIT
 OUT.mkdir(parents=True,exist_ok=True)
 assert not (OUT/'resumen-contexto-v01.json').exists(),'Do not overwrite a registered preparation'
 started=time.time();panel=[json.loads(s) for s in (ROOT/'03_datos/viabilidad/paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines()]
 # References are used only to locate already-frozen target records. No class is read.
 targets=defaultdict(dict)
 for r in panel:targets[r['reference']['raw_file']][int(r['reference']['raw_line'])]=r
 anchors={};incomplete=[]
 with zipfile.ZipFile(ARCHIVE) as z:
  for name,wanted in targets.items():
   for lineno,line in enumerate(z.open(name),1):
    if lineno not in wanted:continue
    r=wanted[lineno];raw=json.loads(line);t=temporal(raw)
    assert input_view(raw)==r['input'],(name,lineno)
    if t is None:incomplete.append(r['id']);continue
    host,stamp,kind=t;anchors[r['id']]={'member':name,'line':lineno,'scenario':r['scenario'],'host':host,'time':stamp,'clock':kind,'cohort':r['cohort'],'focal':r['input']}
   print('ANCHORS',name,len(anchors),flush=True)
 if incomplete:save(OUT/'anclas-incompletas-v01.json',incomplete);raise RuntimeError('Missing host/time; do not silently drop cases')
 groups=defaultdict(list)
 for ident,a in anchors.items():groups[(a['scenario'],a['host'])].append((a['time'],ident))
 for key in groups:groups[key].sort()
 times={k:[t for t,_ in values] for k,values in groups.items()};heaps=defaultdict(list);counts=Counter();audit={};ties=Counter()
 with zipfile.ZipFile(ARCHIVE) as z:
  for name in z.namelist():
   scenario=name.rsplit('_',1)[0];stats=Counter();previous={}
   for lineno,line in enumerate(z.open(name),1):
    raw=json.loads(line);stats['records']+=1;t=temporal(raw)
    if t is None:stats['missing_clock_or_host']+=1;continue
    host,stamp,kind=t;stats[kind]+=1
    if host in previous and stamp<previous[host]:stats['nonmonotonic_per_host_in_file']+=1
    previous[host]=stamp;key=(scenario,host)
    if key not in groups:continue
    ts=times[key];values=groups[key]
    # Candidate must precede the anchor strictly, and be within 60 seconds.
    left=bisect_right(ts,stamp);right=bisect_right(ts,stamp+60)
    equal_left=bisect_left(ts,stamp)
    for _,ident in values[equal_left:left]:
     if (name,lineno)!=(anchors[ident]['member'],anchors[ident]['line']):ties[ident]+=1
    if left==right:continue
    rv=input_view(raw);rawhash=hashlib.sha256(line).hexdigest()
    for _,ident in values[left:right]:
     if (name,lineno)==(anchors[ident]['member'],anchors[ident]['line']):continue
     counts[ident]+=1;rank=(stamp,name,lineno);heap=heaps[ident]
     record=(stamp,name,lineno,rawhash,rv)
     if len(heap)<20:heapq.heappush(heap,record)
     elif rank>heap[0][:3]:heapq.heapreplace(heap,record)
   audit[name]=dict(stats);print('CONTEXT',name,stats['records'],round(time.time()-started,1),flush=True)
 files=defaultdict(list);provenance=[];summary=defaultdict(Counter)
 for ident,a in anchors.items():
  chosen=sorted(heaps[ident]);original_count=len(chosen)
  prior=[(round(a['time']-r[0],6),r[4]) for r in chosen];v=norm_window(a['focal'],prior);part=PART[a['scenario']]
  if budgeted:
   while budget(v)>LIMIT and chosen:
    chosen.pop(0);prior=[(round(a['time']-r[0],6),r[4]) for r in chosen];v=norm_window(a['focal'],prior)
   assert budget(v)<=LIMIT,('Focal alert cannot fit without truncation',ident)
  files[(a['cohort'],part)].append({'id':ident,'input':v})
  locs=[{'member':r[1],'line':r[2],'sha256':r[3],'time':r[0],'seconds_before':round(a['time']-r[0],6)} for r in chosen]
  provenance.append({'id':ident,'cohort':a['cohort'],'scenario':a['scenario'],'partition':part,'host':a['host'],'anchor_member':a['member'],'anchor_line':a['line'],'anchor_time':a['time'],'anchor_clock':a['clock'],'context':locs,'eligible_prior_alerts':counts[ident],'excluded_timestamp_ties':ties[ident],'budget_removed_oldest':original_count-len(chosen),'input_sha256':hashlib.sha256(canonical(v).encode()).hexdigest()})
  st=summary[a['cohort']+'|'+part];st['cases']+=1;st['with_context']+=bool(chosen);st['retained_context_alerts']+=len(chosen);st['capped_cases']+=counts[ident]>20;st['excluded_tie_pairs']+=ties[ident];st['same_raw_line_hash_duplicates_retained']+=len(chosen)-len({r[3] for r in chosen})
  st['budget_trimmed_cases']+=original_count>len(chosen);st['budget_removed_alerts']+=original_count-len(chosen)
 hashes={}
 for (cohort,part),rows in files.items():
  p=OUT/f'{cohort}-{part}-v01.jsonl';p.write_text(''.join(canonical(x)+'\n' for x in sorted(rows,key=lambda r:r['id'])),encoding='utf-8');hashes[p.name]=sha(p)
 p=OUT/'procedencia-contexto-v01.jsonl';p.write_text(''.join(canonical(x)+'\n' for x in provenance),encoding='utf-8');hashes[p.name]=sha(p)
 result={'version':'0.1','condition':'retrospective_dataset_time_context_not_verified_online_arrival','cases':len(anchors),'window_seconds':60,'maximum_context':20,'strictly_earlier':True,'ties_excluded':True,'host_identity':'Exact equality AMiner.ID / Wazuh agent.ip within same scenario; for network this identifies collecting sensor, not flow endpoint','source_time_policy':'Wazuh @timestamp; AMiner max DetectionTimestamp and all constituent Timestamps. No proof of true SOC receipt time. No cross-clock causal guarantee.','normalization':'Frozen isolated normalizer applied with shared maps, focal first then chronological context, common final domain shapes; original isolated inputs unchanged','selection':'20 most recent strictly earlier records, stable timestamp/member/line rank; no reference labels or predictions','by_cohort_partition':{k:dict(v) for k,v in summary.items()},'source_audit':audit,'files_sha256':hashes,'source_archive_sha256':sha(ARCHIVE),'elapsed_seconds':time.time()-started,'models_trained':False,'final_test_executed':False}
 result['shared_representation_budget']=8192 if budgeted else None
 result['budget_policy']='Drop oldest prior records until common field/schema/prompt conservative bytes+512+256 <=8192; renormalize whole retained window; never truncate focal alert' if budgeted else 'Unbudgeted structural archive; not inference ready'
 save(OUT/'resumen-contexto-v01.json',result);print(json.dumps({k:v for k,v in result.items() if k not in ['source_audit','files_sha256']},ensure_ascii=False,indent=2))
if __name__=='__main__':main()
