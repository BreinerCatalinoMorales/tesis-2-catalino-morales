import os
from pathlib import Path
from collections import defaultdict,Counter
from datetime import datetime,timezone
import json,re,csv,zipfile,hashlib,bisect,sys
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve()
SCENARIOS=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']
def normalized(name):return str(name).lower().rstrip('.')
def names_from(data):
 names=set();dns=data.get('dns',{})
 if dns.get('rrname'):names.add(normalized(dns['rrname']))
 for kind in ['query','answers','grouped']:
  items=dns.get(kind,[])
  if isinstance(items,dict):items=[items]
  if isinstance(items,list):
   for item in items:
    if isinstance(item,dict) and item.get('rrname'):names.add(normalized(item['rrname']))
 return sorted(names)
def audit(scenario):
 ground=BASE/(scenario+'-groundtruth');rel=Path('inet-firewall/logs/dnsmasq.log');lp=ground/'labels'/rel;gp=ground/'gather'/rel
 annotations={}
 for l in lp.open(encoding='utf-8'):
  a=json.loads(l);annotations[a['line']]=a['labels']
 lookup=defaultdict(list);source_counts=Counter()
 pattern=re.compile(r'(?:query\[[^\]]+\]\s+|forwarded\s+|reply\s+)(\S+)\s+(?:from|to|is)\s')
 for num,line in enumerate(gp.open(encoding='utf-8'),1):
  m=pattern.search(line)
  if not m:continue
  tm=datetime.strptime('2022 '+line[:15],'%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
  labs=annotations.get(num,[]);cls='attack' if 'dnsteal' in labs else 'unmarked'
  lookup[normalized(m[1])].append((tm,num,cls,labs));source_counts[cls]+=1
 for n in lookup:lookup[n].sort()
 times={n:[x[0] for x in values] for n,values in lookup.items()}
 counts=Counter();groups=set();examples=[];dest=OUT/f'{scenario}-positivos-dns.csv'
 with dest.open('w',encoding='utf-8',newline='') as f,zipfile.ZipFile(BASE/'ait_ads-verified.zip') as z:
  w=csv.writer(f);w.writerow(['id','scenario','raw_file','raw_line','reference_class','source_file','source_lines','source_labels','event_group_id','dns_names'])
  for num,raw in enumerate(z.open(scenario+'_wazuh.json'),1):
   a=json.loads(raw)
   if not a['rule']['description'].startswith('Suricata: '):continue
   names=names_from(a.get('data',{}))
   if not names:continue
   counts['dns_alerts']+=1;tm=datetime.fromisoformat(a['data']['timestamp'].replace('Z','+00:00')).timestamp();matches=[]
   for name in names:
    tt=times.get(name,[]);records=lookup.get(name,[]);matches.extend(records[bisect.bisect_left(tt,tm-2):bisect.bisect_right(tt,tm+2)])
   positive=[m for m in matches if m[2]=='attack']
   if not positive:counts['no_marked_source_match']+=1;continue
   if any(m[2]=='unmarked' for m in matches):counts['mixed_marked_unmarked_source_window']+=1;continue
   aid=hashlib.sha256(raw).hexdigest()[:20];lines=sorted({m[1] for m in positive});labs=sorted({l for m in positive for l in m[3]})
   eventid=hashlib.sha256(repr((scenario,names,int(min(m[0] for m in positive)))).encode()).hexdigest()[:24]
   counts['positive_alerts']+=1;groups.add(eventid)
   w.writerow([aid,scenario,scenario+'_wazuh.json',num,'attack','gather/'+str(rel).replace('\\','/'),json.dumps(lines),json.dumps(labs),eventid,json.dumps(names)])
   if len(examples)<3:examples.append({'id':aid,'description':a['rule']['description'],'names':names,'source_lines':lines,'source_labels':labs,'raw_alert_line':num})
 summary={'scenario':scenario,'join_policy':'Exact case-insensitive DNS name plus source timestamp +/-2s; source lines explicitly annotated dnsteal; mixed marked/unmarked windows excluded; not a domain-suffix heuristic','counts':dict(counts),'unique_dns_event_groups':len(groups),'source_counts':dict(source_counts),'examples':examples,'reference_csv_sha256':hashlib.sha256(dest.read_bytes()).hexdigest()}
 (OUT/f'{scenario}-auditoria-dns.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8');print('DNS_RESULT',scenario,json.dumps({'counts':dict(counts),'groups':len(groups)}),flush=True)
if __name__=='__main__':
 for s in sys.argv[1:] or SCENARIOS:audit(s)
