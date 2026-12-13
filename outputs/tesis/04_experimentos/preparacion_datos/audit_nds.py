import os
"""Link ADS Suricata alerts to explicitly labelled NDS flows, without inference."""
from pathlib import Path
from collections import Counter,defaultdict
from datetime import datetime
import json,zipfile,csv,io,hashlib,bisect,argparse,time
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve();OUT.mkdir(exist_ok=True)

def normport(v):return str(int(float(v)))
def key(proto,ip1,port1,ip2,port2):
 return (proto.upper(),*sorted(((str(ip1),normport(port1)),(str(ip2),normport(port2)))))
def unix(v):
 v=float(v)
 while v>10000000000:v/=1000
 return v
def timestamp(v):return datetime.fromisoformat(v.replace('Z','+00:00')).timestamp()
def categories():
 result={};section=None
 for line in (BASE/'nds/label_info.txt').read_text().splitlines():
  line=line.strip()
  if not line:continue
  if line.endswith(':'):section=line.split(' labels in ');continue
  result[(section[1][:-1],line)]='benign' if section[0]=='Benign' else 'attack'
 return result

def audit(scenario):
 labels=categories();alerts=[];wanted=set();counts=Counter();names=Counter()
 with zipfile.ZipFile(BASE/'ait_ads-verified.zip') as z:
  for number,line in enumerate(z.open(scenario+'_wazuh.json'),1):
   a=json.loads(line)
   if not a['rule']['description'].startswith('Suricata: '):continue
   counts['suricata_alerts']+=1;d=a.get('data',{})
   try:
    k=key(d['proto'],d['src_ip'],d['src_port'],d['dest_ip'],d['dest_port'])
    at=timestamp(d['timestamp']);start=timestamp(d['flow']['start']) if d.get('flow',{}).get('start') else at
   except (KeyError,ValueError,TypeError):counts['missing_join_fields']+=1;continue
   wanted.add(k);alerts.append((a,k,at,start,number,hashlib.sha256(line).hexdigest()[:20]))
 flows=defaultdict(list);distribution=Counter();unknown=Counter();total=0
 p=BASE/'nds'/f'{scenario}_netflows.zip'
 with zipfile.ZipFile(p) as z:
  for name in z.namelist():
   if not name.endswith('.csv'):continue
   udp=name.startswith('udp');proto='UDP' if udp else 'TCP'
   rows=csv.reader(io.TextIOWrapper(z.open(name),encoding='utf-8',newline=''));header=next(rows);ix={n:i for i,n in enumerate(header)}
   cip=ix['#c_ip:1' if udp else '#15#c_ip:1'];cp=ix['c_port:2'];sip=ix['s_ip:10' if udp else 's_ip:15'];sp=ix['s_port:11' if udp else 's_port:16'];li=ix['label']
   for rownum,row in enumerate(rows,2):
    if not row:continue
    total+=1;label=row[li];cls=labels.get((proto,label),'unknown');distribution[proto+'|'+label]+=1
    if cls=='unknown':unknown[proto+'|'+label]+=1
    try:k=key(proto,row[cip],row[cp],row[sip],row[sp])
    except (ValueError,IndexError):continue
    if k not in wanted:continue
    if udp:
     first=unix(row[ix['c_first_abs:3']]);sf=unix(row[ix['s_first_abs:12']]);last=max(first+float(row[ix['c_durat:4']])/1000,sf+float(row[ix['s_durat:13']])/1000)
    else:first=unix(row[ix['first:29']]);last=unix(row[ix['last:30']])
    flows[k].append((first,last,cls,label,name,rownum))
   print('FLOW_FILE',scenario,name,total,flush=True)
 for k in flows:flows[k].sort()
 starts={k:[f[0] for f in ff] for k,ff in flows.items()}
 tally=Counter();signatures=defaultdict(Counter);events=defaultdict(set);types=defaultdict(Counter);examples=defaultdict(list);auditout=OUT/f'{scenario}-referencia-red.jsonl'
 with auditout.open('w',encoding='utf-8') as out:
  for a,k,at,start,num,aid in alerts:
   ff=flows.get(k,[]);ss=starts.get(k,[]);near=ff[bisect.bisect_left(ss,start-2):bisect.bisect_right(ss,start+2)]
   matched=[f for f in near if f[0]-2<=at<=f[1]+2]
   classes={f[2] for f in matched}
   if not matched:counts['no_strict_flow_match']+=1;continue
   if len(classes)!=1 or 'unknown' in classes:counts['conflicting_or_unknown_labels']+=1;continue
   cls=next(iter(classes));tally[cls]+=1;signature=a['rule']['description'];signatures[cls][signature]+=1
   eventid=hashlib.sha256(repr((k,round(min(f[0] for f in matched),1))).encode()).hexdigest()[:24];events[cls].add(eventid)
   for label in {f[3] for f in matched}:types[cls][label]+=1
   case={'id':aid,'scenario':scenario,'raw_alert_file':scenario+'_wazuh.json','raw_alert_line':num,'detector':'suricata','reference_class':cls,'reference_decision':'investigar' if cls=='attack' else 'sin_relacion_anotada','reference_source':'AIT-NDS v2 explicit label_info.txt','network_event_id':eventid,'join':{'bidirectional_five_tuple':k,'alert_timestamp':at,'alert_flow_start':start,'tolerance_seconds':2,'criteria':'start within 2s and alert within flow interval expanded by 2s','matched_flows':[{'first':f[0],'last':f[1],'class':f[2],'label':f[3],'csv_file':f[4],'csv_line':f[5]} for f in matched]},'input':{'detector':'suricata','description':signature,'level':a['rule'].get('level'),'groups':a['rule'].get('groups',[]),'log':a.get('full_log',''),'structured':a.get('data',{})}}
   out.write(json.dumps(case,ensure_ascii=False)+'\n')
   bucket=examples[cls+'|'+signature];bucket.append(case);bucket.sort(key=lambda c:c['id']);del bucket[2:]
 summary={'scenario':scenario,'join_policy':'explicit labels only, bidirectional 5-tuple, flow start +/-2 s and alert within flow interval +/-2 s; conflicts excluded','alert_counts':dict(counts),'matched_classes':dict(tally),'unique_flow_groups':{k:len(v) for k,v in events.items()},'signatures':{k:dict(v) for k,v in signatures.items()},'flow_labels_in_alerts':{k:dict(v) for k,v in types.items()},'all_nds_flow_rows':total,'nds_label_distribution':dict(distribution),'unknown_nds_labels':dict(unknown),'reference_jsonl_sha256':hashlib.sha256(auditout.read_bytes()).hexdigest()}
 (OUT/f'{scenario}-auditoria-red.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
 (OUT/f'{scenario}-ejemplos-red.jsonl').write_text('\n'.join(json.dumps(c,ensure_ascii=False) for bucket in examples.values() for c in bucket)+'\n',encoding='utf-8')
 print('RESULT',scenario,json.dumps({k:summary[k] for k in ['alert_counts','matched_classes','unique_flow_groups','flow_labels_in_alerts']}),flush=True)
 return summary
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('scenarios',nargs='*',default=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']);args=p.parse_args()
 for scenario in args.scenarios:audit(scenario)
