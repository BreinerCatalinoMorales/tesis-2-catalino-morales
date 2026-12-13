"""Frozen, label-free common-view transform and cross-partition overlap audit.
Run from workspace root. Standard library only. Never changes reference selection.
"""
from pathlib import Path
from collections import Counter, defaultdict
import re, json, hashlib, ipaddress, math, datetime

ROOT=Path('outputs/tesis')
SOURCE=ROOT/'03_datos/viabilidad/paneles-referencia-v01.jsonl'
OUT=ROOT/'03_datos/entradas_comunes'
PART={'fox':'development','santos':'development','harrison':'validation','russellmitchell':'validation',**{s:'final_test' for s in ['shaw','wardbeck','wheeler','wilson']}}
DROP={'timestamp','start','end','flow_id','tx_id','session','pid','ppid','in_iface','rev','signature_id','hash','serial','fingerprint','subject','issuerdn','subjectdn'}
USER_KEYS={'srcuser','dstuser','user','username','acct'}
PORT_KEYS={'src_port','dest_port','srcport','dstport'}
SERVICES={20,21,22,23,25,53,67,68,80,110,123,135,139,143,161,389,443,445,465,514,587,636,993,995,1433,3306,3389,5432,5900,6379,8080,8443}
IPV4=re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
DOMAIN=re.compile(r'(?<![\w/])(?:[a-zA-Z0-9_-]+\.)+(?:com|net|org|info|biz|de|at|io|ga|local|edu|gov|uk|eu|ru|cn|xyz|online|co)(?![\w.])',re.I)
ISO=re.compile(r'\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?')
SYSLOG=re.compile(r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d\d:\d\d:\d\d')
APACHE=re.compile(r'\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d\s+[+-]\d{4}')
def canonical(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def sha(v):return hashlib.sha256(v.encode()).hexdigest()
def bucket(n):return next((str(k) for k in [8,16,32,64,128,256,512,1024] if n<=k),'over1024')

class Normalizer:
 def __init__(self):self.maps=defaultdict(dict);self.shapes={}
 def token(self,kind,value):
  d=self.maps[kind];value=str(value).lower()
  if value not in d:d[value]=f'<{kind}_{len(d)+1}>'
  return d[value]
 def ip(self,value):
  try:
   a=ipaddress.ip_address(value)
   kind='IP_LOOPBACK' if a.is_loopback else ('IP_PRIVATE' if a.is_private else 'IP_PUBLIC')
   return self.token(kind,value)
  except ValueError:return value
 def domain(self,value):
  tok=self.token('DOMAIN',value);labels=value.split('.')
  ent=-sum((n/len(value))*math.log2(n/len(value)) for n in Counter(value).values()) if value else 0
  self.shapes[tok]={'length_upper_bucket':bucket(len(value)),'labels':len(labels),'max_label_upper_bucket':bucket(max(map(len,labels))),'entropy_floor':int(ent)}
  return tok
 def user(self,value):
  return value if value.lower() in {'root','nobody','www-data','system','unknown','?','(unknown)'} else self.token('USER',value)
 def port(self,value):
  try:n=int(value)
  except (ValueError,TypeError):return value
  return n if n<=1023 or n in SERVICES else self.token('PORT_OTHER',str(n))
 def text(self,value):
  s=str(value)
  # Decode observable proctitle, preserving commands while enabling ID removal.
  def decode(m):
   try:return 'proctitle='+bytes.fromhex(m[1]).decode('utf-8').replace('\x00',' ')
   except (ValueError,UnicodeError):return 'proctitle=<HEX_PAYLOAD>'
  s=re.sub(r'proctitle=([0-9a-fA-F]{16,})\b',decode,s)
  s=ISO.sub('<TIME>',s);s=APACHE.sub('<TIME>',s)
  # Syslog host is incidental; process/service names are retained.
  s=re.sub(r'('+SYSLOG.pattern+r')\s+([\w.-]+)(?=\s+[\w/-]+(?:\[\d+\])?:)',lambda m:m[1]+' '+self.token('HOST',m[2]),s)
  s=SYSLOG.sub('<TIME>',s)
  s=re.sub(r'audit\(\d+(?:\.\d+)?:\d+\)','audit(<TIME>:<EVENT_ID>)',s)
  s=re.sub(r'\b(?:pid|ppid|ses|session)=\d+',lambda m:m[0].split('=')[0]+'=<PROCESS_ID>',s)
  s=re.sub(r'(?<=[A-Za-z])\[\d+\](?=:)', '[<PROCESS_ID>]',s)
  s=re.sub(r'\b(?:a[0-3])=[0-9a-fA-F]{6,}\b',lambda m:m[0].split('=')[0]+'=<POINTER>',s)
  s=re.sub(r'\b([a-z]*[ug]id)=(\d+)',lambda m:m[1]+'='+self.uid(m[2]),s)
  s=IPV4.sub(lambda m:self.ip(m[0]),s)
  # DNS query tokens may contain encoded payload characters outside hostname syntax.
  s=re.sub(r'((?:query\[[^\]]+\]|forwarded|reply)\s+)([^\s<>]+\.[^\s<>]+)',lambda m:m[1]+self.domain(m[2]),s)
  s=DOMAIN.sub(lambda m:self.domain(m[0]),s)
  s=re.sub(r'\b[0-9a-fA-F]{32,}\b','<HEX_PAYLOAD>',s)
  s=re.sub(r'(/home/)([\w.-]+)',lambda m:m[1]+self.user(m[2]),s)
  s=re.sub(r'\b(acct|user|USER)=("?)([\w.-]+)\2',lambda m:m[1]+'='+m[2]+self.user(m[3])+m[2],s)
  s=re.sub(r'\b(for user|for invalid user|Accepted \S+ for)\s+([\w.-]+)',lambda m:m[1]+' '+self.user(m[2]),s)
  s=re.sub(r'(sudo:\s+)([\w.-]+)(\s+:)',lambda m:m[1]+self.user(m[2])+m[3],s)
  s=re.sub(r'\b([\w.-]+)/(?=<IP_)',lambda m:self.user(m[1])+'/',s)
  s=re.sub(r'\b(port) (\d+)',lambda m:m[1]+' '+str(self.port(m[2])),s)
  s=re.sub(r'(<IP_(?:PRIVATE|PUBLIC|LOOPBACK)_\d+>):(\d+)',lambda m:m[1]+':'+str(self.port(m[2])),s)
  return s
 def uid(self,value):
  return str(value) if str(value) in {'0','65534','4294967295'} else self.token('UID',value)
 def structured(self,v,key=''):
  if isinstance(v,dict):
   out={}
   for k in sorted(v):
    if k.lower() in DROP or (key=='audit' and k.lower()=='id'):continue
    out[k]=self.structured(v[k],k.lower())
   return out
  if isinstance(v,list):return [self.structured(x,key) for x in v]
  if v is None or isinstance(v,bool):return v
  if key in USER_KEYS:return self.user(str(v))
  if re.fullmatch('[a-z]*[ug]id',key):return self.uid(v)
  if key in PORT_KEYS:return self.port(v)
  if key in {'rrname','rdata','hostname','sni'}:
   s=str(v);ip=self.ip(s)
   return ip if ip!=s else (self.domain(s) if '.' in s else self.token('HOST',s))
  if isinstance(v,str):
   ip=self.ip(v)
   return ip if ip!=v else self.text(v)
  return v
 def view(self,raw):
  out={'detector':raw['detector'],'description':self.text(raw['description']),'level':raw['level'],'groups':sorted(raw['groups']),'log':self.text(raw['log']),'log_truncated':raw['log_truncated']}
  out['structured']=self.structured(raw['structured'])
  flow=raw['structured'].get('flow',{});stamp=raw['structured'].get('timestamp')
  if flow.get('start') and stamp:
   try:out['flow_age_seconds']=round(max(0,(datetime.datetime.fromisoformat(stamp)-datetime.datetime.fromisoformat(flow['start'])).total_seconds()),3)
   except ValueError:pass
  if self.shapes:out['domain_shapes']=self.shapes
  return out

def template(view):
 # Diagnostic only: removes variable counters and domains' shape. Never an input feature.
 v={k:view[k] for k in ['detector','description','log','structured']}
 s=canonical(v)
 s=re.sub(r'<[A-Z_]+_\d+>','<ENTITY>',s)
 s=re.sub(r'\b\d+(?:\.\d+)?\b','<N>',s)
 return s

def overlap(rows,key):
 groups=defaultdict(list)
 for row in rows:groups[(row['cohort'],row[key])].append(row)
 shared=[g for g in groups.values() if len({x['partition'] for x in g})>1]
 result={'unique_groups':len(groups),'cross_partition_groups':len(shared),'cross_partition_cases':sum(map(len,shared)),'by_cohort':{},'by_partition':{},'conflicting_reference_shared_groups':sum(len({x['reference_class'] for x in g})>1 for g in shared)}
 for c in ['HOST-R1','NET-TRACE']:
  gs=[g for g in shared if g[0]['cohort']==c]
  result['by_cohort'][c]={'groups':len(gs),'cases':sum(map(len,gs))}
 for part in ['development','validation','final_test']:
  seen=Counter(x['id'] for g in shared for x in g if x['partition']==part)
  result['by_partition'][part]=len(seen)
 result['groups']=[{'cohort':g[0]['cohort'],'hash':g[0][key],'ids':[x['id'] for x in g],'partitions':sorted({x['partition'] for x in g}),'reference_conflict':len({x['reference_class'] for x in g})>1} for g in shared]
 return result

def main():
 OUT.mkdir(parents=True,exist_ok=True)
 source=[json.loads(s) for s in SOURCE.read_text(encoding='utf-8').splitlines()]
 rows=[];models=defaultdict(list);index=[]
 for item in source:
  norm=Normalizer().view(item['input']);part=PART[item['scenario']]
  row={'id':item['id'],'cohort':item['cohort'],'scenario':item['scenario'],'partition':part,'reference_class':item['reference']['reference_class'],'raw_hash':sha(canonical(item['input'])),'normalized_hash':sha(canonical(norm)),'template_hash':sha(template(norm))}
  rows.append(row);models[(item['cohort'],part)].append({'id':item['id'],'input':norm})
  index.append({**row,'reference_group':item['reference']['event_group_id']})
 hashes={}
 for (cohort,part),items in sorted(models.items()):
  p=OUT/f'{cohort}-{part}-v01.jsonl';p.write_text(''.join(canonical(x)+'\n' for x in items),encoding='utf-8');hashes[p.name]=hashlib.sha256(p.read_bytes()).hexdigest()
 (OUT/'indice-evaluador-v01.jsonl').write_text(''.join(canonical(x)+'\n' for x in index),encoding='utf-8')
 report={'version':'0.1','source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),'cases':len(rows),'files_sha256':hashes,'counts':dict(Counter(x['cohort']+'|'+x['partition'] for x in rows)),'overlap':{k:overlap(rows,k) for k in ['raw_hash','normalized_hash','template_hash']},'training_performed':False,'selection_changed':False,'scope':'Overlap within each cohort; template similarity is a diagnostic, not proof of leakage or independent groups.'}
 (OUT/'auditoria-solapamientos-v01.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
 print(json.dumps({k:v for k,v in report.items() if k!='overlap'},ensure_ascii=False,indent=2))
 print(json.dumps({k:{kk:vv for kk,vv in v.items() if kk!='groups'} for k,v in report['overlap'].items()},ensure_ascii=False,indent=2))
if __name__=='__main__':main()
