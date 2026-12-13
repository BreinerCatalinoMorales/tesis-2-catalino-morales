import os
from pathlib import Path
from collections import Counter,defaultdict
import json,zipfile,re,hashlib,csv,sys
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve();OUT.mkdir(exist_ok=True)
def hosts_for(scenario):
 hosts={};host=None
 for line in (BASE/f'{scenario}-server-config.yaml').read_text().splitlines():
  if re.match(r'^[A-Za-z0-9_-]+:$',line):host=line[:-1]
  elif line.startswith('  default_ipv4_address: '):hosts[line.split(': ',1)[1].strip()]=host
 return hosts
def location_for(rel):
 loc='/var/log/'+rel
 loc=re.sub(r'(\.log)\.\d+$',r'\1',loc)
 if '/apache2/' in loc:
  loc='/var/log/apache2/intranet-access.log' if '-access.log' in loc else '/var/log/apache2/intranet-error.log'
 if '/logstash/' in loc:loc=re.sub(r'/\d{4}-\d{2}-\d{2}-','/',loc)
 return loc
def audit(scenario):
 ground=BASE/(scenario+'-groundtruth');hosts=hosts_for(scenario);maps={};manifest=[]
 for lp in (ground/'labels').rglob('*'):
  if not lp.is_file():continue
  rel=lp.relative_to(ground/'labels');host=rel.parts[0];loc=location_for('/'.join(rel.parts[2:]));gp=ground/'gather'/rel
  ann={}
  with lp.open(encoding='utf-8') as f:
   for l in f:
    a=json.loads(l);ann[a['line']]=tuple(a['labels'])
  lookup=defaultdict(list)
  with gp.open(encoding='utf-8') as f:
   for n,l in enumerate(f,1):lookup[l.strip()].append((n,ann.get(n,())))
  maps[(host,loc)]=(lookup,str(rel).replace('\\','/'))
  manifest.append({'host':host,'location':loc,'source_relative_file':str(rel).replace('\\','/'),'raw_lines':n,'annotated_lines':len(ann),'source_sha256':hashlib.sha256(gp.read_bytes()).hexdigest(),'annotation_sha256':hashlib.sha256(lp.read_bytes()).hexdigest()})
  print('HOST_SOURCE',scenario,host,loc,n,flush=True)
 counts=Counter();classes=Counter();bydetector=defaultdict(Counter);groups=defaultdict(set);types=defaultdict(Counter);sigs=defaultdict(Counter);examples=defaultdict(list)
 dest=OUT/f'{scenario}-referencia-host.csv'
 with dest.open('w',encoding='utf-8',newline='') as dst,zipfile.ZipFile(BASE/'ait_ads-verified.zip') as z:
  writer=csv.writer(dst);writer.writerow(['id','scenario','raw_file','raw_line','detector','reference_class','source_files','source_lines','attack_labels','event_group_id','source_locations'])
  for detector in ['wazuh','aminer']:
   member=scenario+'_'+detector+'.json'
   for lineno,raw in enumerate(z.open(member),1):
    a=json.loads(raw);counts['all_alerts']+=1
    if detector=='wazuh':
     if a['rule']['description'].startswith('Suricata: '):counts['network_alerts_excluded_from_host_audit']+=1;continue
     host=hosts.get(a.get('agent',{}).get('ip'));location=a.get('location','');logs=[a.get('full_log','')];resources=[location];description=a['rule']['description'];previous=bool(a.get('previous_output') or a.get('previous_log'))
    else:
     host=hosts.get(a['AMiner']['ID']);logs=a['LogData'].get('RawLogData',[]);resources=a['LogData'].get('LogResources',[]);description=a['AnalysisComponent']['AnalysisComponentName'];previous=False
    if not host:counts['unknown_host']+=1;continue
    if not logs or not all(logs):counts['no_raw_log']+=1;continue
    if len(resources)==1:resources=resources*len(logs)
    if len(resources)!=len(logs):counts['ambiguous_aminer_resource_assignment']+=1;continue
    rows=[];full=True;ambiguous=False;covered=False
    for log,location in zip(logs,resources):
     source=maps.get((host,location))
     if not source:full=False;continue
     covered=True;parts=['type='+x for x in log.split('type=') if x] if '/audit/' in location else [log]
     for part in parts:
      matches=source[0].get(part.strip(),[])
      if not matches:full=False;continue
      if len({bool(labels) for _,labels in matches})>1:ambiguous=True
      rows.extend((source[1],n,labels) for n,labels in matches)
    if not covered:counts['outside_covered_sources']+=1;continue
    if ambiguous:counts['ambiguous_duplicate_source_text']+=1;continue
    labels=sorted({label for _,_,ll in rows for label in ll})
    if labels:cls='attack'
    elif rows and full and not previous:cls='benign_proxy'
    else:counts['partial_missing_or_aggregate_evidence']+=1;continue
    classes[cls]+=1;bydetector[detector][cls]+=1;types[cls][','.join(labels) if labels else 'unannotated_in_covered_source']+=1;sigs[cls][description]+=1
    eventid=hashlib.sha256(repr((scenario,host,tuple(sorted((file,n) for file,n,_ in rows)))).encode()).hexdigest()[:24];groups[cls].add(eventid)
    aid=hashlib.sha256((member+':'+str(lineno)).encode()+raw).hexdigest()[:24]
    writer.writerow([aid,scenario,member,lineno,detector,cls,json.dumps(sorted({file for file,_,_ in rows})),json.dumps(sorted({n for _,n,_ in rows})),json.dumps(labels),eventid,json.dumps(sorted({(file,n) for file,n,_ in rows}))])
    bucket=examples[cls+'|'+detector+'|'+description];case={'id':aid,'scenario':scenario,'detector':detector,'reference_class':cls,'description':description,'source_rows':[(file,n) for file,n,_ in rows],'attack_labels':labels,'raw_file':member,'raw_line':lineno,'log':logs,'original_id_v1':hashlib.sha256(raw).hexdigest()[:20]};bucket.append(case);bucket.sort(key=lambda c:c['id']);del bucket[2:]
 summary={'scenario':scenario,'audit_counts':dict(counts),'reference_classes':dict(classes),'by_detector':{k:dict(v) for k,v in bydetector.items()},'unique_event_groups':{k:len(v) for k,v in groups.items()},'attack_label_sets':{k:dict(v) for k,v in types.items()},'signatures':{k:dict(v) for k,v in sigs.items()},'source_manifest':manifest,'reference_csv_sha256':hashlib.sha256(dest.read_bytes()).hexdigest(),'negative_semantics':'Proxy de ausencia de anotación en fuentes cubiertas; no benignidad explícita ni cierre seguro certificado; AMiner exige todas las líneas y recursos.'}
 (OUT/f'{scenario}-auditoria-host.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
 (OUT/f'{scenario}-ejemplos-host.jsonl').write_text('\n'.join(json.dumps(c,ensure_ascii=False) for b in examples.values() for c in b)+'\n',encoding='utf-8')
 print('HOST_RESULT',scenario,json.dumps({k:summary[k] for k in ['reference_classes','unique_event_groups','by_detector']}),flush=True)
if __name__=='__main__':
 for s in sys.argv[1:] or ['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']:audit(s)
