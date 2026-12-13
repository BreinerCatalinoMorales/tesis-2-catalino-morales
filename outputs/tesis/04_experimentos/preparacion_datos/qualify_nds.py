import os
from pathlib import Path
from collections import Counter,defaultdict
from datetime import datetime
import json,zipfile,csv,io,hashlib
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve()
SCENARIOS=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']
def run():
 aggregate=[]
 with zipfile.ZipFile(BASE/'alerts_csv.zip') as cz,zipfile.ZipFile(BASE/'ait_ads-verified.zip') as az:
  for scenario in SCENARIOS:
   official=defaultdict(set)
   for row in csv.DictReader(io.TextIOWrapper(cz.open(f'alerts_csv/{scenario}_alerts.txt'),encoding='utf-8')):
    if row['name'].startswith('Suricata: '):official[(int(row['time']),row['name'],row['ip'])].add(row['event_label'])
   lookup={}
   for line in az.open(scenario+'_wazuh.json'):
    a=json.loads(line)
    if not a['rule']['description'].startswith('Suricata: '):continue
    tm=int(datetime.fromisoformat(a['@timestamp'].replace('Z','+00:00')).timestamp());lookup[hashlib.sha256(line).hexdigest()[:20]]=sorted(official.get((tm,a['rule']['description'],a['agent']['ip']),[]))
   counts=Counter();groups=defaultdict(set);sigs=defaultdict(Counter);excluded=Counter();cross=Counter();examples=defaultdict(list)
   target=OUT/f'{scenario}-referencia-red-calificada.jsonl'
   with (OUT/f'{scenario}-referencia-red.jsonl').open(encoding='utf-8') as src,target.open('w',encoding='utf-8') as dst:
    for line in src:
     a=json.loads(line);labels=lookup.get(a['id'],[]);published_attack=bool(set(labels)-{'-'})
     cross[a['reference_class']+'|'+','.join(labels)]+=1
     flowlabels={f['label'] for f in a['join']['matched_flows']}
     if not labels:reason='unlinked_official_event_key'
     elif a['reference_class']=='benign' and published_attack:reason='benign_nds_conflicts_with_ads_attack_label'
     elif a['reference_class']=='benign' and any('dns' in x.lower() for x in flowlabels):reason='dns_negative_excluded_due_known_labeling_issue'
     elif a['reference_class']=='benign' and any(x in {'broken flow - benign','update/command on unassigned port'} for x in flowlabels):reason='weaker_or_mixed_semantics_excluded'
     else:reason=None
     if reason:
      excluded[reason]+=1
      if len(examples[reason])<2:examples[reason].append({'id':a['id'],'nds_labels':sorted(flowlabels),'ads_event_labels':labels,'description':a['input']['description']})
      continue
     a['ads_event_labels']=labels;a['qualified_reference']='R-NET v1: explicit flow label, strict connection link, ADS conflict screen and conservative negative exclusions'
     dst.write(json.dumps(a,ensure_ascii=False)+'\n');c=a['reference_class'];counts[c]+=1;groups[c].add(a['network_event_id']);sigs[c][a['input']['description']]+=1
   summary={'scenario':scenario,'qualified_counts':dict(counts),'unique_network_event_groups':{k:len(v) for k,v in groups.items()},'signatures':{k:dict(v) for k,v in sigs.items()},'excluded':dict(excluded),'crosscheck_nds_ads':dict(cross),'exclusion_examples':dict(examples),'qualified_reference_sha256':hashlib.sha256(target.read_bytes()).hexdigest()}
   aggregate.append(summary);(OUT/f'{scenario}-calificacion-red.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding='utf-8')
   print(scenario,json.dumps({'counts':summary['qualified_counts'],'groups':summary['unique_network_event_groups'],'excluded':summary['excluded']}),flush=True)
 (OUT/'resumen-calificacion-red.json').write_text(json.dumps(aggregate,ensure_ascii=False,indent=2),encoding='utf-8')
if __name__=='__main__':run()
