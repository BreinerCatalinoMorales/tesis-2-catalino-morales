import os
from pathlib import Path
from collections import Counter,defaultdict
import json,hashlib
from audit_host_sources import hosts_for,location_for
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
OUT=Path(os.environ.get('THESIS_VIABILITY_OUTPUT',Path.cwd()/'outputs/tesis/03_datos/viabilidad')).resolve()
def main():
 assert hosts_for('fox')['10.35.32.1']=='inet-firewall'
 assert location_for('auth.log.1')=='/var/log/auth.log'
 assert location_for('apache2/intranet.thomasmurray.shaw.info-access.log.2')=='/var/log/apache2/intranet-access.log'
 manifest=json.loads((OUT/'manifiesto-paneles-v01.json').read_text(encoding='utf-8'))
 assert hashlib.sha256((OUT/'paneles-referencia-v01.jsonl').read_bytes()).hexdigest()==manifest['files'][0]['sha256']
 cases=[json.loads(l) for l in (OUT/'paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines()];assert len(cases)==2696
 seen=set();needed=defaultdict(set);group_splits=defaultdict(set);counts=Counter();network_negatives={}
 partition={s:part for part,ss in manifest['partition'].items() for s in ss}
 forbidden={'event_label','time_label','reference_class','reference_decision','source_attack_labels','scenario','raw_file','source_locations'}
 def check_input(value):
  if isinstance(value,dict):
   assert not forbidden.intersection(value)
   for v in value.values():check_input(v)
  elif isinstance(value,list):
   for v in value:check_input(v)
 for case in cases:
  ref=case['reference'];k=(case['cohort'],case['scenario'],ref['detector'],ref['event_group_id']);assert k not in seen,k;seen.add(k)
  group_splits[(case['cohort'],ref['event_group_id'])].add(partition[case['scenario']]);check_input(case['input']);counts[case['cohort']+'|'+ref['reference_class']]+=1
  if case['cohort']=='HOST-R1':
   pairs=json.loads(ref['source_locations']);assert pairs
   for file,line in pairs:needed[(case['scenario'],file)].add(line)
  elif ref['reference_class']=='benign':network_negatives[case['id']]=case['scenario']
 assert all(len(parts)==1 for parts in group_splits.values())
 marked={}
 for (scenario,file),lines in needed.items():
  labels=BASE/(scenario+'-groundtruth')/'labels'/file;assert labels.is_file()
  found={}
  for line in labels.open(encoding='utf-8'):
   a=json.loads(line)
   if a['line'] in lines:found[a['line']]=a['labels']
  marked[(scenario,file)]=found
 for case in cases:
  if case['cohort']!='HOST-R1':continue
  ref=case['reference'];pairs=json.loads(ref['source_locations']);labels={l for file,n in pairs for l in marked[(case['scenario'],file)].get(n,[])}
  if ref['reference_class']=='benign_proxy':assert not labels,case['id']
  else:assert labels,case['id']
 verified_network=set()
 for scenario in manifest['partition']['development']+manifest['partition']['validation']+manifest['partition']['final_test']:
  for line in (OUT/f'{scenario}-referencia-red-calificada.jsonl').open(encoding='utf-8'):
   a=json.loads(line)
   if a['id'] not in network_negatives:continue
   assert a['reference_class']=='benign';assert a['ads_event_labels']==['-']
   assert all(f['class']=='benign' and 'dns' not in f['label'].lower() and f['label'] not in {'broken flow - benign','update/command on unassigned port'} for f in a['join']['matched_flows'])
   verified_network.add(a['id'])
 assert len(verified_network)==800
 result={'status':'passed','cases':len(cases),'counts':dict(counts),'host_source_files_checked':len(needed),'network_negative_cases_rechecked':len(verified_network),'checks':['Regression for hyphenated hostname mapping','Regression for rotated log aliases','Panel SHA-256 matches manifest','No repeated group within cohort/scenario/detector','No source-event group shared across data partitions','No reference fields in observable input dictionary','All selected host negatives unmarked in referenced published annotations','All selected host positives have at least one marked source line','All 800 selected network negatives explicit-benign, DNS/weak/conflict exclusions retained'],'not_certified':['Independent expert verdicts','Operational benignity','Statistical independence of neighboring events','Absence of all possible semantic label errors']}
 (OUT/'verificacion-paneles-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False),flush=True)
if __name__=='__main__':main()
