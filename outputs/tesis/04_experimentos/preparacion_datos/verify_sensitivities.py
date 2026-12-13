from pathlib import Path
from collections import defaultdict,Counter
import zipfile,json,hashlib
R=Path('outputs/tesis');O=R/'03_datos/sensibilidades'
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def main():
 checks=0
 def ck(v,msg):
  nonlocal checks
  if not v:raise AssertionError(msg)
  checks+=1
 original={x['id']:x for x in map(json.loads,(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines())};cases=[json.loads(s) for s in (O/'referencias-sensibilidad-v01.jsonl').read_text(encoding='utf-8').splitlines()];summary=read(O/'resumen-sensibilidades-v01.json');ck(len(cases)==len({x['id'] for x in cases})==2696,'Every original case retained once');ck(set(original)=={x['id'] for x in cases},'Same IDs')
 wanted=defaultdict(dict);positions=defaultdict(dict);temporal={};rawhashes={}
 with zipfile.ZipFile('work/ait-audit/ait_ads-verified.zip') as z:
  for x in cases:wanted[x['raw_file']][x['raw_line']]=x['id']
  for scenario in {x['scenario'] for x in cases}:
   nw=sum(1 for _ in z.open(scenario+'_wazuh.json'))
   for member in [scenario+'_wazuh.json',scenario+'_aminer.json']:
    for n,line in enumerate(z.open(member),1):
     if n in wanted[member]:
      ident=wanted[member][n];rawhashes[ident]=hashlib.sha256(line).hexdigest();positions[scenario][n+(nw if member.endswith('_aminer.json') else 0)]=ident
 with zipfile.ZipFile('work/ait-audit/alerts_csv.zip') as z:
  for scenario,wantedpos in positions.items():
   with z.open('alerts_csv/'+scenario+'_alerts.txt') as f:
    next(f)
    for n,line in enumerate(f,1):
     if n in wantedpos:
      text=line.decode().rstrip('\r\n');temporal[wantedpos[n]]=(text.rsplit(',',2)[-2],int(text.split(',',1)[0]))
 for x in cases:
  orig=original[x['id']];ref=int(orig['reference']['reference_class']=='attack');ck(x['R1']==ref,'R1 unchanged');ck(x['source_row_sha256']==rawhashes[x['id']],'Raw row hash');ck((x['time_label'],x['source_csv_time'])==temporal[x['id']],'Independent original CSV row/time label')
  phase=x['time_label'];ck(x['R3']==(0 if phase=='false_positive' else 1),'Published phase binary mapping');ck(x['R2_T']==(1 if ref else (0 if phase=='false_positive' else None)),'Conservative negative quarantine');ck(x['R2_T'] is None or x['R2_T']==ref,'No relabeling in R2 intersection');ck(x['scenario']==orig['scenario'] and x['cohort']==orig['cohort'],'No cohort/scenario change')
 for name,h in summary['files_sha256'].items():ck(hashlib.sha256((O/name).read_bytes()).hexdigest()==h,'Output hash')
 result={'status':'passed','checks_passed':checks,'cases':len(cases),'independent_raw_and_csv_joins':True,'R1_modified':False,'models_queried':False,'final_test_performance_queried':False};(O/'verificacion-sensibilidades-v01.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result))
if __name__=='__main__':main()
