"""Join published temporal labels by independently checked original sequence."""
from pathlib import Path
from collections import defaultdict,Counter
import json,hashlib,zipfile,datetime
from prepare_common_inputs import PART,canonical
R=Path('outputs/tesis');O=R/'03_datos/sensibilidades';RAW=Path('work/ait-audit/ait_ads-verified.zip');CSV=Path('work/ait-audit/alerts_csv.zip')
ATTACK={'cracking','dirb','dnsteal','network_scans','privilege_escalation','reverse_shell','service_scans','service_stop','webshell','wpscan'}
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def temporal_reference(phase):return 0 if phase=='false_positive' else (1 if phase in ATTACK else None)
def conservative_reference(r1,phase):return 1 if r1 else (0 if phase=='false_positive' else None)
def parse(line):
 # Official CSV is not quoted; descriptions may contain commas. Other 5 fields do not.
 fields=line.decode('utf-8').rstrip('\r\n').rsplit(',',5);assert len(fields)==6
 time_name,ip,host,short,phase,event=fields;stamp,name=time_name.split(',',1)
 return {'time':int(stamp),'description':name,'ip':ip,'host':host,'short':short,'phase':phase,'event':event}
def main():
 assert not (O/'resumen-sensibilidades-v01.json').exists(),'Preserve completed preparation'
 plan=json.loads((O/'plan-sensibilidades-v01.json').read_text(encoding='utf-8'))
 for name,h in plan['inputs_sha256'].items():assert digest(Path(name))==h,name
 panel=[json.loads(s) for s in (R/'03_datos/viabilidad/paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines()];wanted=defaultdict(dict)
 for x in panel:wanted[x['reference']['raw_file']][int(x['reference']['raw_line'])]=x
 output=[];audit={};counts=defaultdict(Counter);checked=0;comma_names=0
 with zipfile.ZipFile(RAW) as rawzip,zipfile.ZipFile(CSV) as csvzip:
  for scenario in PART:
   with csvzip.open('alerts_csv/'+scenario+'_alerts.txt') as csvfile:
    assert next(csvfile).decode().strip()=='time,name,ip,host,short,time_label,event_label';stats=Counter()
    for detector in ['wazuh','aminer']:
     member=scenario+'_'+detector+'.json'
     for n,line in enumerate(rawzip.open(member),1):
      raw=json.loads(line);t=parse(next(csvfile));expected=raw['AnalysisComponent']['AnalysisComponentName'] if detector=='aminer' else raw['rule']['description'];expected=expected if detector=='aminer' or expected.startswith('Suricata: ') else 'Wazuh: '+expected
      ip=raw['AMiner']['ID'] if detector=='aminer' else raw['agent']['ip']
      assert t['description']==expected and t['ip']==ip,(member,n,'sequence mismatch');checked+=1;stats[detector+'_rows']+=1;comma_names+=',' in expected
      if n not in wanted[member]:continue
      x=wanted[member][n];co=x['cohort'];ref=x['reference'];ident=hashlib.sha256(line).hexdigest()[:20] if ref['detector']=='suricata' else hashlib.sha256((member+':'+str(n)).encode()+line).hexdigest()[:24];assert ident==x['id']
      r1=int(ref['reference_class']=='attack');r2=conservative_reference(r1,t['phase']);r3=temporal_reference(t['phase']);row={'id':ident,'cohort':co,'scenario':scenario,'partition':PART[scenario],'R1':r1,'R2_T':r2,'R3':r3,'time_label':t['phase'],'source_csv_time':t['time'],'source_csv':'alerts_csv/'+scenario+'_alerts.txt','raw_file':member,'raw_line':n,'source_row_sha256':hashlib.sha256(line).hexdigest(),'R2_reason':'retained_R1_positive' if r1 else ('retained_no_published_attack_phase' if r2==0 else 'quarantined_negative_in_attack_phase_or_unverified_time')}
      output.append(row);s=counts[co+'|'+PART[scenario]];s['cases']+=1;s['R1_positive']+=r1;s['R1_negative']+=not r1;s['R2_retained']+=r2 is not None;s['R2_quarantined_negatives']+=r2 is None;s['R3_covered']+=r3 is not None;s['R3_changed_from_R1']+=r3 is not None and r3!=r1;s['R1_positive_R3_negative']+=r1==1 and r3==0;s['R1_negative_R3_positive']+=r1==0 and r3==1
    assert next(csvfile,None) is None,(scenario,'CSV has extra rows');audit[scenario]=dict(stats);print('ALIGNED',scenario,dict(stats),flush=True)
 assert len(output)==len(panel)==2696
 p=O/'referencias-sensibilidad-v01.jsonl';p.write_text(''.join(canonical(x)+'\n' for x in output),encoding='utf-8');result={'registered_policy':'01_planificacion/enmienda-sensibilidades-v01.md','completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'cases':len(output),'all_original_records_sequence_checked':checked,'descriptions_with_commas_handled':comma_names,'source_audit':audit,'by_cohort_partition':{k:dict(v) for k,v in counts.items()},'files_sha256':{p.name:digest(p)},'plan_sha256':digest(O/'plan-sensibilidades-v01.json'),'R1_modified':False,'models_queried':False,'final_test_performance_queried':False,'limitations':['R2-T is temporal-conflict exclusion, not an independent sufficiency review','R3 is a scenario-level time proxy, not operational truth','Preparation of final references does not query final model performance']}
 (O/'resumen-sensibilidades-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
