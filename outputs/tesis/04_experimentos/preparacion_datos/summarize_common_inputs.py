from prepare_common_inputs import *

def main():
 rows=[json.loads(s) for s in (OUT/'indice-evaluador-v01.jsonl').read_text(encoding='utf-8').splitlines()]
 flags=[];support=Counter()
 for row in rows:
  peers=[x for x in rows if x['cohort']==row['cohort'] and x['partition'] in ('development','validation')]
  if row['partition']=='validation':peers=[x for x in peers if x['partition']=='development']
  if row['partition']=='development':peers=[]
  flag={'id':row['id'],'cohort':row['cohort'],'partition':row['partition'],'comparison_scope':'development for validation; development+validation for final_test; none for development'}
  for key in ['normalized_hash','template_hash']:flag[key+'_seen_earlier_partition']=any(x[key]==row[key] for x in peers)
  flags.append(flag)
  if row['partition']=='final_test':
   for key in ['normalized_hash','template_hash']:
    status='seen' if flag[key+'_seen_earlier_partition'] else 'novel'
    support[(row['cohort'],key,status,row['reference_class'])]+=1
 (OUT/'marcas-solapamiento-evaluador-v01.jsonl').write_text(''.join(canonical(f)+'\n' for f in flags),encoding='utf-8')
 r={'final_test_support':[{'cohort':k[0],'criterion':k[1],'status':k[2],'reference_class':k[3],'cases':n} for k,n in sorted(support.items())],'scope':'Exploratory sensitivity subset; no reselection, no new population weights, not replacement of frozen benchmark','selection_changed':False,'labels_used_to_define_transform':False}
 (OUT/'soporte-novedad-v01.json').write_text(json.dumps(r,ensure_ascii=False,indent=2),encoding='utf-8')
 print(json.dumps(r,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
