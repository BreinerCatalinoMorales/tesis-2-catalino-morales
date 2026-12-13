from pathlib import Path
import sys,json,urllib.request,hashlib
root=Path.cwd();sys.path.insert(0,str(root/'outputs/tesis/04_experimentos/llm_local'));import llm_core as llm
out=root/'outputs/tesis/04_experimentos/auditoria_llm_v01'
selection=json.loads((root/'outputs/tesis/04_experimentos/llm_local/ejecucion-v01/configuracion-fijada-v01.json').read_text(encoding='utf-8'))['selection']
ids=['cabc68cf1f28cf7d17befcac','7993275e627617cae01f1e15','00d1f6354a30bff2684d9145']
views={}
for p in (root/'outputs/tesis/03_datos/entradas_comunes').glob('HOST-R1-*-v01.jsonl'):
 for line in p.read_text(encoding='utf-8').splitlines():
  r=json.loads(line)
  if r['id'] in ids:views[r['id']]=r['input']
health=llm.api('version'); tags=llm.api('tags'); assert health['version']=='0.40.6';assert any(m['digest']==llm.DIGEST for m in tags['models'])
records=[]
for id in ids:
 for repeat in range(2):
  q=llm.query(views[id],selection['HOST-R1']['prompt']);q.update(id=id,repeat=repeat+1);records.append(q)
  (out/'repeticiones-controladas.jsonl').write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in records),encoding='utf-8')
  print(json.dumps({'id':id,'repeat':repeat+1,'decision':q['effective_decision'],'errors':q.get('errors'),'request_sha256':q.get('request_sha256')},ensure_ascii=True),flush=True)
(out/'entorno-observado.json').write_text(json.dumps({'version':health,'model':llm.MODEL,'digest':llm.DIGEST,'options':llm.payload(views[ids[0]],selection['HOST-R1']['prompt'])[0]['options'],'note':'Serial direct inference; no webhook calls, no changes to frozen artifacts. Cache state not experimentally controlled.'},indent=2),encoding='utf-8')
