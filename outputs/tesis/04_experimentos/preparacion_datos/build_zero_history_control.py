"""Paired input ablation: same context interface, mask history, never infer."""
from pathlib import Path
import json,copy,hashlib,re
from context_contract import budget
from prepare_common_inputs import canonical
from build_context_inputs import norm_window
R=Path('outputs/tesis');SOURCE=R/'03_datos/entradas_contexto_presupuesto';OUT=R/'03_datos/control_contexto_vacio'
def main():
 OUT.mkdir(exist_ok=True);assert not (OUT/'manifiesto-control-v01.json').exists()
 counts={};hashes={};unchanged=0;maximum=0;checks=0
 focals={x['id']:x['input'] for x in map(json.loads,(R/'03_datos/viabilidad/paneles-referencia-v01.jsonl').read_text(encoding='utf-8').splitlines())}
 for src in sorted(SOURCE.glob('*-v01.jsonl')):
  if src.name.startswith('procedencia'):continue
  result=[];c={'cases':0,'with_history_in_context_condition':0,'identical_empty_history_input':0}
  for line in src.read_text(encoding='utf-8').splitlines():
   r=json.loads(line);v=norm_window(focals[r['id']],[])
   # Recompute shapes from focal alone, avoiding any indirect history attribute.
   assert v['alert']==r['input']['alert'];assert set(v)==set(r['input']);assert budget(v)<=8192;checks+=3
   c['cases']+=1;c['with_history_in_context_condition']+=bool(r['input']['context_count']);maximum=max(maximum,budget(v))
   if not r['input']['context_count']:assert canonical(v)==canonical(r['input']);c['identical_empty_history_input']+=1;unchanged+=1;checks+=1
   result.append({'id':r['id'],'input':v})
  dst=OUT/src.name;dst.write_text(''.join(canonical(x)+'\n' for x in result),encoding='utf-8');hashes[dst.name]=hashlib.sha256(dst.read_bytes()).hexdigest();counts[src.name]=c
 manifest={'role':'Unexecuted paired zero-history input control for frozen context configurations','condition':'Same focal, schema, prompt, model and inference parameters; only observable prior history and dependent shapes removed','files_sha256':hashes,'by_file':counts,'identical_inputs_can_reuse_response_by_identical_request_hash':unchanged,'maximum_conservative_budget':maximum,'checks_passed':checks,'models_queried':False,'final_test_executed':False,'analysis':'Primary context ablation must use identical frozen context configuration in both inputs. Original isolated-vs-context pipelines remain descriptive, not causal context attribution.'}
 (OUT/'manifiesto-control-v01.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(manifest,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
