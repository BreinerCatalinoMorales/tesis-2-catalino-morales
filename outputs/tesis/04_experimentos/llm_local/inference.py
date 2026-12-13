"""Use the frozen isolated-alert prompt without receiving evaluator metadata."""
from pathlib import Path
import json,hashlib
from llm_core import query,api,MODEL,DIGEST

class FrozenLLMTriage:
 def __init__(self,cohort,root=None):
  self.root=Path(root) if root else Path(__file__).resolve().parent
  self.plan=json.loads((self.root/'plan-llm-v01.json').read_text(encoding='utf-8'))
  assert hashlib.sha256((self.root/'llm_core.py').read_bytes()).hexdigest()==self.plan['prompt_source_sha256']
  self.fixed=json.loads((self.root/'ejecucion-v01/configuracion-fijada-v01.json').read_text(encoding='utf-8'))
  self.prompt=self.fixed['selection'][cohort]['prompt']
  assert any(m['name']==MODEL and m['digest']==DIGEST for m in api('tags')['models'])
 def predict(self,views):
  return [query(view,self.prompt) for view in views]
