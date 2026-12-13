"""Shared interface for later comparison. Only caller-provided views are scored."""
from pathlib import Path
import json,hashlib
import joblib
from triage_core import rule

class FrozenTriage:
 def __init__(self,cohort,root=None):
  self.root=Path(root) if root else Path(__file__).resolve().parent/'ejecucion-v01'
  selection=json.loads((self.root/'seleccion-con-salvaguarda-v02.json').read_text(encoding='utf-8'))['selection'][cohort]
  self.config=selection['main'];path=self.root/f"{cohort}-{self.config['name']}.joblib"
  assert hashlib.sha256(path.read_bytes()).hexdigest()==selection['model_sha256']
  self.model=joblib.load(path)
 def predict(self,views,method='ml'):
  allowed={'detector','description','level','groups','log','log_truncated','structured','domain_shapes','flow_age_seconds'}
  for view in views:
   if set(view)-allowed:raise ValueError('Pass observable input only; no evaluator metadata or ID.')
  if method in {'always_investigate','severity','explicit'}:return [{'decision':a,'reason':b} for a,b in (rule(v,method) for v in views)]
  if method!='ml':raise ValueError(method)
  scores=self.model.predict_proba(views)[:,1]
  return [{'decision':'investigar' if s>=self.config['threshold'] else 'descartar','score':float(s),'threshold':self.config['threshold'],'score_is_calibrated':False} for s in scores]
