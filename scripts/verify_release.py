from pathlib import Path
import hashlib,json
ROOT=Path(__file__).resolve().parents[1]
m=json.loads((ROOT/'docs/procedencia-artefactos.json').read_text(encoding='utf-8'))['files_sha256']
for name,h in m.items():
 p=ROOT/name
 assert p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==h,name
w=json.loads((ROOT/'outputs/tesis/04_experimentos/integracion_n8n_v02/workflow-webhook-v02.json').read_text(encoding='utf-8'));assert w['id']=='tesisTriajeV01'
print('Verified',len(m),'research artifacts and workflow identity. No inference or training.')

release=ROOT/'docs/manifest-release.json'
if release.exists():
 files=json.loads(release.read_text(encoding='utf-8'))['files_sha256']
 for name,h in files.items():
  p=ROOT/name
  assert p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==h,name
 print('Verified',len(files),'distributed files byte for byte.')
