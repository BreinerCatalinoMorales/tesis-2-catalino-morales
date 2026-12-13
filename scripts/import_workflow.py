"""Import the fixed workflow ID into the same local n8n profile as run_local.py."""
from pathlib import Path
import os,shutil,subprocess
ROOT=Path(__file__).resolve().parents[1]
node=shutil.which('node');entry=ROOT/'node_modules/n8n/bin/n8n'
if not node or not entry.is_file():raise SystemExit('Install Node.js and run npm install first.')
env=os.environ.copy();env['N8N_USER_FOLDER']=str(ROOT/'work/n8n-user')
workflow=ROOT/'outputs/tesis/04_experimentos/integracion_n8n_v02/workflow-webhook-v02.json'
subprocess.run([node,str(entry),'import:workflow','--input',str(workflow)],cwd=ROOT,env=env,check=True)
print('Imported tesisTriajeV01. Start n8n and publish the workflow in the editor.')
