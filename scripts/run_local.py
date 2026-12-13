"""Portable loopback launcher. Runtime state stays under ignored work/."""
from pathlib import Path
import argparse,os,secrets,shutil,subprocess,sys,time,json,urllib.request
ROOT=Path(__file__).resolve().parents[1]
def ready(url):
 try:
  with urllib.request.urlopen(url,timeout=2) as r:return r.status==200
 except Exception:return False
def main():
 p=argparse.ArgumentParser();p.add_argument('--llm',action='store_true');p.add_argument('--without-n8n',action='store_true');a=p.parse_args();os.chdir(ROOT)
 runtime=ROOT/'work';runtime.mkdir(exist_ok=True);env=os.environ.copy()
 env.update(N8N_USER_FOLDER=str(runtime/'n8n-user'),N8N_LISTEN_ADDRESS='127.0.0.1',N8N_HOST='127.0.0.1',N8N_PORT='5679',N8N_PROTOCOL='http',N8N_EDITOR_BASE_URL='http://127.0.0.1:5679',N8N_WEBHOOK_URL='http://127.0.0.1:5679/',N8N_DIAGNOSTICS_ENABLED='false',N8N_VERSION_NOTIFICATIONS_ENABLED='false',N8N_TEMPLATES_ENABLED='false',N8N_PERSONALIZATION_ENABLED='false',N8N_SECURE_COOKIE='false',N8N_CONCURRENCY_PRODUCTION_LIMIT='1',N8N_PYTHON_ENABLED='false',N8N_RUNNERS_MODE='external',N8N_RUNNERS_BROKER_PORT='5680',N8N_SSRF_PROTECTION_ENABLED='true',N8N_SSRF_ALLOWED_IP_RANGES='127.0.0.1/32',DO_NOT_TRACK='1',NODES_INCLUDE=json.dumps(['n8n-nodes-base.'+n for n in ['webhook','httpRequest','respondToWebhook','if','set','merge','stickyNote']]))
 token=runtime/'runner-token.txt'
 if not token.exists():token.write_text(secrets.token_urlsafe(40),encoding='utf-8')
 env['N8N_RUNNERS_AUTH_TOKEN']=token.read_text(encoding='utf-8').strip();children=[];logs=[]
 def start(name,cmd):
  log=(runtime/(name+'.log')).open('a',encoding='utf-8');logs.append(log);proc=subprocess.Popen(cmd,cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0);children.append(proc);print(name+': PID '+str(proc.pid),flush=True)
 try:
  if not ready('http://127.0.0.1:8765/health'):
   cmd=[sys.executable,'-u','outputs/tesis/04_experimentos/integracion_n8n_v02/orchestrator_service.py','--db',str(runtime/'events.sqlite')]
   if a.llm:cmd.append('--llm')
   start('api',cmd)
  if not a.without_n8n and not ready('http://127.0.0.1:5679/healthz'):
   node=shutil.which('node');entry=ROOT/'node_modules/n8n/bin/n8n'
   if not node or not entry.exists():raise RuntimeError('Install Node.js and run npm install, or use --without-n8n with an existing instance.')
   start('n8n',[node,str(entry),'start'])
  if not ready('http://127.0.0.1:8787/api/health'):start('console',[sys.executable,'-u','outputs/tesis/08_consola_soc/server.py','--db',str(runtime/'console.sqlite')])
  print('Console http://127.0.0.1:8787/ | n8n http://127.0.0.1:5679/ | API http://127.0.0.1:8765/health',flush=True)
  print('First use: complete n8n owner setup, import and publish workflow. Ctrl+C stops only children started here.',flush=True)
  while True:
   if any(p.poll() is not None for p in children):raise RuntimeError('A process exited. Inspect work/*.log.')
   time.sleep(1)
 except KeyboardInterrupt:pass
 finally:
  for p in children:
   if p.poll() is None:p.terminate()
  for p in children:
   try:p.wait(timeout=10)
   except subprocess.TimeoutExpired:p.kill()
  for log in logs:log.close()
if __name__=='__main__':main()
