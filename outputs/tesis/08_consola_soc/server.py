"""Local SOC console. Public observable catalog; one durable manual-analysis queue."""
from pathlib import Path
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from contextlib import contextmanager
import argparse,json,sqlite3,urllib.request,urllib.parse,urllib.error,uuid,threading,time,datetime,hashlib
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
DATA=ROOT/'outputs/tesis/03_datos/entradas_comunes'
N8N_DB=ROOT/'work/n8n-user/.n8n/database.sqlite'
WEBHOOK='http://127.0.0.1:5679/webhook/tesis-triaje-v01'
WORKFLOW='tesisTriajeV01'
def stamp():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def canonical(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
class Console:
 def __init__(self,db):
  self.db=Path(db);self.db.parent.mkdir(parents=True,exist_ok=True);self.lock=threading.Lock();self.wake=threading.Event()
  self.catalog={}
  for cohort in ['HOST-R1','NET-TRACE']:
   for part in ['development','validation','final_test']:
    for line in (DATA/f'{cohort}-{part}-v01.jsonl').read_text(encoding='utf-8').splitlines():
     row=json.loads(line);key=cohort+':'+row['id']
     assert key not in self.catalog
     self.catalog[key]={'id':key,'source_id':row['id'],'cohort':cohort,'partition':part,'input':row['input']}
  assert len(self.catalog)==2696
  with self.connect() as c:
   c.execute('PRAGMA journal_mode=WAL')
   c.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, alert_id TEXT NOT NULL,event_id TEXT NOT NULL UNIQUE,status TEXT NOT NULL,created TEXT NOT NULL,started TEXT,finished TEXT,request TEXT NOT NULL,response TEXT,error TEXT,execution_id INTEGER,n8n_floor INTEGER NOT NULL)')
   c.execute("UPDATE jobs SET status='error',finished=?,error='El servidor se reinició durante el análisis. El intento se conserva; revise n8n antes de repetirlo.' WHERE status='running'",(stamp(),))
   c.execute('CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY,job_id TEXT NOT NULL,decision TEXT NOT NULL,note TEXT NOT NULL,created TEXT NOT NULL)')
   c.execute('CREATE TABLE IF NOT EXISTS replays (id TEXT PRIMARY KEY,status TEXT NOT NULL,created TEXT NOT NULL,finished TEXT,interval_seconds INTEGER NOT NULL,planned TEXT NOT NULL,next_index INTEGER NOT NULL DEFAULT 0,next_due REAL NOT NULL,error TEXT)')
   c.execute('CREATE TABLE IF NOT EXISTS arrivals (id TEXT PRIMARY KEY,replay_id TEXT NOT NULL,alert_id TEXT NOT NULL,job_id TEXT NOT NULL,arrived TEXT NOT NULL)')
   c.execute("UPDATE replays SET status='stopped',finished=?,error='Reproducción detenida por reinicio del servidor.' WHERE status='running'",(stamp(),))
  self.replay_lock=threading.Lock()
  threading.Thread(target=self.worker,daemon=True).start();self.wake.set()
  threading.Thread(target=self.replay_worker,daemon=True).start()
 @contextmanager
 def connect(self):
  c=sqlite3.connect(self.db,timeout=15);c.row_factory=sqlite3.Row
  try:
   with c:yield c
  finally:c.close()
 def n8n_connect(self):return sqlite3.connect(N8N_DB.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)
 def execution(self,event,floor):
  try:
   with self.n8n_connect() as c:
    row=c.execute('SELECT e.id,e.status,d.data FROM execution_entity e JOIN execution_data d ON d.executionId=e.id WHERE e.id>? AND e.workflowId=? AND instr(d.data,?)>0 ORDER BY e.id DESC LIMIT 1',(floor,WORKFLOW,event)).fetchone()
   if not row:return None
   nodes=[]
   try:
    flat=json.loads(row[2]);result=flat[int(flat[0]['resultData'])];nodes=list(flat[int(result['runData'])].keys())
   except (ValueError,TypeError,KeyError,IndexError):pass
   return {'id':row[0],'status':row[1],'url':f'http://127.0.0.1:5679/workflow/{WORKFLOW}/executions/{row[0]}','executed_nodes':nodes}
  except sqlite3.Error:return None
 def job(self,job_id):
  with self.connect() as c:row=c.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
  if not row:return None
  out=dict(row);out.pop('request')
  out['response']=json.loads(out['response']) if out['response'] else None
  with self.connect() as c:out['reviews']=[dict(r) for r in c.execute('SELECT * FROM reviews WHERE job_id=? ORDER BY rowid DESC',(job_id,))]
  ex=self.execution(out['event_id'],out['n8n_floor'])
  out['execution']=ex;out.pop('n8n_floor')
  if ex and out['execution_id']!=ex['id']:
   with self.connect() as c:c.execute('UPDATE jobs SET execution_id=? WHERE id=?',(ex['id'],job_id))
   out['execution_id']=ex['id']
  return out
 def submit(self,key):
  if key not in self.catalog:return 404,{'error':'Alerta no encontrada.'}
  with self.lock,self.connect() as c:
   old=c.execute("SELECT id FROM jobs WHERE alert_id=? AND status IN ('queued','running') ORDER BY rowid DESC LIMIT 1",(key,)).fetchone()
   if old:return 200,{'job_id':old['id'],'existing':True}
   if c.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]>=20:return 429,{'error':'La cola está llena. Espere a que finalice un análisis.'}
   try:
    with self.n8n_connect() as n:floor=n.execute('SELECT coalesce(max(id),0) FROM execution_entity').fetchone()[0]
   except sqlite3.Error:return 503,{'error':'No se puede acceder al registro local de n8n.'}
   job=uuid.uuid4().hex;event='soc-'+job
   # Only the frozen observable view is sent. Catalog metadata stays outside.
   body={'event_id':event,'format':'normalized-v1','alert':self.catalog[key]['input'],'methods':['rules','ml','llm']}
   c.execute('INSERT INTO jobs(id,alert_id,event_id,status,created,request,n8n_floor) VALUES (?,?,?,?,?,?,?)',(job,key,event,'queued',stamp(),canonical(body),floor))
  self.wake.set();return 202,{'job_id':job,'existing':False}
 def worker(self):
  while True:
   self.wake.wait(1);self.wake.clear()
   with self.connect() as c:
    row=c.execute("SELECT id,request FROM jobs WHERE status='queued' ORDER BY rowid LIMIT 1").fetchone()
    if not row:continue
    job,body=row;c.execute("UPDATE jobs SET status='running',started=? WHERE id=?",(stamp(),job))
   result=None;error=None
   try:
    req=urllib.request.Request(WEBHOOK,data=body.encode('utf-8'),headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=270) as r:result=json.load(r)
    if not result.get('orchestration',{}).get('persisted_record_verified'):raise RuntimeError('n8n no confirmó la lectura del registro persistido.')
    if result.get('event_id')!=json.loads(body)['event_id']:raise RuntimeError('La respuesta no corresponde al identificador enviado.')
   except urllib.error.HTTPError as exc:
    try:detail=json.loads(exc.read().decode('utf-8'))
    except Exception:detail={}
    error='n8n devolvió HTTP '+str(exc.code)+': '+str(detail.get('error',detail.get('message','Solicitud no confirmada.')))
   except Exception as exc:error=type(exc).__name__+': '+str(exc)
   with self.connect() as c:c.execute('UPDATE jobs SET status=?,finished=?,response=?,error=? WHERE id=?',('error' if error else 'completed',stamp(),canonical(result) if result else None,error,job))
   self.wake.set()
 def latest(self):
  with self.connect() as c:rows=c.execute('SELECT j.alert_id,j.id,j.status FROM jobs j JOIN (SELECT alert_id,max(rowid) r FROM jobs GROUP BY alert_id) x ON j.rowid=x.r').fetchall()
  return {r['alert_id']:{'job_id':r['id'],'status':r['status']} for r in rows}
 def listing(self,q):
  latest=self.latest();rows=[]
  search=q.get('q',[''])[0].lower()[:200];det=q.get('detector',[''])[0];part=q.get('partition',[''])[0];state=q.get('status',[''])[0]
  for key,row in self.catalog.items():
   v=row['input'];job=latest.get(key);status=job['status'] if job else 'pending'
   if det and v['detector']!=det or part and row['partition']!=part or state and status!=state:continue
   if search and search not in (key+' '+v['description']+' '+v['log']).lower():continue
   rows.append({'id':key,'detector':v['detector'],'description':v['description'],'level':v['level'],'partition':row['partition'],'status':status,'job_id':job['job_id'] if job else None})
  try:page=max(1,int(q.get('page',['1'])[0]))
  except ValueError:page=1
  size=25;page=min(page,max(1,(len(rows)+size-1)//size))
  counts={'pending':len(self.catalog)-len(latest),'queued':0,'running':0,'completed':0,'error':0}
  for v in latest.values():counts[v['status']]+=1
  return {'items':rows[(page-1)*size:page*size],'page':page,'pages':max(1,(len(rows)+size-1)//size),'filtered':len(rows),'total':len(self.catalog),'counts':counts}
 def detail(self,key):
  if key not in self.catalog:return None
  with self.connect() as c:history=[dict(x) for x in c.execute('SELECT id,status,created,finished,error FROM jobs WHERE alert_id=? ORDER BY rowid DESC LIMIT 20',(key,))]
  return {**self.catalog[key],'history':history}
 def review(self,body):
  if not isinstance(body,dict) or set(body)!={'job_id','decision','note'}:return 400,{'error':'Campos de revisión inválidos.'}
  if body['decision'] not in ['benign','escalate','information'] or not isinstance(body['note'],str) or not 10<=len(body['note'].strip())<=2000:return 400,{'error':'Seleccione una decisión y justifique con 10 a 2000 caracteres.'}
  with self.connect() as c:
   row=c.execute('SELECT status FROM jobs WHERE id=?',(body['job_id'],)).fetchone()
   if not row or row['status']!='completed':return 409,{'error':'Solo puede revisar un análisis finalizado.'}
   item={'id':uuid.uuid4().hex,**body,'note':body['note'].strip(),'created':stamp()}
   c.execute('INSERT INTO reviews VALUES (?,?,?,?,?)',(item['id'],item['job_id'],item['decision'],item['note'],item['created']))
  return 201,item
 def replay_state(self):
  with self.connect() as c:
   row=c.execute('SELECT * FROM replays ORDER BY rowid DESC LIMIT 1').fetchone()
   arrivals=[dict(r) for r in c.execute('SELECT a.*,j.status FROM arrivals a JOIN jobs j ON j.id=a.job_id ORDER BY a.rowid DESC LIMIT 50')]
  run=dict(row) if row else None
  if run:
   run['total']=len(json.loads(run.pop('planned')));run.pop('next_due')
  for a in arrivals:a['description']=self.catalog[a['alert_id']]['input']['description']
  return {'run':run,'arrivals':arrivals,'mode':'public_data_simulation'}
 def start_replay(self,body):
  if not isinstance(body,dict) or set(body)!={'count','interval_seconds','detector'}:return 400,{'error':'Configuración inválida.'}
  n,interval,det=body['count'],body['interval_seconds'],body['detector']
  if type(n)!=int or not 1<=n<=20 or type(interval)!=int or not 5<=interval<=120 or det not in ['','wazuh','aminer','suricata']:return 400,{'error':'Use entre 1 y 20 alertas, intervalo de 5 a 120 segundos y un detector válido.'}
  with self.replay_lock,self.connect() as c:
   if c.execute("SELECT 1 FROM replays WHERE status='running'").fetchone():return 409,{'error':'Ya hay una reproducción activa.'}
   used={r[0] for r in c.execute('SELECT alert_id FROM arrivals')}
   candidates=[k for k,v in self.catalog.items() if v['partition']=='development' and (not det or v['input']['detector']==det)]
   candidates.sort(key=lambda k:(k in used,k))
   planned=candidates[:n]
   if not planned:return 409,{'error':'No hay alertas disponibles.'}
   rid=uuid.uuid4().hex
   c.execute('INSERT INTO replays(id,status,created,interval_seconds,planned,next_due) VALUES (?,?,?,?,?,?)',(rid,'running',stamp(),interval,canonical(planned),time.time()))
  return 201,{'replay_id':rid,'total':len(planned)}
 def stop_replay(self):
  with self.replay_lock,self.connect() as c:c.execute("UPDATE replays SET status='stopped',finished=? WHERE status='running'",(stamp(),))
  return 200,{'status':'stopped','note':'Los análisis ya enviados siguen su curso.'}
 def replay_worker(self):
  while True:
   time.sleep(.5)
   try:
    with self.replay_lock:
     with self.connect() as c:row=c.execute("SELECT * FROM replays WHERE status='running' LIMIT 1").fetchone()
     if not row or time.time()<row['next_due']:continue
     planned=json.loads(row['planned']);key=planned[row['next_index']]
     status,result=self.submit(key)
     if status==429:continue
     with self.connect() as c:
      if status not in [200,202]:
       c.execute("UPDATE replays SET status='error',finished=?,error=? WHERE id=?",(stamp(),result.get('error','Error de envío'),row['id']));continue
      c.execute('INSERT INTO arrivals VALUES (?,?,?,?,?)',(uuid.uuid4().hex,row['id'],key,result['job_id'],stamp()))
      idx=row['next_index']+1
      c.execute('UPDATE replays SET next_index=?,next_due=?,status=?,finished=? WHERE id=?',(idx,time.time()+row['interval_seconds'],'completed' if idx==len(planned) else 'running',stamp() if idx==len(planned) else None,row['id']))
   except Exception as exc:print('Replay error: '+str(exc),flush=True)

def serve(app,port):
 class Handler(BaseHTTPRequestHandler):
  def reply(self,status,obj):
   data=canonical(obj).encode('utf-8');self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
  def do_GET(self):
   url=urllib.parse.urlsplit(self.path);q=urllib.parse.parse_qs(url.query)
   if url.path in ['/','/app.js','/style.css']:
    name={'/':'index.html','/app.js':'app.js','/style.css':'style.css'}[url.path];p=HERE/'dist'/name;data=p.read_bytes()
    self.send_response(200);self.send_header('Content-Type',{'index.html':'text/html; charset=utf-8','app.js':'text/javascript; charset=utf-8','style.css':'text/css; charset=utf-8'}[name]);self.send_header('Content-Length',str(len(data)));self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data);return
   if url.path=='/api/replay':self.reply(200,app.replay_state());return
   if url.path=='/api/alerts':self.reply(200,app.listing(q));return
   if url.path=='/api/alert':
    value=app.detail(q.get('id',[''])[0]);self.reply(200 if value else 404,value or {'error':'Alerta no encontrada.'});return
   if url.path=='/api/job':
    value=app.job(q.get('id',[''])[0]);self.reply(200 if value else 404,value or {'error':'Análisis no encontrado.'});return
   if url.path=='/api/history':
    with app.connect() as c:rows=[dict(r) for r in c.execute('SELECT id,alert_id,status,created,finished,error FROM jobs ORDER BY rowid DESC LIMIT 100')]
    for row in rows:
     alert=app.catalog[row['alert_id']]
     row.update(description=alert['input']['description'],detector=alert['input']['detector'])
    self.reply(200,{'items':rows});return
   if url.path=='/api/health':self.reply(200,{'status':'ok','catalog':len(app.catalog),'mode':'manual_public_replay','version':'v02','port':port});return
   self.reply(404,{'error':'No encontrado.'})
  def do_POST(self):
   if self.path not in ['/api/analyze','/api/review','/api/replay/start','/api/replay/stop']:self.reply(404,{'error':'No encontrado.'});return
   if self.headers.get('Origin') not in [None,f'http://127.0.0.1:{port}',f'http://localhost:{port}']:self.reply(403,{'error':'Origen no permitido.'});return
   try:
    size=int(self.headers.get('Content-Length','0'))
    if not 0<size<=10000:raise ValueError('Tamaño inválido.')
    body=json.loads(self.rfile.read(size))
    if self.path=='/api/review':
     status,result=app.review(body);self.reply(status,result);return
    if self.path=='/api/replay/start':
     status,result=app.start_replay(body);self.reply(status,result);return
    if self.path=='/api/replay/stop':
     if body!={}:raise ValueError('Solicitud inválida.')
     status,result=app.stop_replay();self.reply(status,result);return
    if not isinstance(body,dict) or set(body)!={'alert_id'} or not isinstance(body['alert_id'],str):raise ValueError('Se requiere un identificador de alerta.')
    status,result=app.submit(body['alert_id']);self.reply(status,result)
   except (ValueError,TypeError):self.reply(400,{'error':'Solicitud inválida.'})
  def log_message(self,fmt,*args):print(fmt%args,flush=True)
 ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--port',type=int,default=8787);args=p.parse_args();serve(Console(args.db),args.port)

