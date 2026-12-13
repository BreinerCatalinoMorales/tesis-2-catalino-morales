"""Loopback prototype. Frozen isolated models; no training, labels or containment."""
from pathlib import Path
import sys, json, hashlib, sqlite3, threading, time, datetime, math, re, argparse
from contextlib import contextmanager
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

ROOT = Path(__file__).resolve().parents[4]
E = ROOT / 'outputs/tesis/04_experimentos'
for folder in ['modelos', 'llm_local', 'preparacion_datos']:
    sys.path.insert(0, str(E / folder))
import triage_core as core
import llm_core as llm
from prepare_common_inputs import Normalizer
from build_reference_panels import view as raw_view
import joblib
from threadpoolctl import threadpool_limits

def canonical(v): return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
def digest(v): return hashlib.sha256(canonical(v).encode('utf-8')).hexdigest()
def read(p): return json.loads(p.read_text(encoding='utf-8'))

class Invalid(ValueError): pass

def validate_view(v):
    required = {'detector', 'description', 'level', 'groups', 'log', 'log_truncated', 'structured'}
    if not isinstance(v, dict) or not required <= set(v) or set(v) - llm.ALLOWED:
        raise Invalid('observable_schema')
    if v['detector'] not in ['wazuh', 'aminer', 'suricata']: raise Invalid('detector')
    if not isinstance(v['description'], str) or len(v['description']) > 2000: raise Invalid('description')
    if not isinstance(v['log'], str) or len(v['log']) > 6000: raise Invalid('log')
    if type(v['log_truncated']) is not bool: raise Invalid('log_truncated')
    if v['level'] is not None and (type(v['level']) not in [int, float] or not math.isfinite(v['level']) or not 0 <= v['level'] <= 100): raise Invalid('level')
    if not isinstance(v['groups'], list) or len(v['groups']) > 100 or not all(isinstance(g, str) and len(g) <= 160 for g in v['groups']): raise Invalid('groups')
    if not isinstance(v['structured'], dict): raise Invalid('structured')
    def walk(x, depth=0):
        if depth > 12: raise Invalid('depth')
        if isinstance(x, dict):
            for k, value in x.items():
                if not isinstance(k, str) or k.lower() in llm.FORBIDDEN: raise Invalid('reference_key')
                walk(value, depth+1)
        elif isinstance(x, list):
            for value in x: walk(value, depth+1)
        elif isinstance(x, float) and not math.isfinite(x): raise Invalid('nonfinite')
    walk(v)
    if 'flow_age_seconds' in v and (type(v['flow_age_seconds']) not in [int, float] or v['flow_age_seconds'] < 0): raise Invalid('flow_age')
    shapes = v.get('domain_shapes', {})
    if not isinstance(shapes, dict): raise Invalid('domain_shapes')
    for shape in shapes.values():
        if not isinstance(shape, dict) or set(shape) != {'entropy_floor', 'labels', 'length_upper_bucket', 'max_label_upper_bucket'}: raise Invalid('domain_shape')
        if type(shape['entropy_floor']) is not int or not 0 <= shape['entropy_floor'] <= 16 or type(shape['labels']) is not int or not 1 <= shape['labels'] <= 1000: raise Invalid('domain_shape_value')
        if any(shape[k] not in ['8','16','32','64','128','256','512','1024','over1024'] for k in ['length_upper_bucket','max_label_upper_bucket']): raise Invalid('domain_bucket')
    canonical(v)
    return v

def parse_request(body):
    if not isinstance(body, dict) or set(body) != {'event_id', 'format', 'alert', 'methods'}: raise Invalid('request_schema')
    if not isinstance(body['event_id'], str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}', body['event_id']): raise Invalid('event_id')
    methods = body['methods']
    if not isinstance(methods, list) or not methods or len(methods) != len(set(methods)) or any(m not in ['rules','ml','llm'] for m in methods): raise Invalid('methods')
    if body['format'] == 'normalized-v1': v = body['alert']
    elif body['format'] == 'wazuh-json-v1':
        raw = body['alert']
        if not isinstance(raw, dict) or not isinstance(raw.get('rule'), dict) or not isinstance(raw['rule'].get('description'), str): raise Invalid('wazuh_rule')
        if set(raw) - {'rule','full_log','data','timestamp','agent','manager','id','location','decoder','predecoder'}: raise Invalid('wazuh_keys')
        if not isinstance(raw.get('full_log',''), str) or not isinstance(raw.get('data',{}),dict): raise Invalid('wazuh_fields')
        detector = 'suricata' if 'suricata' in raw['rule'].get('groups',[]) or raw.get('data',{}).get('event_type') else 'wazuh'
        try: v = Normalizer().view(raw_view(raw, detector))
        except (TypeError, ValueError, KeyError, AttributeError): raise Invalid('wazuh_conversion')
    else: raise Invalid('format')
    return validate_view(v), sorted(methods)

class Engine:
    def __init__(self, db, llm_enabled=False):
        self.lock = threading.Lock()
        self.llm_enabled = llm_enabled
        self.db = Path(db); self.db.parent.mkdir(parents=True, exist_ok=True)
        self.selection = read(E/'modelos/ejecucion-v01/seleccion-con-salvaguarda-v02.json')['selection']
        self.prompts = read(E/'llm_local/ejecucion-v01/configuracion-fijada-v01.json')['selection']
        # Verify trusted local model artifacts before deserializing joblib.
        manifest = read(E/'modelos/manifiesto-entrega-v01.json')['files_sha256']
        self.models = {}; pins = {}
        for cohort in ['HOST-R1','NET-TRACE']:
            name = self.selection[cohort]['main']['name']
            rel = f'ejecucion-v01/{cohort}-{name}.joblib'
            p = E/'modelos'/rel
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            if manifest[rel] != h: raise RuntimeError('Frozen model hash mismatch')
            self.models[cohort] = joblib.load(p); pins[rel] = h
        for rel in ['modelos/triage_core.py','llm_local/llm_core.py','modelos/ejecucion-v01/seleccion-con-salvaguarda-v02.json','llm_local/ejecucion-v01/configuracion-fijada-v01.json','preparacion_datos/prepare_common_inputs.py','preparacion_datos/build_reference_panels.py']:
            pins[rel] = hashlib.sha256((E/rel).read_bytes()).hexdigest()
        frozen_plan = read(E/'prueba_reservada/plan-prueba-v01.json')['files_sha256']
        for rel, expected in frozen_plan.items():
            p = ROOT/rel
            if p.is_file() and (p.name in ['triage_core.py','llm_core.py','seleccion-con-salvaguarda-v02.json','configuracion-fijada-v01.json']):
                if hashlib.sha256(p.read_bytes()).hexdigest() != expected: raise RuntimeError('Frozen source/configuration hash mismatch')
        self.provenance = {'version':'prototype-v01','condition':'isolated','model_sha256':pins,'llm_model':llm.MODEL,'llm_digest':llm.DIGEST,'no_fit':True}
        with self.connect() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, request_sha256 TEXT NOT NULL, response TEXT NOT NULL, created_utc TEXT NOT NULL)')

    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.db, timeout=30)
        try:
            c.execute('PRAGMA synchronous=FULL')
            with c: yield c
        finally: c.close()

    def process(self, body):
        v, methods = parse_request(body)
        h = digest(body); event_id = body['event_id']
        # Single-process serialization prevents simultaneous duplicate inference.
        with self.lock, self.connect() as c:
            old = c.execute('SELECT request_sha256,response FROM events WHERE event_id=?',(event_id,)).fetchone()
            if old:
                if old[0] != h: return 409, {'error':'event_id_conflict','event_id':event_id}
                return 200, {**json.loads(old[1]), 'replayed':True}
            started = time.perf_counter(); cohort = 'NET-TRACE' if v['detector']=='suricata' else 'HOST-R1'
            results = {}
            if 'rules' in methods:
                d, why = core.rule(v,'explicit'); results['rules'] = {'decision':d,'reason':why,'status':'ok'}
            if 'ml' in methods:
                cfg = self.selection[cohort]['main']
                with threadpool_limits(limits=1): score = float(self.models[cohort].predict_proba([v])[0,1])
                results['ml'] = {'decision':'investigar' if score >= cfg['threshold'] else 'descartar','score':score,'threshold':cfg['threshold'],'model':cfg['name'],'status':'ok'}
            if 'llm' in methods:
                result = {'decision':'revision','status':'unavailable','reason':'llm_disabled'}
                if self.llm_enabled:
                    try:
                        if llm.api('version',timeout=5).get('version') != '0.40.6': raise RuntimeError('runtime_mismatch')
                        if not any(m['digest']==llm.DIGEST for m in llm.api('tags',timeout=5)['models']): raise RuntimeError('model_mismatch')
                        q = llm.query(v,self.prompts[cohort]['prompt'])
                        result = {'decision':'revision' if q['effective_decision']=='requiere_revision' else q['effective_decision'],'status':'degraded' if 'technical_error' in q else 'ok','record':q}
                    except Exception as exc: result = {'decision':'revision','status':'unavailable','reason':type(exc).__name__+': '+str(exc)}
                results['llm'] = result
            response = {'event_id':event_id,'request_sha256':h,'input_sha256':digest(v),'routing_cohort':cohort,'condition':'isolated','results':results,'human_review_required':True,'containment_executed':False,'replayed':False,'processing_seconds':time.perf_counter()-started,'provenance_sha256':digest(self.provenance)}
            c.execute('INSERT INTO events VALUES (?,?,?,?)',(event_id,h,canonical(response),datetime.datetime.now(datetime.timezone.utc).isoformat()))
            c.commit()  # Persist before acknowledging, including degraded outcomes.
            return 200, response

def serve(engine, port):
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, obj):
            b = canonical(obj).encode('utf-8'); self.send_response(status)
            self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            if self.path == '/health': self.reply(200,{'status':'ok','llm_enabled':engine.llm_enabled,'provenance':engine.provenance})
            else: self.reply(404,{'error':'not_found'})
        def do_POST(self):
            if self.path != '/triage': self.reply(404,{'error':'not_found'}); return
            try:
                n = int(self.headers.get('Content-Length','0'))
                if not 0 < n <= 65536: self.reply(413,{'error':'body_size'}); return
                body = json.loads(self.rfile.read(n),parse_constant=lambda x: (_ for _ in ()).throw(Invalid('nonfinite')))
                status, result = engine.process(body); self.reply(status,result)
            except (Invalid, ValueError, TypeError, KeyError, RecursionError) as exc: self.reply(400,{'error':'invalid_input','detail':str(exc)[:160]})
            except Exception: self.reply(503,{'error':'service_failure','decision':'revision','human_review_required':True})
        def log_message(self, fmt, *args): print(fmt % args, flush=True)
    ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()

if __name__ == '__main__':
    p = argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--port',type=int,default=8765); p.add_argument('--llm',action='store_true'); args=p.parse_args()
    serve(Engine(args.db,args.llm),args.port)
