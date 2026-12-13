"""Expose preparation and committed-record lookup around the unchanged v01 engine."""
from pathlib import Path
import sys,json,re,urllib.parse
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE.parent/'integracion_n8n'))
from triage_service import Engine,parse_request,canonical,digest,Invalid

def serve(engine,port=8765):
    class Handler(BaseHTTPRequestHandler):
        def reply(self,status,obj):
            data=canonical(obj).encode('utf-8');self.send_response(status)
            self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if self.path=='/health':self.reply(200,{'status':'ok','version':'orchestration-v02','llm_enabled':engine.llm_enabled,'provenance':engine.provenance});return
            if self.path.startswith('/records/'):
                event_id=urllib.parse.unquote(self.path.removeprefix('/records/'))
                if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,80}',event_id):self.reply(400,{'error':'event_id'});return
                with engine.connect() as c:row=c.execute('SELECT response FROM events WHERE event_id=?',(event_id,)).fetchone()
                self.reply(200,{'found':True,'response':json.loads(row[0])}) if row else self.reply(404,{'found':False,'error':'record_not_found'})
                return
            self.reply(404,{'error':'not_found'})
        def do_POST(self):
            if self.path not in ['/prepare','/triage']:self.reply(404,{'error':'not_found'});return
            try:
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=65536:self.reply(413,{'error':'body_size'});return
                body=json.loads(self.rfile.read(size),parse_constant=lambda _:(_ for _ in ()).throw(Invalid('nonfinite')))
                if self.path=='/prepare':
                    view,methods=parse_request(body)
                    self.reply(200,{'valid':True,'event_id':body['event_id'],'normalized_input':view,'input_sha256':digest(view),'routing_cohort':'NET-TRACE' if view['detector']=='suricata' else 'HOST-R1','methods':methods});return
                status,result=engine.process(body);self.reply(status,result)
            except (Invalid,ValueError,TypeError,KeyError,RecursionError) as exc:self.reply(400,{'error':'invalid_input','detail':str(exc)[:160]})
            except Exception:self.reply(503,{'error':'service_failure','decision':'revision','human_review_required':True})
        def log_message(self,fmt,*args):print(fmt % args,flush=True)
    ThreadingHTTPServer(('127.0.0.1',port),Handler).serve_forever()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--llm',action='store_true');args=p.parse_args()
    serve(Engine(args.db,args.llm))
