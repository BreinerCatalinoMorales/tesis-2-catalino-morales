"""Contract and persistence checks; no new efficacy experiment or LLM calls."""
from pathlib import Path
import json, uuid, concurrent.futures, copy, sqlite3
from contextlib import nullcontext
from triage_service import Engine, Invalid, parse_request

O=Path(__file__).resolve().parent
def main():
    checks=[]
    def ck(value,name):
        assert value,name
        checks.append(name)
    tmp=O.parents[3]/'work/n8n-tests'/('contract-'+uuid.uuid4().hex)
    tmp.mkdir(parents=True)
    with nullcontext(tmp) as tmp:
        e=Engine(Path(tmp)/'records.sqlite')
        cases=json.loads((O/'casos-demostracion-v01.json').read_text(encoding='utf-8'))
        for body in cases:
            status,result=e.process(body); ck(status==200 and result['human_review_required'] and not result['containment_executed'],body['event_id']+' contract')
            ck(result['results']['llm']['status']=='unavailable' and result['results']['llm']['decision']=='revision',body['event_id']+' disabled llm')
        body=cases[0]; status,a=e.process(body); ck(status==200 and a['replayed'],'exact retry')
        ck(Engine(e.db).process(body)[1]['replayed'],'restart persistence')
        changed=copy.deepcopy(body); changed['alert']['description']+=' changed'
        ck(e.process(changed)[0]==409,'same ID different content')
        new=copy.deepcopy(body);new['event_id']='parallel-id'
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool: results=list(pool.map(lambda _:e.process(new),range(6)))
        ck(sum(not x[1]['replayed'] for x in results)==1,'concurrent duplicate serialized')
        ck(len({x[1]['input_sha256'] for x in results})==1,'parallel same input')
        bads=[]
        for mutate in [lambda x:x.update(reference_class=0),lambda x:x.update(format='unknown'),lambda x:x.update(event_id='../file'),lambda x:x.update(methods=['execute']),lambda x:x['alert'].update(level=float('nan')),lambda x:x['alert'].update(log='x'*6001),lambda x:x['alert']['structured'].update(reference_class=0),lambda x:x['alert'].update(domain_shapes={'d':{'x':0}})]:
            b=copy.deepcopy(body);mutate(b);bads.append(b)
        for i,b in enumerate(bads):
            try: parse_request(b)
            except (Invalid,ValueError,TypeError): ck(True,'invalid rejected '+str(i))
            else: raise AssertionError('invalid accepted '+str(i))
        with sqlite3.connect(e.db) as c: ck(c.execute('select count(*) from events').fetchone()[0]==len(cases)+1,'one stored record per accepted ID')
    report={'status':'passed','checks':len(checks),'checks_passed':checks,'llm_calls':0,'scope':'local service contract; n8n execution verified separately'}
    (O/'verificacion-servicio-v01.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report))
if __name__=='__main__':main()
