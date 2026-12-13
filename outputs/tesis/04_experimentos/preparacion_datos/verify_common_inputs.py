"""Regression and artifact invariants for common inputs. No model fitting."""
from prepare_common_inputs import *

def main():
 checks=[]
 def check(name,condition):
  if not condition:raise AssertionError(name)
  checks.append(name)
 def example(log,structured=None):return {'detector':'wazuh','description':'test','level':3,'groups':[],'log':log,'log_truncated':False,'structured':structured or {}}
 a=Normalizer().view(example('Jan 15 01:02:03 host-one sshd[123]: Accepted password for alice from 10.0.0.1 port 55555',{'srcip':'10.0.0.1','dstuser':'alice'}))
 b=Normalizer().view(example('Feb 22 20:03:50 host-two sshd[987]: Accepted password for bob from 192.168.1.5 port 60000',{'srcip':'192.168.1.5','dstuser':'bob'}))
 check('Identity/date/process/user/ephemeral port substitutions invariant',a==b)
 check('IP equality retained across log and structured',a['structured']['srcip'] in a['log'])
 x=Normalizer().view(example('sudo: alice : USER=root ; COMMAND=/bin/rm -rf /root/'))
 check('Root privilege and executable arguments retained','USER=root' in x['log'] and '/bin/rm -rf /root/' in x['log'])
 n=Normalizer();check('Different IPs distinct; repeat equal',n.ip('10.0.0.1')!=n.ip('10.0.0.2') and n.ip('10.0.0.1')=='<IP_PRIVATE_1>')
 check('Service port retained; high port aliased',Normalizer().port(443)==443 and 'PORT_OTHER' in Normalizer().port(55555))
 check('HTTP code id retained, audit event id removed',Normalizer().structured({'id':'400','audit':{'id':'123','uid':'0'}})=={'id':'400','audit':{'uid':'0'}})
 check('DNS payload removed and shape retained','secret' not in canonical(Normalizer().view(example('Jan 15 01:02:03 dnsmasq[1]: query[A] secret.example.com from 10.0.0.1'))))
 report=json.loads((OUT/'auditoria-solapamientos-v01.json').read_text(encoding='utf-8'))
 original={x['id']:x for x in map(json.loads,SOURCE.read_text(encoding='utf-8').splitlines())}
 observed=[];forbidden={'scenario','reference','reference_class','attack_labels','source_lines','source_files','raw_line','raw_file','cohort','partition','event_group_id','source_locations'}
 def keys(v):
  if isinstance(v,dict):return set(v)|set().union(*(keys(x) for x in v.values()))
  if isinstance(v,list):return set().union(*(keys(x) for x in v))
  return set()
 residual={'ipv4':0,'timestamp':0}
 for name,digest in report['files_sha256'].items():
  p=OUT/name;check('SHA256 '+name,hashlib.sha256(p.read_bytes()).hexdigest()==digest)
  cohort,part=name.removesuffix('-v01.jsonl').rsplit('-',1)
  for line in p.read_text(encoding='utf-8').splitlines():
   row=json.loads(line);observed.append(row['id']);src=original[row['id']]
   check('Partition/cohort routing '+row['id'],src['cohort']==cohort and PART[src['scenario']]==part)
   check('Model input top-level allowlist '+row['id'],set(row)=={'id','input'})
   check('Reference fields excluded '+row['id'],not (keys(row['input'])&forbidden))
   check('Deterministic raw-to-view '+row['id'],row['input']==Normalizer().view(src['input']))
   s=canonical(row['input']);residual['ipv4']+=len(IPV4.findall(s));residual['timestamp']+=len(ISO.findall(s))+len(SYSLOG.findall(s))+len(APACHE.findall(s))
 check('All fixed cases exactly once',len(observed)==len(set(observed))==len(original)==2696)
 check('No supported raw IP/date patterns remain',not any(residual.values()))
 result={'status':'passed','cases':len(observed),'checks_passed':len(checks),'regressions':checks[:7],'residual_supported_patterns':residual,'source_sha256':report['source_sha256'],'limits':['Not certified full anonymization of all free text','Message template similarity does not prove leakage','No model quality assessed','Common preceding context not constructed in this isolated-alert stage']}
 (OUT/'verificacion-entradas-v01.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
