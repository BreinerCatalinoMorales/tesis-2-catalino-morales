"""Observable-only features, explicit policies and class-conditional evaluation."""
import json,re,math
from collections import defaultdict
import numpy as np
from sklearn.pipeline import Pipeline,FeatureUnion
from sklearn.preprocessing import FunctionTransformer,MaxAbsScaler
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier

def family(v):
 if v['detector']=='suricata':return 'network_'+str(v['structured'].get('app_proto','unknown'))
 s=(v['description']+' '+v['log']).lower()
 for key,val in [('audit','audit'),('apache','web'),('dns','dns'),('sshd','ssh'),('sudo','sudo'),('pam:','pam'),('cpu','monitoring')]:
  if key in s:return val
 return 'web' if re.search(r'\b(?:get|post|head) /',s) else 'other'
def texts(views):return [json.dumps(v,sort_keys=True,ensure_ascii=False) for v in views]
def features(views):
 out=[]
 for v in views:
  d={'detector':v['detector'],'description':v['description'],'family':family(v),'level_missing':int(v['level'] is None),'level':float(v['level'] or 0),'log_length':math.log1p(len(v['log'])),'truncated':int(v['log_truncated'])}
  def add(x,path):
   if isinstance(x,dict):
    for k,z in sorted(x.items()):add(z,path+'.'+k)
   elif isinstance(x,list):
    for i,z in enumerate(x):add(z,path+'.'+str(i))
   elif x is not None:
    try:
     f=float(x)
     if math.isfinite(f):d[path]=math.copysign(math.log1p(min(abs(f),1e12)),f)
    except (TypeError,ValueError):
     if len(str(x))<=160:d[path]=str(x)
  add(v['structured'],'structured');add(v.get('domain_shapes',{}),'domain_shapes')
  if 'flow_age_seconds' in v:d['flow_age']=math.log1p(v['flow_age_seconds'])
  for g in v['groups']:d['group='+g]=1
  out.append(d)
 return out
def category(views,field):return [{field:v['detector'] if field=='detector' else family(v) if field=='family' else v['description']} for v in views]
def build(kind,params):
 if kind.startswith('control_'):
  transform=Pipeline([('category',FunctionTransformer(category,kw_args={'field':kind.removeprefix('control_')})),('vectorizer',DictVectorizer(sparse=False))])
 else:
  transform=FeatureUnion([('text',Pipeline([('observable',FunctionTransformer(texts)),('tfidf',TfidfVectorizer(ngram_range=(1,2),max_features=5000,sublinear_tf=True,token_pattern=r'(?u)\b\w+\b'))])),('structured',Pipeline([('observable',FunctionTransformer(features)),('dict',DictVectorizer()),('scale',MaxAbsScaler())]))])
 clf=RandomForestClassifier(n_estimators=200,random_state=20261020,n_jobs=1,**params) if kind=='random_forest' else LogisticRegression(max_iter=3000,solver='liblinear',random_state=20261020,**params)
 return Pipeline([('features',transform),('classifier',clf)])

def rule(v,kind):
 if kind=='always_investigate':return 'investigar','all_alerts'
 if kind=='severity':
  if v['level'] is None:return 'revision','severity_missing'
  return ('investigar','severity_ge_5') if float(v['level'])>=5 else ('descartar','severity_lt_5')
 s=(v['description']+' '+v['log']).lower()
 if re.search(r'nmap|\bscan\b|webshell|insecure connection|/bin/(?:bash|sh)\b|\b(?:wget|curl|netcat|nc -|chmod|base64 -d)\b',s):return 'investigar','explicit_threat_cue'
 if 'sudo' in s or 'changed uid' in s:return 'investigar','privilege_activity'
 if 'dns' in s:
  for shape in v.get('domain_shapes',{}).values():
   if shape['entropy_floor']>=4 and int(shape['max_label_upper_bucket'].replace('over',''))>=32:return 'investigar','dns_shape'
 if re.search(r'denied|authentication failure|failed password',s):return 'investigar','denial_or_auth_failure'
 if 'selinux permission check' in s and 'profile_replace' in s and 'same as current profile' in s:return 'descartar','unchanged_apparmor_profile'
 if ('type=service_start' in s or 'type=service_stop' in s) and 'res=success' in s:return 'descartar','successful_service_lifecycle'
 if 'apt user-agent' in s and 'package management' in s:return 'descartar','package_management_signature'
 return 'revision','insufficient_rule_evidence'

def rates(y,positive,meta,weights):
 y=np.asarray(y);positive=np.asarray(positive,dtype=bool);weights=np.asarray(weights)
 scenarios=[]
 for s in sorted({m['scenario'] for m in meta}):
  mask=np.array([m['scenario']==s for m in meta]);row={'scenario':s,'cases':int(mask.sum())}
  for val,name,correct in [(1,'recall',positive),(0,'correct_discard',~positive)]:
   sub=mask&(y==val);den=weights[sub].sum()
   row[name]=float(weights[sub&correct].sum()/den) if den else None
   row[name+'_support']=int(sub.sum())
  scenarios.append(row)
 def macro(k):
  vals=[s[k] for s in scenarios if s[k] is not None];return float(np.mean(vals)) if vals else None
 return {'macro_recall':macro('recall'),'macro_correct_discard':macro('correct_discard'),'by_scenario':scenarios,'false_negatives_panel':int(((y==1)&~positive).sum()),'discarded_panel':int((~positive).sum())}
