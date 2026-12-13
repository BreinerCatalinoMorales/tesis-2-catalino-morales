"""Context-aware features and policies, using only common observable inputs."""
from pathlib import Path
import sys,json,copy,math
sys.path.insert(0,str((Path(__file__).parent.parent/'modelos').resolve()))
import triage_core as base
from triage_core import Pipeline,FeatureUnion,FunctionTransformer,DictVectorizer,TfidfVectorizer,MaxAbsScaler,RandomForestClassifier,LogisticRegression,rates
def focal(v):
 a=copy.deepcopy(v['alert']);s=json.dumps(a);a['domain_shapes']={k:z for k,z in v['domain_shapes'].items() if k in s};return a
def prior(v,p):
 a=copy.deepcopy(p['alert']);s=json.dumps(a);a['domain_shapes']={k:z for k,z in v['domain_shapes'].items() if k in s};return a
def texts(views):return [json.dumps(v,ensure_ascii=False,sort_keys=True) for v in views]
def features(views):
 out=[]
 for v in views:
  d={'focal.'+k:z for k,z in base.features([focal(v)])[0].items()};d['context_count']=v['context_count']
  for i,p in enumerate(v['prior_alerts']):
   d[f'prior.{i}.seconds_before']=p['seconds_before']
   d.update({f'prior.{i}.'+k:z for k,z in base.features([prior(v,p)])[0].items()})
  out.append(d)
 return out
def category(views,field):return base.category([focal(v) for v in views],field)
def build(kind,params):
 if kind.startswith('control_'):transform=Pipeline([('category',FunctionTransformer(category,kw_args={'field':kind.removeprefix('control_')})),('vectorizer',DictVectorizer(sparse=False))])
 else:transform=FeatureUnion([('text',Pipeline([('observable',FunctionTransformer(texts)),('tfidf',TfidfVectorizer(ngram_range=(1,2),max_features=5000,sublinear_tf=True,token_pattern=r'(?u)\b\w+\b'))])),('structured',Pipeline([('observable',FunctionTransformer(features)),('dict',DictVectorizer()),('scale',MaxAbsScaler())]))])
 clf=RandomForestClassifier(n_estimators=200,random_state=20261020,n_jobs=1,**params) if kind=='random_forest' else LogisticRegression(max_iter=3000,solver='liblinear',random_state=20261020,**params)
 return Pipeline([('features',transform),('classifier',clf)])
def rule(v,kind):
 a,why=base.rule(focal(v),kind)
 if kind!='explicit':return a,why
 previous=[base.rule(prior(v,p),'explicit') for p in v['prior_alerts']]
 if a=='investigar':return a,'focal:'+why
 if any(x=='investigar' for x,_ in previous):return ('revision','prior_threat_cue_blocks_discard') if a=='descartar' else ('investigar','prior_threat_cue')
 return a,'focal:'+why
