import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor,as_completed
import urllib.request,urllib.error,json,io,zipfile,struct,zlib,hashlib,time,threading
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
SCENARIOS=['fox','harrison','russellmitchell','santos','shaw','wardbeck','wheeler','wilson']
REQUEST_LOCK=threading.Lock()
LAST_REQUEST=0.0

def request(url,start,end):
 global LAST_REQUEST
 for attempt in range(3):
  try:
   with REQUEST_LOCK:
    delay=2-(time.monotonic()-LAST_REQUEST)
    if delay>0:time.sleep(delay)
    LAST_REQUEST=time.monotonic()
   req=urllib.request.Request(url,headers={'Range':f'bytes={start}-{end}'})
   with urllib.request.urlopen(req,timeout=50) as r:
    assert r.status==206,(r.status,start,end)
    assert r.headers['Content-Range'].startswith(f'bytes {start}-{end}/'),r.headers.get('Content-Range')
    data=r.read()
   assert len(data)==end-start+1
   return data
  except urllib.error.HTTPError as exc:
   if exc.code==429:
    delay=max(60,int(exc.headers.get('Retry-After','60')))
    print('RATE_LIMIT_WAIT',delay,'seconds; respecting server response',flush=True)
    while delay>0:time.sleep(min(delay,30));delay-=min(delay,30)
   elif attempt==2:raise
  except Exception:
   if attempt==2:raise
   time.sleep(1)
 raise RuntimeError('Source unavailable after respecting retry policy')

class RemoteIndex(io.RawIOBase):
 def __init__(self,url,size):self.url=url;self.size=size;self.pos=0
 def seekable(self):return True
 def seek(self,offset,whence=0):
  self.pos=offset if whence==0 else self.pos+offset if whence==1 else self.size+offset
  return self.pos
 def tell(self):return self.pos
 def read(self,n=-1):
  if n<0:n=self.size-self.pos
  n=min(n,self.size-self.pos)
  if not n:return b''
  assert n<10_000_000,('Unexpected large central directory read',n)
  data=request(self.url,self.pos,self.pos+n-1);self.pos+=n;return data

def index_scenario(scenario,sizes):
 p=BASE/f'{scenario}-lds-index.json';url=f'https://zenodo.org/records/5789064/files/{scenario}.zip?download=1'
 if not p.exists():
  with zipfile.ZipFile(RemoteIndex(url,sizes[scenario+'.zip'])) as z:
   entries=[{'name':i.filename,'size':i.file_size,'compressed':i.compress_size,'offset':i.header_offset,'crc':i.CRC} for i in z.infolist()]
  p.write_text(json.dumps(entries),encoding='utf-8')
 else:entries=json.loads(p.read_text())
 selected=[];byname={i['name']:i for i in entries}
 for i in entries:
  if i['size'] and i['name'].startswith('labels/'):
   selected.extend([i,byname[i['name'].replace('labels/','gather/',1)]])
 for name in ['dataset.yaml','dataset.yml']:
  if name in byname:selected.append(byname[name])
 print('INDEX',scenario,len(entries),'source members',len(selected),flush=True)
 config=BASE/f'{scenario}-server-config.yaml'
 if not config.exists():
  urllib.request.urlretrieve(f'https://raw.githubusercontent.com/ait-aecid/alert-data-set/ce927ddaeaa674f6909e1de676fa7dc293e393bd/server_configs/{scenario}.yaml',config)
 return [(scenario,url,i) for i in selected]

def fetch(task):
 scenario,url,item=task;dest=BASE/(scenario+'-groundtruth');target=(dest/item['name']).resolve();assert target.is_relative_to(dest.resolve())
 if target.exists() and target.stat().st_size==item['size']:
  data=target.read_bytes()
  if item.get('crc') is not None:assert zlib.crc32(data)&0xffffffff==item['crc']
 else:
  h=request(url,item['offset'],item['offset']+29);sig,ver,flags,method,tm,dt,crc,cs,us,nl,el=struct.unpack('<IHHHHHIIIHH',h);assert sig==0x04034b50
  start=item['offset']+30+nl+el
  comp=request(url,start,start+item['compressed']-1)
  data=zlib.decompress(comp,-15) if method==8 else comp
  assert len(data)==item['size'];assert zlib.crc32(data)&0xffffffff==crc
  target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
 result={'scenario':scenario,'name':item['name'],'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
 print('SOURCE_VERIFIED',scenario,item['name'],len(data),flush=True);return result

if __name__=='__main__':
 mp=BASE/'lds-5789064-metadata.json'
 if not mp.exists():mp.write_bytes(urllib.request.urlopen('https://zenodo.org/api/records/5789064',timeout=30).read())
 metadata=json.loads(mp.read_text());sizes={x['key']:x['size'] for x in metadata['files']}
 tasks=[]
 with ThreadPoolExecutor(max_workers=3) as pool:
  for batch in pool.map(lambda s:index_scenario(s,sizes),SCENARIOS):tasks.extend(batch)
 results=[]
 with ThreadPoolExecutor(max_workers=2) as pool:
  for f in as_completed([pool.submit(fetch,task) for task in tasks]):results.append(f.result())
 (BASE/'all-source-download-manifest.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
 print('ALL_SOURCE_MEMBERS_VERIFIED',len(results),sum(x['bytes'] for x in results),flush=True)
