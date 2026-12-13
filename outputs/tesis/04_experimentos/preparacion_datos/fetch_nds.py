import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json,urllib.request,hashlib,time
BASE=Path(os.environ.get('THESIS_AIT_WORKDIR',Path.cwd()/'work/ait-audit')).resolve()
DEST=BASE/'nds';DEST.mkdir(exist_ok=True)
metadata_path=BASE/'nds-13168643-metadata.json'
if not metadata_path.exists():metadata_path.write_bytes(urllib.request.urlopen('https://zenodo.org/api/records/13168643',timeout=30).read())
metadata=json.loads(metadata_path.read_text(encoding='utf-8'))
def fetch(item):
 name=item['key'];p=DEST/name
 for attempt in range(3):
  try:
   if not p.exists() or p.stat().st_size!=item['size']:
    req=urllib.request.Request(item['links']['self'])
    with urllib.request.urlopen(req,timeout=90) as resp,p.open('wb') as f:
     while chunk:=resp.read(1024*1024):f.write(chunk)
   md5=hashlib.md5(p.read_bytes()).hexdigest()
   assert md5==item['checksum'].split(':')[-1],name
   result={'name':name,'bytes':p.stat().st_size,'md5':md5,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
   print('VERIFIED',name,result['bytes'],flush=True);return result
  except Exception:
   if attempt==2:raise
   time.sleep(1)
if __name__=='__main__':
 results=list(ThreadPoolExecutor(max_workers=4).map(fetch,metadata['files']))
 (DEST/'download-manifest.json').write_text(json.dumps({'record':13168643,'files':results},indent=2),encoding='utf-8')
