from pathlib import Path
import collections,csv,json,io,subprocess,hashlib
from datetime import datetime
folder=Path(__file__).resolve().parent
source=folder/'Source'
csv.field_size_limit(5000000)
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
fields=['SystemTime','Computer','EventID','EventRecordID','ProcessGuid','ProcessId','Image','ParentProcessGuid','ParentImage','TargetFilename','CommandLine','DestinationIp','DestinationPort','TargetObject','Details','ImageLoaded','Initiated','Protocol','Label']
hashes={2022:"775aa09a1986281f56faf1a4745575a1ba96343081b542c57ccc6320d4ea6afa",2023:"89aeea485c471b013cb10a2407bd49d62684a22b4278d30fe977705423eb25d9"}
import sys,tempfile
process_test = '--process-test' in sys.argv
holdout = '--holdout' in sys.argv or process_test
for year in (2022,2023):
 groups=collections.defaultdict(dict)
 if process_test:
  prior=set()
  for path in [source/f'holdout-{year}.jsonl',*folder.glob('*.jsonl'),source/'LMD22-Dec02.jsonl']:
   for line in path.open(encoding='utf8'):
    rec=json.loads(line)
    prior.add(tuple(str(rec.get(k,'')) for k in fields[:-1]))
 stats=collections.defaultdict(collections.Counter)
 archive=source/f'LMD-{year}.rar'
 if digest(archive)!=hashes[year]:raise ValueError("Unrecognized archive")
 scratch=tempfile.TemporaryDirectory()
 cache=Path(scratch.name)
 pattern='*870K*.rar' if year==2022 else '*1.75M*.rar'
 subprocess.run(['tar.exe','-xf',str(archive),'-C',str(cache),pattern],check=True)
 nested=next(cache.rglob(pattern))
 proc=subprocess.Popen(['tar.exe','-xOf',str(nested),'*Elements??Labelled?.csv' if year==2022 else '*Labelled?checked.csv'],stdout=subprocess.PIPE)
 stream=io.TextIOWrapper(proc.stdout,encoding='utf-8-sig',errors='replace',newline='')
 reader=csv.reader(stream)
 header=next(reader)
 idx=[header.index(k) for k in fields]
 for ordinal,row in enumerate(reader,1):
  if len(row)!=len(header):continue
  hour=row[idx[0]][:13]
  if holdout:
   if hour[:10] in {'2021-11-30','2021-12-02','2023-12-07','2022-10-11'}:continue
   if process_test and row[idx[2]]!='1':continue
   name=f'process-test-{year}' if process_test else f'holdout-{year}'
  elif year==2022:
   name={'2021-11-30T09':'LMD22-Nov30','2021-12-02T11':'LMD22-Dec02'}.get(hour)
  elif hour=='2023-12-07 11' or (hour=='2022-10-11 10' and row[idx[0]][14:16]<'10'):
   name='LMD23-Dec07-with-control'
  else:continue
  if not name or row[idx[2]] not in {'1','3','5','7','11','13'}:continue
  r=dict(zip(fields,[row[j] for j in idx]))
  label=int(r.pop('Label'))
  assert label in (0,1,2)
  if holdout and not process_test and stats[name][bool(label)]>=1500:continue
  r={k:v for k,v in r.items() if v not in ('','-','0','0.0','NaN','nan')}
  for k in ['ProcessId','DestinationPort']:
   if k in r and r[k].endswith('.0'):r[k]=r[k][:-2]
  if process_test and tuple(str(r.get(k,'')) for k in fields[:-1]) in prior:continue
  key=tuple(r.items())
  if key in groups[name]:
   stats[name]['repeated']+=1
   if groups[name][key]['author_class']!=label:
    groups[name][key]['ground_truth']=None
    stats[name]['conflicts']+=1
   continue
  r.update(Channel='Microsoft-Windows-Sysmon/Operational',TimeCreated=r['SystemTime'],author_class=label,ground_truth=int(label!=0),source_ordinal=ordinal)
  groups[name][key]=r
  stats[name][bool(label)]+=1
 stream.close()
 assert proc.wait()==0 and groups
 scratch.cleanup()
 for name,records in groups.items():
  path=(source if name=="LMD22-Dec02" else folder)/(name+'.jsonl')
  if holdout:path=source/path.name
  data=sorted(records.values(),key=lambda r:r['SystemTime'])
  if holdout and path.exists():raise FileExistsError(path)
  with path.open('w',encoding='utf8',newline='\n') as out:
   for r in data:out.write(json.dumps(r,ensure_ascii=False)+'\n')
  print(name,ordinal,len(data),collections.Counter(x['ground_truth'] for x in data),stats[name],digest(path),flush=True)
