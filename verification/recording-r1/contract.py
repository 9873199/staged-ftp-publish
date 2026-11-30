"""Actual loopback FTP sessions against the frozen source, synthetic files only."""
import argparse,contextlib,ftplib,io,json,logging,pathlib,socket,sys,threading,time,tempfile
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'replay-source'))
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import ThreadedFTPServer
from pyftpdlib.ioloop import IOLoop
logging.getLogger('pyftpdlib').setLevel(logging.CRITICAL)
checks=[]
def check(name,actual,expected):
 row={'name':name,'actual':actual,'expected':expected,'passed':actual==expected};checks.append(row)
 print(('PASS' if row['passed'] else 'FAIL')+' '+name+': '+str(actual),flush=True)
def wait(predicate):
 end=time.monotonic()+5
 while time.monotonic()<end:
  if predicate():return True
  time.sleep(.01)
 return bool(predicate())
@contextlib.contextmanager
def server(name,validator,limit=None,enabled=True):
 root=pathlib.Path(tempfile.mkdtemp(prefix=name+'-',dir=HERE/'cases'))
 auth=DummyAuthorizer();auth.add_user('fixture','local-only',str(root),perm='elradfmwMT')
 received=[];incomplete=[]
 class Handler(FTPHandler):
  authorizer=auth;quarantine_uploads=enabled;upload_validator=staticmethod(validator) if enabled else None
  max_upload_size=limit
  def on_file_received(self,file):received.append(pathlib.Path(file).read_bytes().decode())
  def on_incomplete_file_received(self,file):incomplete.append(file)
 loop=IOLoop();srv=ThreadedFTPServer(('127.0.0.1',0),Handler,ioloop=loop)
 port=srv.socket.getsockname()[1]
 t=threading.Thread(target=lambda:srv.serve_forever(timeout=.01,blocking=True,handle_exit=False),daemon=True);t.start()
 clients=[]
 def connect():
  c=ftplib.FTP(timeout=5);c.connect('127.0.0.1',port);c.login('fixture','local-only');clients.append(c);return c
 try:yield root,connect,received,incomplete
 finally:
  for c in clients:c.close()
  srv.close_all();t.join(5);loop.close()
  assert not t.is_alive(),'Fixture server failed to stop'
def outcome(c,command,data):
 try:return c.storbinary(command,io.BytesIO(data))[:3]
 except ftplib.all_errors as e:return str(e)[:3]
def temps(root):return list(root.glob('.pyftpdlib-upload-*'))
def run_basic():
 seen=[]
 def validator(f,name):seen.append([name,f.read().decode(),f.writable()]);return True
 with server('success',validator) as (root,connect,received,_):
  target=root/'rules';target.write_bytes(b'old');c=connect()
  check('normal success response',outcome(c,'STOR rules',b'new'),'226')
  check('published bytes',target.read_text(),'new')
  check('read-only validator and logical name',seen,[['/rules','new',False]])
  check('successful callback follows publication',wait(lambda:received==['new']),True)
  check('successful staging cleanup',len(temps(root)),0)
  check('APPE refused',outcome(c,'APPE rules',b'x'),'502')
  c.sendcmd('REST 1');check('nonzero REST refused',outcome(c,'STOR rules',b'x'),'501')
 for name,validator in [('reject',lambda f,n:False),('exception',lambda f,n:1/0)]:
  with server(name,validator) as (root,connect,received,_):
   target=root/'rules';target.write_bytes(b'old')
   check(name+' response',outcome(connect(),'STOR rules',b'new'),'550')
   check(name+' keeps original',target.read_text(),'old')
   check(name+' no success callback',received,[])
   check(name+' cleanup',len(temps(root)),0)
 with server('limit',lambda f,n:True,limit=4) as (root,connect,received,_):
  target=root/'rules';target.write_bytes(b'old')
  check('actual bytes limit',outcome(connect(),'STOR rules',b'too-large'),'552')
  check('limit keeps old file',target.read_text(),'old')
 with server('disabled',None,enabled=False) as (root,connect,received,_):
  check('policy disabled compatibility',outcome(connect(),'STOR rules',b'legacy'),'226')
  check('legacy content',(root/'rules').read_text(),'legacy')
 with server('visibility',lambda f,n:True) as (root,connect,received,_):
  target=root/'rules';target.write_bytes(b'old');c=connect();observer=connect();c.voidcmd('TYPE I')
  channel=c.transfercmd('STOR rules');channel.sendall(b'partial')
  assert wait(lambda:len(temps(root))==1)
  name=temps(root)[0].name
  check('NLST hides staging',name in observer.nlst(),False)
  try:observer.retrbinary('RETR '+name,lambda d:None);code='accepted'
  except ftplib.error_perm as e:code=str(e)[:3]
  check('RETR staging denied',code,'550')
  try:observer.delete(name);code='accepted'
  except ftplib.error_perm as e:code=str(e)[:3]
  check('DELE staging denied',code,'550')
  check('STOR staging denied',outcome(observer,'STOR '+name,b'overwrite'),'550')
  c.putcmd('ABOR');check('partial transfer abort first response',c.getline()[:3],'426');check('partial abort second response',c.getline()[:3],'226')
  channel.close();check('abort leaves old file',target.read_text(),'old');check('abort cleanup',wait(lambda:not temps(root)),True)

def run_cancel():
 for kind in ['disconnect','abort']:
  entered=threading.Event();release=threading.Event();observed=[]
  def validator(f,name):
   observed.append(f.read().decode());entered.set();assert release.wait(5);return True
  with server('during-validation-'+kind,validator) as (root,connect,received,incomplete):
   target=root/'rules';target.write_bytes(b'old');c=connect();observer=connect();c.voidcmd('TYPE I')
   channel=c.transfercmd('STOR rules');channel.sendall(b'new');channel.close()
   assert entered.wait(5),'Validation never reached'
   check(kind+' old file while validating',target.read_text(),'old')
   check(kind+' no early success callback',received,[])
   # Real control traffic while the actual validator is executing.
   if kind=='disconnect':c.sock.shutdown(socket.SHUT_RDWR);c.close()
   else:c.putcmd('ABOR')
   time.sleep(.15);release.set()
   assert wait(lambda:bool(received or incomplete)),'Transfer failed to finish'
   actual=target.read_text()
   check(kind+' during validation keeps original',actual,'old')
   check(kind+' during validation no success callback',received,[])
   if kind=='abort':
    replies=[c.getline(),c.getline()]
    check('ABOR pending validation has no transfer success',any(x.startswith('226 Transfer complete') for x in replies),False)
   check(kind+' temporary files cleaned',wait(lambda:not temps(root)),True)

if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['basic','cancel']);ap.add_argument('--output');args=ap.parse_args()
 (run_basic if args.mode=='basic' else run_cancel)()
 report={'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks)}
 if args.output:pathlib.Path(args.output).write_text(json.dumps(report,indent=2))
 print('Summary:',report['passed'],'passed,',report['failed'],'failed')
 sys.exit(bool(report['failed']))
