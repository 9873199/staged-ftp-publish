import contextlib,ftplib,io,pathlib,socket,threading,time
import pytest
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.ioloop import IOLoop
from pyftpdlib.servers import FTPServer
from pyftpdlib.quarantine import QuarantinePolicy

class ObservedPolicy(QuarantinePolicy):
 def __init__(self,*a,**kw):
  super().__init__(*a,**kw);self.started=threading.Event();self.published=threading.Event();self.discarded=threading.Event();self.sessions=[];self.events=[]
 def on_upload_started(self,s):self.sessions.append(s);self.events.append('started');self.started.set()
 def on_validation_passed(self,s):self.events.append('validated')
 def on_published(self,s,v):self.events.append('published');self.published.set()
 def on_discarded(self,s,reason):self.events.append('discarded');self.discarded.set()
 def on_aborted(self,s,reason):self.events.append('aborted');self.discarded.set()

@contextlib.contextmanager
def live_server(root,policy):
 root.mkdir(exist_ok=True);auth=DummyAuthorizer();auth.add_user('reviewer','local-test-only',str(root),perm='elradfmwMT');loop=IOLoop();instances=[];received=[];clients=[];stop=threading.Event()
 class Handler(FTPHandler):
  authorizer=auth;quarantine_policy=policy
  def __init__(self,*a,**kw):super().__init__(*a,**kw);instances.append(self)
  def on_file_received(self,name):received.append(name);policy.events.append('callback')
 server=FTPServer(('127.0.0.1',0),Handler,ioloop=loop);port=server.socket.getsockname()[1]
 def drive():
  while not stop.is_set():loop.loop(timeout=.02,blocking=False)
 thread=threading.Thread(target=drive,daemon=True);thread.start()
 def client():
  c=ftplib.FTP();c.connect('127.0.0.1',port,timeout=4);c.login('reviewer','local-test-only');clients.append(c);return c
 try:yield client,instances,received
 finally:
  for c in clients:
   with contextlib.suppress(Exception):c.close()
  stop.set();thread.join(3)
  if thread.is_alive():raise RuntimeError('Reviewer server thread failed to stop')
  server.close_all();loop.close()

def put(c,name,data):return c.storbinary('STOR '+name,io.BytesIO(data))
def get(c,name):
 out=io.BytesIO();c.retrbinary('RETR '+name,out.write);return out.getvalue()
def temps(root):return list(root.glob('.pyftpd-quarantine-*'))
def wait_for(predicate):
 deadline=time.monotonic()+3
 while time.monotonic()<deadline:
  if predicate():return True
  threading.Event().wait(.01)
 return False

def test_staging_visible_old_then_publish_after_readonly_validation(tmp_path):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old');seen=[]
 def validate(stream,logical):
  seen.append((stream.read(),logical,stream.writable(),(root/'rules').read_bytes()))
  with pytest.raises(io.UnsupportedOperation):stream.write(b'bad')
  return True
 policy=ObservedPolicy(validate)
 with live_server(root,policy) as (client,_,received):
  a,b=client(),client();data=a.transfercmd('STOR rules');data.sendall(b'new');assert policy.started.wait(2);assert get(b,'rules')==b'old';assert not received;data.close();reply=a.voidresp();assert reply.startswith('226');assert get(b,'rules')==b'new';assert seen==[(b'new','/rules',False,b'old')];assert policy.events.index('published')<policy.events.index('callback');assert not temps(root)

@pytest.mark.parametrize('kind',['false','exception'])
def test_rejected_validation_preserves_original(tmp_path,kind):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old')
 def validate(stream,logical):
  assert stream.read()==b'new'
  if kind=='exception':raise ValueError('synthetic validator failure')
  return False
 policy=ObservedPolicy(validate)
 with live_server(root,policy) as (client,_,received):
  c=client()
  with pytest.raises(ftplib.error_perm) as err:put(c,'rules',b'new')
  assert str(err.value).startswith('550');assert (root/'rules').read_bytes()==b'old';assert not received;assert not temps(root)

@pytest.mark.parametrize('limit,payload,accepted',[(0,b'',True),(3,b'abc',True),(3,b'abcd',False)])
def test_actual_write_limit(tmp_path,limit,payload,accepted):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old');policy=ObservedPolicy(lambda s,n:True,max_bytes=limit)
 with live_server(root,policy) as (client,_,received):
  c=client()
  if accepted:assert put(c,'rules',payload).startswith('226')
  else:
   with pytest.raises((ftplib.error_temp,ftplib.error_perm)):put(c,'rules',payload)
  assert (root/'rules').read_bytes()==(payload if accepted else b'old');assert bool(received)==accepted;assert not temps(root)

def test_same_target_conflict_uses_original_transfer_generation(tmp_path):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old');policy=ObservedPolicy(lambda s,n:True)
 with live_server(root,policy) as (client,_,received):
  a,b=client(),client();da=a.transfercmd('STOR rules');db=b.transfercmd('STOR rules');da.sendall(b'first');db.sendall(b'second');assert wait_for(lambda:len(policy.sessions)==2);da.close();assert a.voidresp().startswith('226');db.close()
  with pytest.raises(ftplib.error_temp) as err:b.voidresp()
  assert str(err.value).startswith('450');assert (root/'rules').read_bytes()==b'first';assert len(received)==1;assert not temps(root)

def test_temp_names_not_accessible_and_appe_rest_denied(tmp_path):
 root=tmp_path/'root';root.mkdir();policy=ObservedPolicy(lambda s,n:True)
 with live_server(root,policy) as (client,_,received):
  a,b=client(),client();data=a.transfercmd('STOR rules');data.sendall(b'private in flight');assert policy.started.wait(2);name=pathlib.Path(policy.sessions[0].tmp_path).name;assert name not in b.nlst();listing=[];b.retrlines('LIST',listing.append);assert not any(name in x for x in listing)
  for operation in [lambda:b.retrbinary('RETR '+name,lambda x:None),lambda:b.delete(name),lambda:put(b,name,b'overwrite'),lambda:b.sendcmd('REST 2'),lambda:b.storbinary('APPE rules',io.BytesIO(b'append'))]:
   with pytest.raises(ftplib.error_perm):operation()
  data.close();assert a.voidresp().startswith('226');assert (root/'rules').read_bytes()==b'private in flight';assert not temps(root)

def test_control_disconnect_before_data_finish_aborts(tmp_path):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old');policy=ObservedPolicy(lambda s,n:True)
 with live_server(root,policy) as (client,_,received):
  a=client();data=a.transfercmd('STOR rules');data.sendall(b'partial');assert policy.started.wait(2);a.sock.shutdown(socket.SHUT_RDWR);a.close();assert policy.discarded.wait(2);data.close();assert (root/'rules').read_bytes()==b'old';assert not received;assert not temps(root)

def test_control_eof_observable_during_validation_must_not_publish(tmp_path):
 root=tmp_path/'root';root.mkdir();(root/'rules').write_bytes(b'old');entered=threading.Event();release=threading.Event();returned=threading.Event()
 def validate(stream,logical):
  assert stream.read()==b'new';entered.set();assert release.wait(3);returned.set();return True
 policy=ObservedPolicy(validate)
 try:
  with live_server(root,policy) as (client,instances,received):
   a=client();data=a.transfercmd('STOR rules');data.sendall(b'new');data.close();assert entered.wait(2);assert len(instances)==1;a.sock.shutdown(socket.SHUT_RDWR);a.close()
   # Non-consuming observation of this fixture's own accepted socket proves EOF exists before validation returns.
   assert wait_for(lambda:instances[0].socket.recv(1,socket.MSG_PEEK)==b'')
   release.set();assert returned.wait(2);assert wait_for(lambda:policy.published.is_set() or policy.discarded.is_set());assert (root/'rules').read_bytes()==b'old','Disconnected control channel published staged contents after EOF was already observable';assert not received;assert not temps(root)
 finally:release.set()
