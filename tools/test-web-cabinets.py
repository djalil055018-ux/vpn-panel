"""Compiled Next application against fake HTTPS services, no production secrets."""
import json,os,ssl,subprocess,sys,time
from pathlib import Path
from threading import Thread
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from html.parser import HTMLParser
from urllib.request import Request,build_opener,HTTPRedirectHandler
from urllib.error import HTTPError
from urllib.parse import urlsplit,parse_qs

KEY='f'*48;OWNER='vpa1_'+'a'*43;ADMIN='vpa1_'+'b'*43;SELLER='s'*64
state={'claim':None,'posts':[],'patches':[],'queries':[],'revoked':False,'unavailable':False,'owner_patches':[]}
shop={'id':1,'name':'Store & <fixture>','slug':'shop-a','status':'ACTIVE','cabinet_url':'https://fixture.example/seller/shop-a','purchase_url':'https://t.me/fixture_bot?start=store_shop-a','owner_share_bps':5000,'seller_share_bps':5000,'telegram_id':'900000001'}
plans=[{'id':1,'name':'Fixture 30','days':30,'devices':2,'traffic_gb':0,'rub':301,'stars':202,'version':1,'custom':True}]
report={'sales':[{'id':1,'currency':'RUB','scale':100,'gross':30100,'owner':15050,'seller':15050,'status':'CREDITED','paid_at':'2026-11-22T00:00:00Z','available_at':'2026-11-29T00:00:00Z','buyer':{'name':'Fixture buyer','telegram_id':'900000002'},'plan':'Fixture 30','days':30}],
 'balances':[{'currency':'RUB','scale':100,'earned':15050,'held':15050,'paid':0,'reserved':0,'available':0}],'total':1,'page':0,'size':25}

class Handler(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def response(self,code,body):
  self.send_response(code);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(json.dumps(body).encode())
 def do_GET(self):
  path=urlsplit(self.path).path;state['queries'].append(self.path)
  if path=='/api/v1/admin/me':
   role='owner' if self.headers.get('Authorization')=='Bearer '+OWNER else 'admin'
   return self.response(200,{'id':'fixture-session','expires_at':'2090-01-01T00:00:00Z','account':{'id':'00000000-0000-4000-8000-000000000001','username':'fixture','role':role,'enabled':True}})
  if path.startswith('/api/internal/pauk/'):
   assert self.headers.get('X-Pauk-Store-Directory-Key')==KEY
   if state['unavailable']:return self.response(503,{})
  if path=='/api/internal/pauk/store-directory':
   if 'store=' in self.path:return self.response(200,{'shop':shop,'clients':[],'total':0,'page':0,'size':12})
   return self.response(200,{'shops':[{**shop,'owner_id':'900000001','client_count':1}],'total':1,'page':0,'size':12})
  if path=='/api/internal/pauk/seller-admin/by-slug/shop-a':return self.response(200,{'shop':shop})
  if path=='/api/internal/pauk/seller-admin/1':return self.response(200,{'shop':shop,'plans':plans,'report':report})
  if path.startswith('/api/internal/pauk/seller/'):
   if state['revoked'] or self.headers.get('Authorization')!='Bearer '+SELLER:return self.response(401,{})
   if path.endswith('/session'):
    if parse_qs(urlsplit(self.path).query).get('slug',['shop-a'])[0]!='shop-a':return self.response(404,{})
    return self.response(200,{'shop':shop})
   if path.endswith('/plans'):return self.response(200,{'shop':shop,'plans':plans})
   if path.endswith('/sales'):return self.response(200,report)
   if path.endswith('/clients'):return self.response(200,{'clients':[],'total':0,'size':25,'page':0})
  self.response(404,{})
 def do_POST(self):
  body=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))));path=self.path
  assert self.headers.get('X-Pauk-Store-Directory-Key')==KEY
  if path.endswith('/seller/login/challenge'):
   state['claim']=self.headers['X-Pauk-Seller-Claim'];assert len(state['claim'])>=32 and len(self.headers['X-Pauk-Client'])==64
   return self.response(200,{'id':'a'*24,'bot_url':'https://t.me/fixture_bot?start=seller_'+'a'*24,'expires_at':'2090-01-01T00:00:00Z'})
  if path.endswith('/seller/login/poll'):
   assert self.headers['X-Pauk-Seller-Claim']==state['claim'] and body=={'id':'a'*24}
   return self.response(200,{'pending':False,'access_token':SELLER,'shop':shop})
  if path.endswith('/seller/logout'):
   assert self.headers['Authorization']=='Bearer '+SELLER;state['revoked']=True;return self.response(200,{'logged_out':True})
  if path=='/api/internal/pauk/seller-admin':
   assert body['owner_account_id']=='00000000-0000-4000-8000-000000000001';state['posts'].append(body);return self.response(200,{'shop':shop})
  self.response(404,{})
 def do_PATCH(self):
  if self.path=='/api/internal/pauk/seller-admin/1/plans/1':
   assert self.headers['X-Pauk-Store-Directory-Key']==KEY
   body=json.loads(self.rfile.read(int(self.headers['Content-Length'])));assert body['owner_account_id']=='00000000-0000-4000-8000-000000000001';state['owner_patches'].append(body);return self.response(200,{'saved':True,'plans':plans,'actor':'owner'})
  assert self.path=='/api/internal/pauk/seller/plans/1' and self.headers['Authorization']=='Bearer '+SELLER
  assert self.headers['X-Pauk-Store-Directory-Key']==KEY
  body=json.loads(self.rfile.read(int(self.headers['Content-Length'])));state['patches'].append(body);self.response(200,{'saved':True,'plans':plans})

class NoRedirect(HTTPRedirectHandler):
 def redirect_request(self,*a):return None
opener=build_opener(NoRedirect())
def request(path,method='GET',body=None,cookie=None,origin='https://fixture.example',extra=None):
 headers=dict(extra or {})
 if cookie:headers['Cookie']=cookie
 data=None
 if body is not None:headers.update({'Content-Type':'application/json','X-Pauk-Seller':'1','Origin':origin});data=json.dumps(body).encode()
 try:r=opener.open(Request('http://127.0.0.1:18969'+path,data=data,headers=headers,method=method),timeout=25)
 except HTTPError as error:r=error
 return r.status,r.headers,r.read().decode()

class Forms(HTMLParser):
 def __init__(self):super().__init__();self.forms=[];self.current=None
 def handle_starttag(self,tag,attrs):
  attrs=dict(attrs)
  if tag=='form':self.current={'fields':[],'text':''}
  if tag=='input' and self.current is not None and 'name' in attrs:self.current['fields'].append((attrs['name'],attrs.get('value','')))
 def handle_data(self,data):
  if self.current is not None:self.current['text']+=data
 def handle_endtag(self,tag):
  if tag=='form' and self.current is not None:self.forms.append(self.current);self.current=None

def form_post(fields,token,origin='http://127.0.0.1:18969'):
 boundary='fixture-merchant-action';data=''.join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k,v in fields)+f'--{boundary}--\r\n'
 headers={'Content-Type':'multipart/form-data; boundary='+boundary,'Origin':origin}
 if token:headers['Cookie']='vpn_platform_session='+token
 try:r=opener.open(Request('http://127.0.0.1:18969/partners/stores',data=data.encode(),headers=headers),timeout=25)
 except HTTPError as error:r=error
 return r.status,r.read().decode()

directory=Path(os.environ['STATE_DIRECTORY']);crt,key=directory/'fixture.crt',directory/'fixture.key'
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(crt),'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,capture_output=True)
server=ThreadingHTTPServer(('127.0.0.1',18968),Handler);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(crt,key);server.socket=tls.wrap_socket(server.socket,server_side=True);Thread(target=server.serve_forever,daemon=True).start()
env={'PATH':'/opt/pauk-remnawave-3411-release/runtime/bin:/usr/bin:/bin','HOME':str(directory),'NODE_ENV':'production','HOSTNAME':'127.0.0.1','PORT':'18969','CONTROL_PLANE_URL':'https://127.0.0.1:18968','CUSTOMER_COMMERCE_ORIGIN':'https://127.0.0.1:18968','PAUK_STORE_DIRECTORY_KEY':KEY,'NODE_EXTRA_CA_CERTS':str(crt),'VPN_PLATFORM_PUBLIC_URL':'https://fixture.example'}
env['PAUK_BACKUP_HEALTH_FILE']=os.environ['PAUK_FIXTURE_HEALTH_FILE']
node=os.environ.get('PAUK_TEST_NODE','/usr/local/bin/node')
env['PATH']=str(Path(node).parent)+':/usr/bin:/bin'
with (directory/'web.log').open('wb') as log:
 process=subprocess.Popen([node,'server.js'],cwd=sys.argv[1],env=env,stdout=log,stderr=log)
 try:
  for _ in range(40):
   try:
    if request('/seller')[0]==200:break
   except OSError:pass
   time.sleep(.3)
  code,headers,body=request('/seller/shop-a');assert code==200 and 'Загружаем кабинет' in body,(code,body[:300])
  assert headers['X-Frame-Options']=='DENY' and 'noindex' in headers['X-Robots-Tag']
  assert (request('/seller/api/session',cookie='vpn_platform_session='+OWNER)[0])==401
  assert request('/seller/api/seller-admin')[0]==404
  assert request('/seller/api/login/challenge','POST',{'slug':'shop-a'},origin='https://other.example')[0]==403
  code,headers,body=request('/seller/api/login/challenge','POST',{'slug':'shop-a'});assert code==200
  assert state['claim'] not in body and KEY not in body
  claim_set=next(v for v in headers.get_all('Set-Cookie') if v.startswith('__Host-pauk-seller-claim='));assert all(x in claim_set.lower() for x in ['httponly','secure','samesite=strict','path=/'])
  claim=claim_set.split(';',1)[0]
  code,headers,body=request('/seller/api/login/poll','POST',{'id':'a'*24},cookie=claim);assert code==200 and SELLER not in body and 'access_token' not in body
  session_set=next(v for v in headers.get_all('Set-Cookie') if v.startswith('__Host-pauk-seller='));assert all(x in session_set.lower() for x in ['httponly','secure','samesite=strict','path=/'])
  session=session_set.split(';',1)[0]
  assert request('/seller/api/session?slug=shop-a',cookie=session)[0]==200
  assert request('/seller/api/session?slug=shop-b',cookie=session)[0]==404
  assert request('/seller/api/plans',cookie=session)[0]==200
  code,_,body=request('/seller/api/clients?page=0&store=999',cookie=session);assert code==200
  assert state['queries'][-1].endswith('/seller/clients?page=0')
  assert request('/partners/stores',cookie=session)[0]==307
  assert request('/seller/api/plans/1','PATCH',{'price_rub':301,'price_stars':202,'version':1},cookie=session,origin='https://other.example')[0]==403
  assert request('/seller/api/plans/1','PATCH',{'price_rub':301,'price_stars':202,'version':1},cookie=session)[0]==200 and len(state['patches'])==1
  assert request('/partners/stores')[0]==307
  assert request('/partners/stores',cookie='vpn_platform_session='+ADMIN)[0]==404
  code,_,body=request('/partners/stores',cookie='vpn_platform_session='+OWNER);assert code==200 and 'Создать кабинет' in body and 'Клиенты, цены и расчёты' in body
  assert KEY not in body and OWNER not in body and '<fixture>' not in body
  forms=Forms();forms.feed(body);form=next(f for f in forms.forms if 'Создать кабинет' in f['text'])
  fields=[(k,'900000003' if k=='telegram_id' else 'New store' if k=='name' else v) for k,v in form['fields']]
  form_post(fields,ADMIN);assert not state['posts']
  form_post(fields,None);assert not state['posts']
  code,_=form_post(fields,OWNER,origin='https://other.example');assert code>=400 and not state['posts']
  code,body=form_post(fields,OWNER);assert code==200 and len(state['posts'])==1 and 'Магазин создан' in body
  code,_,body=request('/partners/stores?store=1',cookie='vpn_platform_session='+OWNER);assert code==200 and 'Цены продавца' in body and 'Fixture buyer' in body
  owner_cookie='vpn_platform_session='+OWNER
  staff_cookie='vpn_platform_session='+ADMIN
  code,_,body=request('/seller',cookie=owner_cookie);assert code==200 and 'Кабинеты продавцов' in body and 'shop-a' in body
  code,_,body=request('/seller/shop-a',cookie=owner_cookie);assert code==200 and 'ownerShopId' in body
  code,_,body=request('/seller/shop-a');assert code==200 and 'ownerShopId' not in body
  assert request('/partners/stores/1/cabinet',cookie=owner_cookie)[0]==200
  assert request('/partners/stores/1/cabinet',cookie=staff_cookie)[0]==404
  assert request('/partners/stores/1/cabinet')[0]==307
  owner_api='/partners/stores/1/api/'
  assert request(owner_api+'session',cookie=session)[0]==401
  assert request(owner_api+'session',cookie=staff_cookie)[0]==403
  code,_,body=request(owner_api+'session',cookie=owner_cookie);assert code==200 and json.loads(body)['actor']=='owner'
  for endpoint in ['clients','plans','sales']:
   assert request(owner_api+endpoint,cookie=owner_cookie)[0]==200
  assert request(owner_api+'logout',method='POST',body={},cookie=owner_cookie)[0] in [404,405]
  price={'price_rub':301,'price_stars':202,'version':1}
  assert request(owner_api+'plans/1','PATCH',price,cookie=session)[0]==401
  assert request(owner_api+'plans/1','PATCH',price,cookie=staff_cookie)[0]==403
  assert request(owner_api+'plans/1','PATCH',price,cookie=owner_cookie,origin='https://other.example')[0]==403
  assert request(owner_api+'plans/1','PATCH',{**price,'owner_account_id':'forged'},cookie=owner_cookie)[0]==422
  assert not state['owner_patches']
  code,_,body=request(owner_api+'plans/1','PATCH',price,cookie=owner_cookie);assert code==200 and json.loads(body)['actor']=='owner' and len(state['owner_patches'])==1
  assert request('/backups')[0]==307
  assert request('/backups',cookie=session)[0]==307
  code,_,body=request('/backups',cookie=staff_cookie);assert code==404 and 'Таблиц в проверенной базе' not in body
  code,headers,body=request('/backups',cookie=owner_cookie);assert code==200 and 'Панель и клиенты' in body and 'Telegram-бот и продажи' in body and '103' in body and '89' in body
  assert 'Сведения о резервных копиях недоступны' not in body and KEY not in body and OWNER not in body
  assert headers['X-Frame-Options']=='DENY'
  assert 'Копия на втором сервере проверена' in body
  print('PASS compiled owner-only backup health, staff/seller/anonymous denial, rendered sanitized evidence')
  state['unavailable']=True;assert request('/seller/api/clients',cookie=session)[0]==502;state['unavailable']=False
  assert request('/seller/api/logout','POST',{},cookie=session)[0]==200
  assert request('/seller/api/session',cookie=session)[0]==401
  print('PASS owner picker, direct access, price controls, owner/staff/seller/anonymous role separation, and compiled Next seller login/HttpOnly browser proof, token stripping, seller-only bridge whitelist, CSRF, foreign shop, logout, no admin access, owner forms and real server actions, staff/anonymous denial, private key hidden, encoded names, price requests, outage handling')
 finally:
  process.terminate();process.wait(timeout=15);server.shutdown()
