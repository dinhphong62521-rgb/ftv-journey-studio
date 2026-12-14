"""Integration test. Only run against a fresh disposable database named ftv_test*."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
url = os.environ.get('FTV_TEST_DATABASE_URL')
if not url:
    raise SystemExit('Set FTV_TEST_DATABASE_URL to a disposable test database.')
os.environ['DATABASE_URL'] = url
os.environ.pop('FTV_ALLOW_EMPTY_INIT', None)
os.environ.pop('FTV_PUBLIC_ORIGIN', None)
os.environ['FTV_ADMIN_PASSWORD'] = 'unused-bootstrap-test-only'
import database as db
import auth
import server
from migrate_sqlite import migrate

password = 'test-only-admin-password-168'
token = 'A' * 43
snap = server.clean_snapshot({'title':'Shared original','client':'Test client','code':'TEST','start':'2026-12-14','end':'2026-12-14','days':[{'items':[]}]})
payload = json.dumps(snap, ensure_ascii=False, sort_keys=True, separators=(',',':'))


def fixture(path):
    with sqlite3.connect(path) as c:
        c.executescript('''CREATE TABLE accounts(id INTEGER PRIMARY KEY,username TEXT,name TEXT,role TEXT,permissions TEXT,active INTEGER,salt TEXT,password_hash TEXT,created INTEGER,last_login INTEGER);
        CREATE TABLE account_logos(account_id INTEGER PRIMARY KEY,logo TEXT);
        CREATE TABLE workspace(section TEXT PRIMARY KEY,value TEXT,revision INTEGER);
        CREATE TABLE shares(token TEXT PRIMARY KEY,snapshot TEXT,title TEXT,code TEXT,client TEXT,created INTEGER);
        CREATE TABLE messages(id INTEGER PRIMARY KEY,token TEXT,sender TEXT,body TEXT,created INTEGER,seen INTEGER);
        CREATE TABLE share_reuse(account_id INTEGER,digest TEXT,token TEXT,PRIMARY KEY(account_id,digest));''')
        salt,pw=auth.password_fields(password)
        c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?,?,?,?)',(42,'admin','Migrated Admin','Administrator',json.dumps(auth.PERMS),1,salt,pw,1700000000,None))
        for section,value in [('products',[{'id':'old-product','name':'Original'}]),('trips',[{'id':'old-trip','title':'Original','days':[{'items':[]}]}]),('settings',{}),('calendarNotes',{}),('sampleProductsVersion',0)]:
            c.execute('INSERT INTO workspace VALUES(?,?,?)',(section,json.dumps(value),7))
        c.execute('INSERT INTO shares VALUES(?,?,?,?,?,?)',(token,payload,snap['title'],snap['code'],snap['client'],1700000000))
        c.execute('INSERT INTO messages VALUES(?,?,?,?,?,?)',(73,token,'guest','Old message',1700000001,0))
        c.execute('INSERT INTO share_reuse VALUES(?,?,?)',(42,hashlib.sha256(payload.encode()).hexdigest(),token))


def start():
    server.init()
    httpd=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
    worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
    return httpd,worker


def request(httpd,path,body=None,cookie=None,expected=200):
    headers={'Content-Type':'application/json'} if body is not None else {}
    if cookie:headers['Cookie']=cookie
    req=Request('http://127.0.0.1:'+str(httpd.server_port)+path, data=json.dumps(body).encode() if body is not None else None,headers=headers)
    try: response=urlopen(req,timeout=30)
    except HTTPError as e:response=e
    with response:
        result=json.loads(response.read())
        assert response.status==expected,(path,response.status,expected,result.get('error'))
        return result,response.headers


def stop(httpd,worker):
    httpd.shutdown();httpd.server_close();worker.join()


with db.connect() as c:
    assert c.execute('SELECT current_database() AS n').fetchone()['n'].startswith('ftv_test'), 'Refusing non-test database'
    assert c.execute("SELECT to_regnamespace('ftv') AS n").fetchone()['n'] is None, 'Refusing pre-existing FTV schema'
try:
    server.init()
except db.ConfigurationError:
    pass
else:
    raise AssertionError('Empty database must require explicit opt-in')
with tempfile.TemporaryDirectory() as directory:
    backup=Path(directory)/'source.sqlite3';fixture(backup)
    counts=migrate(backup)
    assert counts['accounts']==1 and counts['messages']==1 and counts['workspace']==5
    assert migrate(backup,True)==counts
    try:migrate(backup,True)
    except ValueError:pass
    else:raise AssertionError('Must refuse nonempty migration target')
httpd,worker=start()
try:
    health,_=request(httpd,'/health');assert health=={'ok':True,'database':'postgresql','connected':True}
    _,headers=request(httpd,'/api/auth/login',{'username':'admin','password':password});cookie=headers['Set-Cookie'].split(';')[0]
    w,_=request(httpd,'/api/workspace',cookie=cookie);assert w['profile']['id']==42 and w['workspace']['trips'][0]['id']=='old-trip'
    trips=[{'id':'new-trip','title':'New trip','days':[{'items':[]}]}]
    request(httpd,'/api/workspace',{'changes':{'trips':trips},'revisions':{'trips':7}},cookie)
    request(httpd,'/api/workspace',{'changes':{'trips':[]},'revisions':{'trips':7}},cookie,expected=409)
    request(httpd,'/api/calendar-note',{'key':'general','value':'Retained note','previous':''},cookie)
    a,_=request(httpd,'/api/accounts/save',{'username':'test-sales','name':'Test Sales','role':'Sales','permissions':auth.ROLES['Sales'],'active':True,'password':'test-only-sales-password'},cookie);assert a['account']['id']>42
    share,_=request(httpd,'/api/admin/share',{'itinerary':snap},cookie,expected=201);assert share['token']==token
    msg,_=request(httpd,'/api/guest/'+token+'/messages',{'body':'New message'},expected=201);assert msg['message']['id']>73
    threads,_=request(httpd,'/api/admin/threads',cookie=cookie);assert threads['threads'][0]['lastId']==msg['message']['id'] and threads['threads'][0]['lastBody']=='New message'
    viewer,_=request(httpd,'/api/admin/'+token,cookie=cookie);assert viewer['itinerary']['title']=='Shared original'
    request(httpd,'/api/admin/'+token,expected=401)
    request(httpd,'/api/admin/'+token+'/messages',{'body':'Reply'},cookie,expected=201)
    request(httpd,'/api/admin/'+token+'/read',{'upTo':msg['message']['id']},cookie)
    os.environ['DATABASE_URL']='postgresql://test:test@127.0.0.1:1/ftv_test'
    try:request(httpd,'/health',expected=503)
    finally:os.environ['DATABASE_URL']=url
finally:stop(httpd,worker)
httpd,worker=start()
try:
    w,_=request(httpd,'/api/workspace',cookie=cookie);assert w['workspace']['trips']==trips and w['workspace']['calendarNotes']['general']=='Retained note'
    m,_=request(httpd,'/api/admin/'+token+'/messages',cookie=cookie);assert len(m['messages'])==3
finally:stop(httpd,worker)
print('PostgreSQL migration, login, persistence, revision conflict, shared itinerary and health tests passed.')
