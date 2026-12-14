#!/usr/bin/env python3
"""FTV prototype messaging service. Use a TLS reverse proxy for public deployment."""
import base64, binascii, datetime, hashlib, hmac, json, os, re, secrets, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import auth
import database as db
from html import escape as html_escape

ROOT = Path(__file__).resolve().parent
USER = 'admin'
LOCAL_BOOTSTRAP = LOCAL_SESSION = False
PASSWORD = os.environ.get('FTV_ADMIN_PASSWORD','')
MAX_BODY = 32 * 1024 * 1024
TOKEN = r'[A-Za-z0-9_-]{43}'

connect = db.connect

def init():
    with connect() as c:
        db.create_schema(c)
        auth.auth_init(c,USER,PASSWORD,LOCAL_BOOTSTRAP)

def now(): return int(time.time())
def stamp(t): return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat()
def msg(row): return {'id':row['id'],'sender':row['sender'],'body':row['body'],'created':stamp(row['created']),'read':bool(row['seen'])}

def clean_snapshot(v):
    # Whitelist exported client fields. Internal notes, rates, IDs and supplier fields are never stored.
    if not isinstance(v, dict): raise ValueError('Invalid itinerary')
    def st(x,n=10000): return str(x or '')[:n]
    def image(x):
        return x if isinstance(x,str) and len(x)<=3_000_000 and re.fullmatch(r'data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+', x) else ''
    fields=['name','category','location','duration','stayPhase','hotelClass','address','checkIn','checkOut','departureTime','arrivalTime','pickup','dropoff','flightNumber','description','descriptionHtml','inclusions','exclusions']
    out={k:st(v.get(k),10000 if k=='overview' else 300) for k in ['client','email','phone','title','code','start','end','overview']}
    for k in ['adults','children']:
        out[k]=max(0,min(10000,int(v.get(k,0))))
    logo=image(v.get('itineraryLogo'))
    if logo:out['itineraryLogo']=logo
    out['cover']=image(v.get('cover')); out['days']=[]
    start=datetime.date.fromisoformat(out['start']); end=datetime.date.fromisoformat(out['end'])
    days=v.get('days')
    if not out['title'] or not isinstance(days,list) or not 1<=len(days)<=60 or (end-start).days+1!=len(days): raise ValueError('Invalid travel dates')
    for d in days:
        items=d.get('items');
        if not isinstance(items,list) or len(items)>500: raise ValueError('Invalid day')
        row={'title':st(d.get('title'),500),'note':st(d.get('note')),'items':[]}
        for p in items:
            q={k:st(p.get(k)) for k in fields}; q['stayNights']=max(0,min(60,int(p.get('stayNights',0))))
            q['image']=image(p.get('image')); imgs=p.get('images',[])
            q['images']=[s for s in map(image,imgs[:20]) if s] if isinstance(imgs,list) else []
            row['items'].append(q)
        out['days'].append(row)
    return out

class Handler(BaseHTTPRequestHandler):
    server_version='FTV/1.68'
    def log_message(self, fmt, *args):
        # Do not log URLs containing private share tokens.
        print(f'{self.client_address[0]} {self.command} request', flush=True)
    def send_bytes(self, status, body, mime='application/json; charset=utf-8', extra=None):
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY')
        if extra:
            for k,v in extra.items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def js(self, status, data): self.send_bytes(status,json.dumps(data,ensure_ascii=False).encode())
    def admin(self, challenge=True, permission=None):
        with connect() as c: u=auth.current_user(c,self)
        if not u:self.js(401,{'error':'Sign in required.'});return False
        if permission and not auth.allowed(u,permission):self.js(403,{'error':'Permission denied.'});return False
        return True
    def body(self):
        if self.headers.get_content_type()!='application/json': raise ValueError('JSON required')
        # Reject browser cross-site writes. No CORS is enabled.
        if self.headers.get('Sec-Fetch-Site') in ('cross-site','same-site'): raise PermissionError('Cross-origin request blocked.')
        origin=self.headers.get('Origin')
        if origin:
            host=self.headers.get('Host',''); allowed=os.environ.get('FTV_PUBLIC_ORIGIN','').rstrip('/')
            if origin not in (allowed,'http://'+host,'https://'+host): raise PermissionError('Cross-origin request blocked.')
        n=int(self.headers.get('Content-Length','0'))
        if n<=0 or n>MAX_BODY: raise ValueError('Request too large or empty.')
        o=json.loads(self.rfile.read(n));
        if not isinstance(o,dict): raise ValueError('JSON object required')
        return o
    def local_session_allowed(self):
        if not LOCAL_SESSION or not LOCAL_BOOTSTRAP or self.client_address[0] not in ('127.0.0.1','::1'): return False
        if any(self.headers.get(k) for k in ('Forwarded','X-Forwarded-For','X-Forwarded-Host','X-Forwarded-Proto','X-Real-IP')): return False
        port=self.server.server_address[1]; host=self.headers.get('Host','').lower()
        if host not in (f'localhost:{port}',f'127.0.0.1:{port}',f'[::1]:{port}'): return False
        if self.headers.get('Sec-Fetch-Site') not in (None,'same-origin','none'): return False
        origin=self.headers.get('Origin')
        return not origin or origin=='http://'+host
    def html(self):
        page=(ROOT/'FTV-Journey-Studio.html').read_text(encoding='utf-8')
        page=page.replace('<head>','<head><script>window.FTV_HOSTED=true;window.FTV_LOCAL_SESSION='+('true' if self.local_session_allowed() else 'false')+';</script>',1)
        # On hosting, use replaceable favicon assets instead of the embedded demo fallback.
        page=re.sub(r'(<link rel="icon" type="image/png" href=")[^"]+("[^>]*>)',r'\g<1>/favicon.png\g<2>',page,count=1)
        # Social crawlers need an absolute, public HTTPS image URL. Do not trust Host for it.
        origin=os.environ.get('FTV_PUBLIC_ORIGIN','').rstrip('/')
        parsed=urlsplit(origin)
        if parsed.scheme in ('https','http') and parsed.netloc and not parsed.username and not parsed.password and not parsed.path and not parsed.query and not parsed.fragment:
            url=html_escape(origin+'/social-image.png',quote=True)
            page=page.replace('content="/social-image.png"','content="'+url+'"')
        self.send_bytes(200,page.encode('utf-8'),'text/html; charset=utf-8')
    def do_HEAD(self):
        p=urlsplit(self.path).path
        self.send_response((200 if db.healthy() else 503) if p=='/health' else (200 if p=='/' else 404))
        self.end_headers()
    def do_GET(self):
        try: self._get()
        except db.DB_ERRORS: self.js(503,{'error':'Database unavailable.'})
    def _get(self):
        p=urlsplit(self.path).path
        if p in ('/favicon.png','/social-image.png','/favicon.ico'):
            name='favicon.png' if p=='/favicon.ico' else p.lstrip('/')
            self.send_bytes(200,(ROOT/name).read_bytes(),'image/png')
            return
        if p=='/health':
            ok=db.healthy();self.js(200 if ok else 503,{'ok':ok,'database':'postgresql','connected':ok});return
        if p in ('/','/FTV-Journey-Studio.html'):
            self.html()
            return
        if re.fullmatch('/guest/'+TOKEN,p):
            token=p.rsplit('/',1)[1]
            with connect() as c: exists=c.execute('SELECT 1 FROM shares WHERE token=%s',(token,)).fetchone()
            if exists:self.html()
            else:self.js(404,{'error':'Itinerary link not found.'})
            return
        with connect() as c:
            if auth.get(self,c,p):return
        if p=='/api/admin/status':
            if self.admin(False,'notifications'):self.js(200,{'messaging':True,'version':'1.68'})
            return
        if p=='/api/admin/threads':
            if not self.admin(False,'notifications'):return
            try: after=max(0,min(2**63-1,int(parse_qs(urlsplit(self.path).query).get('after',['0'])[0])))
            except (ValueError,TypeError): self.js(400,{'error':'Invalid message cursor.'});return
            with connect() as c:
                rows=c.execute('''SELECT s.token,s.title,s.code,s.client,MAX(m.created) AS latest, MAX(m.id) AS "lastId", MAX(CASE WHEN m.sender='guest' THEN m.id ELSE 0 END) AS "lastGuestId",SUM(CASE WHEN m.sender='guest' AND m.seen=0 THEN 1 ELSE 0 END) AS unread, SUM(CASE WHEN m.sender='guest' AND m.seen=0 AND m.id>%s THEN 1 ELSE 0 END) AS "newUnread",
                    (SELECT body FROM messages WHERE token=s.token ORDER BY id DESC LIMIT 1) AS "lastBody",
                    (SELECT sender FROM messages WHERE token=s.token ORDER BY id DESC LIMIT 1) AS "lastSender"
                    FROM shares s JOIN messages m ON m.token=s.token GROUP BY s.token ORDER BY "lastId" DESC''',(after,)).fetchall()
            self.js(200,{'threads':[dict(r)|{'latest':stamp(r['latest'])} for r in rows]});return
        g=re.fullmatch(r'/api/(guest|admin)/('+TOKEN+r')(/messages)?',p)
        if g:
            role,token,which=g.groups()
            if role=='admin' and not self.admin(False,'notifications'):return
            with connect() as c:
                s=c.execute('SELECT * FROM shares WHERE token=%s',(token,)).fetchone()
                if not s:self.js(404,{'error':'Itinerary not found.'});return
                if which:
                    rows=c.execute('SELECT * FROM messages WHERE token=%s ORDER BY id',(token,)).fetchall(); self.js(200,{'messages':[msg(r) for r in rows]})
                elif role=='guest':self.js(200,{'itinerary':json.loads(s['snapshot'])})
                else:self.js(200,{'title':s['title'],'code':s['code'],'client':s['client'],'itinerary':json.loads(s['snapshot']),'sharedAt':stamp(s['created'])})
            return
        self.js(404,{'error':'Not found.'})
    def do_POST(self):
        try: self._post()
        except db.DB_ERRORS: self.js(503,{'error':'Database unavailable.'})
    def _post(self):
        p=urlsplit(self.path).path
        if p.startswith('/api/admin/') and not self.admin(False,'create' if p=='/api/admin/share' else 'notifications'):return
        try:
            body=self.body()
            if p=='/api/auth/local-session':
                if not self.local_session_allowed(): self.js(403,{'error':'Sign in required.'}); return
                with connect() as c:
                    db.lock(c)
                    r=c.execute("SELECT * FROM accounts WHERE role='Administrator' AND active=1 AND username=%s",(auth.norm_user(USER),)).fetchone()
                    if not r: self.js(403,{'error':'Sign in required.'}); return
                    token=secrets.token_urlsafe(32); created=now()
                    c.execute('DELETE FROM sessions WHERE expires<=%s',(created,))
                    c.execute('DELETE FROM sessions WHERE token_hash=%s',(auth.token_hash(auth.cookie_token(self)),))
                    c.execute('INSERT INTO sessions VALUES(%s,%s,%s)',(auth.token_hash(token),r['id'],created+auth.TTL));c.commit()
                    self.send_bytes(200,json.dumps({'user':auth.public_account(r)}).encode(),extra={'Set-Cookie':auth.session_cookie(token,False)});return
            with connect() as c:
                if auth.post(self,c,p,body):return
            if p=='/api/admin/share':
                snap=clean_snapshot(body.get('itinerary')); payload=json.dumps(snap,ensure_ascii=False,sort_keys=True,separators=(',',':'))
                digest=hashlib.sha256(payload.encode('utf-8')).hexdigest()
                with connect() as c:
                    db.lock(c)
                    user=auth.current_user(c,self)
                    if not user or not auth.allowed(user,'create'):
                        self.js(403,{'error':'Permission denied.'});return
                    existing=c.execute('SELECT s.token FROM share_reuse r JOIN shares s ON s.token=r.token WHERE r.account_id=%s AND r.digest=%s',(user['id'],digest)).fetchone()
                    if existing: token=existing['token']
                    else:
                        token=secrets.token_urlsafe(32)
                        c.execute('INSERT INTO shares VALUES(%s,%s,%s,%s,%s,%s)',(token,payload,snap['title'],snap['code'],snap['client'],now()))
                        c.execute('INSERT INTO share_reuse VALUES(%s,%s,%s) ON CONFLICT(account_id,digest) DO UPDATE SET token=EXCLUDED.token',(user['id'],digest,token))
                    c.commit()
                path='/guest/'+token
                origin=os.environ.get('FTV_PUBLIC_ORIGIN','').rstrip('/'); parsed=urlsplit(origin)
                public_url=origin+path if parsed.scheme in ('http','https') and parsed.netloc and not (parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment) else None
                self.js(201,{'token':token,'path':path,**({'url':public_url} if public_url else {})});return
            g=re.fullmatch(r'/api/(guest|admin)/('+TOKEN+r')/(messages|read)',p)
            if not g:self.js(404,{'error':'Not found.'});return
            role,token,action=g.groups()
            if action=='read' and role!='admin':self.js(403,{'error':'Not allowed.'});return
            with connect() as c:
                db.lock(c)
                if role=='admin' and not auth.allowed(auth.current_user(c,self),'notifications'):
                    self.js(403,{'error':'Permission denied.'});return
                if not c.execute('SELECT 1 FROM shares WHERE token=%s',(token,)).fetchone():self.js(404,{'error':'Itinerary not found.'});return
                if action=='read':
                    c.execute("UPDATE messages SET seen=1 WHERE token=%s AND sender='guest' AND id<=%s",(token,int(body.get('upTo',0))));c.commit();self.js(200,{'ok':True});return
                text=body.get('body','');
                if not isinstance(text,str) or not 1<=len(text.strip())<=4000:raise ValueError('Message must contain 1 to 4000 characters.')
                if role=='guest' and c.execute("SELECT COUNT(*) AS n FROM messages WHERE token=%s AND sender='guest' AND created>=%s",(token,now()-60)).fetchone()['n']>=10:
                    self.js(429,{'error':'Too many messages. Try again in a minute.'});return
                row=c.execute('INSERT INTO messages(token,sender,body,created,seen) VALUES(%s,%s,%s,%s,%s) RETURNING *',(token,role,text.strip(),now(),int(role=='admin'))).fetchone(); c.commit()
            self.js(201,{'message':msg(row)})
        except PermissionError as e:self.js(403,{'error':str(e)})
        except (ValueError,TypeError,AttributeError,OverflowError,KeyError) as e:self.js(400,{'error':str(e) or 'Invalid request.'})
        except db.DB_ERRORS: self.js(503,{'error':'Database unavailable.'})
        except Exception:self.js(500,{'error':'Server could not save the request.'})

if __name__=='__main__':
    try:
        init()
    except db.ConfigurationError as e:
        raise SystemExit(str(e)) from None
    except db.DB_ERRORS as e:
        raise SystemExit('PostgreSQL startup failed. Check DATABASE_URL, network, credentials and schema permissions. Error type: '+type(e).__name__) from None
    except ValueError as e:
        raise SystemExit(str(e)) from None
    host='0.0.0.0'; port=int(os.environ.get('PORT') or '8080')
    httpd=ThreadingHTTPServer((host,port),Handler)
    print(f'FTV Journey Studio listening on http://{host}:{port}. Public deployment requires HTTPS.',flush=True)
    httpd.serve_forever()
