import base64
import hashlib, hmac, json, os, re, secrets, threading, time
from http.cookies import SimpleCookie

PERMS=['dashboard','create','products','notifications','settings']
ROLES={'Administrator':PERMS,'Sales':['dashboard','create','notifications'],'Operations':['dashboard','create','products','notifications'],'Product manager':['products'],'Viewer':['dashboard'],'Custom':[]}
TTL=12*3600
ITER=600000
LOCK=threading.Lock(); ATTEMPTS={}

def digest(password,salt):
    return hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),ITER).hex()
def password_fields(password):
    if not isinstance(password,str) or not 12<=len(password)<=200: raise ValueError('Password must contain 12 to 200 characters.')
    salt=secrets.token_hex(16);return salt,digest(password,salt)
def norm_user(v):
    if not isinstance(v,str): raise ValueError('Invalid username.')
    s=v.strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{2,49}',s): raise ValueError('Username: 3–50 letters, numbers, dots, underscores or hyphens.')
    return s
def auth_init(c,user,password,allow_local_default=False):
    c.executescript('''CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, permissions TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created INTEGER NOT NULL, last_login INTEGER);
    CREATE TABLE IF NOT EXISTS account_logos (account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,logo TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS session_account ON sessions(account_id);
    CREATE TABLE IF NOT EXISTS workspace (section TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0);''')
    if not c.execute('SELECT 1 FROM accounts LIMIT 1').fetchone():
        if not password: raise SystemExit('First start: set FTV_ADMIN_PASSWORD (minimum 12 characters).')
        if allow_local_default and password=='admin123':
            salt=secrets.token_hex(16);pw=digest(password,salt)
        else:
            salt,pw=password_fields(password)
        c.execute('INSERT INTO accounts(username,name,role,permissions,salt,password_hash,created) VALUES(?,?,?,?,?,?,?)',(norm_user(user),'FTV Administrator','Administrator',json.dumps(PERMS),salt,pw,int(time.time())))
    if not allow_local_default:
        for r in c.execute("SELECT salt,password_hash FROM accounts WHERE role='Administrator' AND active=1"):
            if hmac.compare_digest(digest('admin123',r['salt']),r['password_hash']):
                raise SystemExit('Public startup blocked: change the initial admin password locally before deploying.')
    for k,v in [('products',[]),('trips',[]),('settings',{}),('calendarNotes',{}),('sampleProductsVersion',0)]: c.execute('INSERT OR IGNORE INTO workspace(section,value) VALUES(?,?)',(k,json.dumps(v)))

def public_account(r):
    return {'id':r['id'],'username':r['username'],'name':r['name'],'role':r['role'],'permissions':json.loads(r['permissions']),'active':bool(r['active']),'lastLogin':r['last_login']}
def allowed(u,p):
    return bool(u and (u['role']=='Administrator' or p in u['permissions'] or (p=='dashboard' and 'create' in u['permissions'])))
def read_sections(u):
    return [k for k,ok in [('calendarNotes',allowed(u,'dashboard')),('trips',allowed(u,'dashboard')),('products',allowed(u,'products') or allowed(u,'create')),('settings',allowed(u,'settings') or allowed(u,'dashboard')),('sampleProductsVersion',allowed(u,'products') or allowed(u,'create'))] if ok]
def write_section(u,k):
    return allowed(u,{'calendarNotes':'create','trips':'create','products':'products','sampleProductsVersion':'products','settings':'settings'}.get(k,'accounts'))
def token_hash(t):return hashlib.sha256(t.encode()).hexdigest()
def cookie_token(handler):
    try:
        c=SimpleCookie();c.load(handler.headers.get('Cookie',''));return c['ftv_session'].value if 'ftv_session' in c else ''
    except Exception:return ''
def current_user(c,handler):
    t=cookie_token(handler)
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',t): return None
    r=c.execute('SELECT a.* FROM accounts a JOIN sessions s ON a.id=s.account_id WHERE s.token_hash=? AND s.expires>? AND a.active=1',(token_hash(t),int(time.time()))).fetchone()
    return public_account(r) if r else None
def session_cookie(t,secure,maxage=TTL):
    return 'ftv_session='+t+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+str(maxage)+('; Secure' if secure else '')
def login_allowed(ip,username):
    now=time.time();keys=['ip:'+ip,'user:'+username]
    with LOCK:
        for k in list(ATTEMPTS):
            if ATTEMPTS[k][0]+300<now: del ATTEMPTS[k]
        if any(ATTEMPTS.get(k,(0,0))[1]>=(40 if k.startswith('ip:') else 8) for k in keys):return False
        for k in keys:
            start,n=ATTEMPTS.get(k,(now,0));ATTEMPTS[k]=(start,n+1)
    return True

def valid_section(k,v):
    if k in ('trips','products'):
        if not isinstance(v,list) or len(v)>20000 or any(not isinstance(x,dict) or not isinstance(x.get('id'),str) or not x['id'] for x in v): raise ValueError('Invalid workspace records.')
        if len({x['id'] for x in v})!=len(v):raise ValueError('Duplicate record ID.')
        if k=='trips' and any(not isinstance(x.get('days'),list) or not 1<=len(x['days'])<=60 or any(not isinstance(d,dict) or not isinstance(d.get('items'),list) for d in x['days']) for x in v):raise ValueError('Invalid itinerary days.')
    elif k=='calendarNotes':
        if not isinstance(v,dict) or any(not isinstance(key,str) or not (key=='general' or key.startswith(('service:','payment:'))) or len(key)>32000 or not isinstance(value,str) or len(value)>2000 for key,value in v.items()):raise ValueError('Invalid calendar notes.')
        if len(json.dumps(v,ensure_ascii=False).encode())>8000000:raise ValueError('Calendar note storage full.')
    elif k=='settings':
        if not isinstance(v,dict) or set(v)-{'overviewPhoto','suppliers','logos'}:raise ValueError('Invalid settings.')
        logos=v.get('logos',[])
        if not isinstance(logos,list):raise ValueError('Invalid logos.')
        logoids=set();total=0
        for l in logos:
            if not isinstance(l,dict) or set(l)!={'id','name','src'} or not all(isinstance(x,str) for x in l.values()):raise ValueError('Invalid logo.')
            total+=len(l['src'])
            if not 1<=len(l['id'])<=120 or l['id'] in logoids or not 1<=len(l['name'].strip())<=80 or total>12000000 or len(l['src'])>3000000 or not re.fullmatch(r'data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+',l['src']):raise ValueError('Invalid logo image or name.')
            logoids.add(l['id'])
        img=v.get('overviewPhoto','')
        if not isinstance(img,str) or (img and (len(img)>3000000 or not re.fullmatch(r'data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+',img))):raise ValueError('Invalid Overview photo.')
        suppliers=v.get('suppliers',[])
        categories={'All services','Hotel','Tour','Cruise','Transfer','Train','Flight','Transport','Activity','Restaurant & Meal','Guide','Other'}
        if not isinstance(suppliers,list) or len(suppliers)>2000:raise ValueError('Invalid supplier directory.')
        ids=set(); names=set()
        for item in suppliers:
            if not isinstance(item,dict) or set(item)-{'defaultGuide','deletedFrom'}!={'id','name','category','status','contact','phone','email'}:raise ValueError('Invalid supplier record.')
            if not all(isinstance(item[x],str) for x in item if x!='defaultGuide'):raise ValueError('Invalid supplier record.')
            if 'deletedFrom' in item and (item['deletedFrom'] not in ('Active','Inactive','Default') or item['status']!='Inactive' or (item['deletedFrom']=='Default' and item['category']!='Guide')):raise ValueError('Invalid deleted supplier.')
            flag=item.get('defaultGuide',False)
            if not isinstance(flag,bool) or (flag and (item['category']!='Guide' or item['status']!='Active')):raise ValueError('Invalid default guide.')
            if not item['id'] or len(item['id'])>120 or not item['name'].strip() or len(item['name'])>160 or item['category'] not in categories or item['status'] not in ('Active','Inactive') or any(len(item[x])>160 for x in ('contact','phone','email')):raise ValueError('Invalid supplier details.')
            name=item['name'].strip().lower()
            if item['id'] in ids or name in names:raise ValueError('Duplicate supplier.')
            ids.add(item['id']);names.add(name)
    elif k=='sampleProductsVersion':
        if not isinstance(v,(int,str)) or len(str(v))>100:raise ValueError('Invalid version.')
    else:raise ValueError('Unknown workspace section.')

# Handler integration. Responses use existing json helpers.
def get(handler,c,p):
    u=current_user(c,handler)
    if p=='/api/auth/me':handler.js(200,{'user':u});return True
    if p not in ('/api/accounts','/api/workspace'):return False
    if not u:handler.js(401,{'error':'Sign in required.'});return True
    if p=='/api/accounts':
        if u['role']!='Administrator':handler.js(403,{'error':'Administrator access required.'});return True
        handler.js(200,{'accounts':[public_account(r) for r in c.execute('SELECT * FROM accounts ORDER BY username')]});return True
    rows=c.execute('SELECT * FROM workspace').fetchall();sections=read_sections(u)
    logo=c.execute('SELECT logo FROM account_logos WHERE account_id=?',(u['id'],)).fetchone()
    handler.js(200,{'profile':{'id':u['id'],'name':u['name'],'avatar':logo['logo'] if logo else ''},'workspace':{r['section']:json.loads(r['value']) for r in rows if r['section'] in sections},'revisions':{r['section']:r['revision'] for r in rows if r['section'] in sections}});return True

def post(handler,c,p,b):
    if not(p.startswith('/api/auth/') or p.startswith('/api/accounts') or p in ('/api/workspace','/api/calendar-note')):return False
    secure=os.environ.get('FTV_PUBLIC_ORIGIN','').startswith('https://') or handler.headers.get('Host','').split(':')[0] not in ('localhost','127.0.0.1','[::1]')
    if p=='/api/auth/login':
        user=norm_user(b.get('username'));pw=b.get('password','')
        if not isinstance(pw,str) or len(pw)>200:raise ValueError('Invalid credentials.')
        if not login_allowed(handler.client_address[0],user):handler.js(429,{'error':'Too many sign-in attempts. Try again in 5 minutes.'});return True
        r=c.execute('SELECT * FROM accounts WHERE username=?',(user,)).fetchone()
        computed=digest(pw,r['salt'] if r else '0'*32)
        if not r or not r['active'] or not hmac.compare_digest(computed,r['password_hash']):handler.js(401,{'error':'Invalid username or password.'});return True
        with LOCK: ATTEMPTS.pop('user:'+user,None)
        token=secrets.token_urlsafe(32);now=int(time.time())
        c.execute('DELETE FROM sessions WHERE expires<=?',(now,));c.execute('DELETE FROM sessions WHERE token_hash=?',(token_hash(cookie_token(handler)),));c.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(token),r['id'],now+TTL));c.execute('UPDATE accounts SET last_login=? WHERE id=?',(now,r['id']));c.commit()
        handler.send_bytes(200,json.dumps({'user':public_account(c.execute('SELECT * FROM accounts WHERE id=?',(r['id'],)).fetchone())}).encode(),extra={'Set-Cookie':session_cookie(token,secure)});return True
    if p=='/api/auth/logout':
        c.execute('DELETE FROM sessions WHERE token_hash=?',(token_hash(cookie_token(handler)),));c.commit();handler.send_bytes(200,b'{"ok":true}',extra={'Set-Cookie':session_cookie('',secure,0)});return True
    u=current_user(c,handler)
    if not u:handler.js(401,{'error':'Sign in required.'});return True
    if p=='/api/auth/profile':
        if set(b)!={'name','avatar'}:raise ValueError('Only the full name and logo are editable.')
        name=b['name'];avatar=b['avatar']
        if not isinstance(name,str) or not 1<=len(name.strip())<=100 or any(ord(ch)<32 for ch in name):raise ValueError('Enter a valid full name.')
        if not isinstance(avatar,str) or len(avatar)>450000:raise ValueError('Invalid logo size.')
        if avatar:
            m=re.fullmatch(r'data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})',avatar)
            if not m:raise ValueError('Choose a PNG, JPEG or WebP image.')
            raw=base64.b64decode(m[2],validate=True)
            if not (m[1]=='png' and raw.startswith(b'\x89PNG\r\n\x1a\n') or m[1]=='jpeg' and raw.startswith(b'\xff\xd8\xff') or m[1]=='webp' and raw[:4]==b'RIFF' and raw[8:12]==b'WEBP'):raise ValueError('Invalid image format.')
        c.execute('BEGIN IMMEDIATE')
        current=current_user(c,handler)
        if not current or current['id']!=u['id']:
            c.rollback();handler.js(401,{'error':'Sign in again.'});return True
        c.execute('UPDATE accounts SET name=? WHERE id=?',(name.strip(),u['id']))
        if avatar:c.execute('INSERT OR REPLACE INTO account_logos(account_id,logo) VALUES(?,?)',(u['id'],avatar))
        else:c.execute('DELETE FROM account_logos WHERE account_id=?',(u['id'],))
        c.commit();handler.js(200,{'ok':True});return True
    if p=='/api/auth/password':
        r=c.execute('SELECT * FROM accounts WHERE id=?',(u['id'],)).fetchone();old=b.get('oldPassword','')
        if not isinstance(old,str) or len(old)>200 or not hmac.compare_digest(digest(old,r['salt']),r['password_hash']):handler.js(403,{'error':'Current password is incorrect.'});return True
        salt,pw=password_fields(b.get('password'));c.execute('UPDATE accounts SET salt=?,password_hash=? WHERE id=?',(salt,pw,u['id']));c.execute('DELETE FROM sessions WHERE account_id=? AND token_hash<>?',(u['id'],token_hash(cookie_token(handler))));c.commit();handler.js(200,{'ok':True});return True
    if p=='/api/calendar-note':
        if not allowed(u,'create'):handler.js(403,{'error':'Read only.'});return True
        k=b.get('key');v=b.get('value');prev=b.get('previous')
        valid_section('calendarNotes',{k:v})
        if not isinstance(prev,str):raise ValueError('Invalid note.')
        c.execute('BEGIN IMMEDIATE')
        row=c.execute("SELECT value,revision FROM workspace WHERE section='calendarNotes'").fetchone()
        notes=json.loads(row['value']);rev=row['revision']
        if notes.get(k,'') not in (prev,v):
            c.rollback();handler.js(409,{'error':'Note changed. Refresh workspace.'});return True
        if v:notes[k]=v
        else:notes.pop(k,None)
        valid_section('calendarNotes',notes)
        c.execute("UPDATE workspace SET value=?,revision=revision+1 WHERE section='calendarNotes'",(json.dumps(notes,ensure_ascii=False),))
        c.commit();handler.js(200,{'notes':notes,'revision':rev+1});return True
    if p=='/api/workspace':
        changes=b.get('changes');revs=b.get('revisions')
        if not isinstance(changes,dict) or not isinstance(revs,dict) or not changes:raise ValueError('Invalid workspace update.')
        for k,v in changes.items():
            if k not in ('products','trips','settings','sampleProductsVersion','calendarNotes') or not write_section(u,k):handler.js(403,{'error':'You do not have permission to modify '+k+'.'});return True
            valid_section(k,v)
        c.execute('BEGIN IMMEDIATE')
        for k in changes:
            rev=c.execute('SELECT revision FROM workspace WHERE section=?',(k,)).fetchone()[0]
            if revs.get(k)!=rev: c.rollback();handler.js(409,{'error':'Another staff member changed this data. Reload workspace before trying again.'});return True
        if 'settings' in changes or 'trips' in changes:
            def section(key):
                return changes[key] if key in changes else json.loads(c.execute('SELECT value FROM workspace WHERE section=?',(key,)).fetchone()[0])
            previous=json.loads(c.execute("SELECT value FROM workspace WHERE section='settings'").fetchone()[0])
            removed={s['id'] for s in previous.get('suppliers',[])}-{s['id'] for s in section('settings').get('suppliers',[])}
            if removed:
                def linked(trip):
                    for line in (trip.get('supplierBooking') or {}).get('lines',[]):
                        for a in line.get('assignments',[line]):
                            if a.get('supplierId') in removed:return True
                for trip in section('trips'):
                    if linked(trip) or any(linked(r.get('snapshot') or {}) for r in trip.get('revisionHistory',[])):
                        raise ValueError('Supplier in use. Keep it in Deleted to preserve booking history.')
            available={l['id'] for l in section('settings').get('logos',[])}
            if any(t.get('logoId') and t['logoId'] not in available for t in section('trips')):raise ValueError('Logo in use or missing. Refresh the workspace and try again.')
        for k,v in changes.items():c.execute('UPDATE workspace SET value=?,revision=revision+1 WHERE section=?',(json.dumps(v,ensure_ascii=False,separators=(',',':')),k))
        c.commit();handler.js(200,{'revisions':{k:revs[k]+1 for k in changes}});return True
    if u['role']!='Administrator':handler.js(403,{'error':'Administrator access required.'});return True
    if p=='/api/accounts/save':
        ident=b.get('id');name=str(b.get('name','')).strip()[:100];username=norm_user(b.get('username'));role=b.get('role');active=b.get('active',True);permissions=b.get('permissions',[])
        if not name or role not in ROLES or not isinstance(active,bool) or not isinstance(permissions,list) or any(x not in PERMS for x in permissions):raise ValueError('Invalid account details.')
        perms=PERMS if role=='Administrator' else list(dict.fromkeys(permissions));role=role if role=='Administrator' or set(perms)==set(ROLES[role]) else 'Custom'
        if role!='Administrator' and not perms:raise ValueError('Select at least one permission.')
        if ident==u['id'] and (not active or role!='Administrator' or username!=u['username']):raise ValueError('You cannot disable, rename or demote your own administrator account.')
        c.execute('BEGIN IMMEDIATE')
        r=c.execute('SELECT * FROM accounts WHERE id=?',(ident,)).fetchone() if ident else None
        if ident and not r:raise ValueError('Account not found.')
        if c.execute('SELECT 1 FROM accounts WHERE username=? AND id<>?',(username,ident or -1)).fetchone():raise ValueError('Username already exists.')
        if r:
            if r['role']=='Administrator' and r['active'] and (not active or role!='Administrator') and c.execute("SELECT COUNT(*) FROM accounts WHERE role='Administrator' AND active=1").fetchone()[0]<=1:raise ValueError('At least one active administrator is required.')
            c.execute('UPDATE accounts SET username=?,name=?,role=?,permissions=?,active=? WHERE id=?',(username,name,role,json.dumps(perms),int(active),ident))
            if b.get('password'):
                salt,pw=password_fields(b['password']);c.execute('UPDATE accounts SET salt=?,password_hash=? WHERE id=?',(salt,pw,ident))
            if not active or role!=r['role'] or set(perms)!=set(json.loads(r['permissions'])) or username!=r['username'] or b.get('password'):c.execute('DELETE FROM sessions WHERE account_id=?',(ident,))
        else:
            salt,pw=password_fields(b.get('password'));cur=c.execute('INSERT INTO accounts(username,name,role,permissions,active,salt,password_hash,created) VALUES(?,?,?,?,?,?,?,?)',(username,name,role,json.dumps(perms),int(active),salt,pw,int(time.time())));ident=cur.lastrowid
        c.commit();handler.js(200,{'account':public_account(c.execute('SELECT * FROM accounts WHERE id=?',(ident,)).fetchone())});return True
    handler.js(404,{'error':'Not found.'});return True
