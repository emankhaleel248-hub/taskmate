"""TaskMate: small web prototype using Python, SQLite and the standard library."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
import sqlite3, hashlib, secrets, hmac, html, datetime
from http.cookies import SimpleCookie
DB='taskmate.db'
sessions={}
def db():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def init():
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),category_id INTEGER NOT NULL REFERENCES categories(id),title TEXT NOT NULL,description TEXT,due_date TEXT NOT NULL,priority TEXT NOT NULL,status TEXT NOT NULL);
        INSERT OR IGNORE INTO categories(name) VALUES ('Study'),('Work'),('Personal');''')
def hashpw(p,s=None):
    s=s or secrets.token_hex(16); return s+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),s.encode(),200000).hex()
def esc(x): return html.escape(str(x),quote=True)
def options(values,selected=''):
    return ''.join(f'<option {"selected" if str(v)==str(selected) else ""}>{esc(v)}</option>' for v in values)
CSS='''body{font:16px Arial;background:#f2f5fa;color:#24344d;margin:0}header{background:#213b64;color:white;padding:18px 7%;display:flex;justify-content:space-between}main{max-width:850px;margin:32px auto;padding:20px}section,article{background:white;padding:20px;border-radius:12px;margin:12px 0;box-shadow:0 2px 8px #dce3ee}input,select,textarea{padding:10px;border:1px solid #aab8cb;border-radius:6px;margin:5px 0;max-width:95%}label{display:block}button,.btn{background:#285a9c;color:white;border:0;border-radius:6px;padding:10px 16px;cursor:pointer;text-decoration:none;display:inline-block}a{color:#285a9c}header a{color:white} .muted{color:#586b85}.stats{display:flex;gap:12px;flex-wrap:wrap}.stats section{flex:1}.danger{background:#a83d43}form.inline{display:inline}'''
def page(title,body,user=None):
    nav='<a href="/">Home</a> · <a href="/logout">Log out</a>' if user else '<a href="/login">Login</a> · <a href="/register">Register</a>'
    return f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} | TaskMate</title><style>{CSS}</style></head><body><header><b>TaskMate</b><nav>{nav}</nav></header><main><h1>{esc(title)}</h1>{body}</main></body></html>'
class Handler(BaseHTTPRequestHandler):
    def send(self,body,status=200,cookie=None):
        self.send_response(status); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Cache-Control','no-store');
        if cookie: self.send_header('Set-Cookie',cookie)
        self.end_headers(); self.wfile.write(body.encode())
    def redirect(self,path,cookie=None):
        self.send_response(303); self.send_header('Location',path)
        if cookie: self.send_header('Set-Cookie',cookie)
        self.end_headers()
    def user(self):
        c=SimpleCookie(); c.load(self.headers.get('Cookie','')); token=c.get('session'); return sessions.get(token.value) if token else None
    def do_GET(self): self.handle_request(False)
    def do_POST(self): self.handle_request(True)
    def handle_request(self,post):
        u=self.user(); p=urlparse(self.path); path=p.path; q=parse_qs(p.query)
        f=parse_qs(self.rfile.read(int(self.headers.get('Content-Length',0))).decode()) if post else {}
        val=lambda k:f.get(k,[''])[0].strip()
        if path in ['/login','/register']:
            reg=path=='/register'; error=''
            if post:
                email=val('email').lower(); pw=val('password')
                with db() as c:
                    if reg:
                        if not val('name') or not email or len(pw)<6: error='Enter all fields (password: at least 6 characters).'
                        else:
                            try: c.execute('INSERT INTO users(name,email,password) VALUES(?,?,?)',(val('name'),email,hashpw(pw))); return self.redirect('/login')
                            except sqlite3.IntegrityError: error='Email already registered.'
                    else:
                        row=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
                        if row and hmac.compare_digest(row['password'],hashpw(pw,row['password'].split(':')[0])):
                            token=secrets.token_urlsafe(32); sessions[token]=row['id']; return self.redirect('/',f'session={token}; HttpOnly; SameSite=Lax; Path=/')
                        error='Invalid email or password.'
            form=f'<section><p>{esc(error)}</p><form method="post">'+('<label>Name <input name="name" required></label>' if reg else '')+'<label>Email <input type="email" name="email" required></label><label>Password <input type="password" name="password" required></label><button>Continue</button></form></section>'
            return self.send(page('Register' if reg else 'Login',form,u))
        if not u: return self.redirect('/login')
        if path=='/logout':
            c=SimpleCookie(); c.load(self.headers.get('Cookie','')); sessions.pop(c['session'].value,None) if 'session' in c else None
            return self.redirect('/login','session=; Max-Age=0; Path=/')
        with db() as c:
            if path=='/profile':
                if post and val('name'): c.execute('UPDATE users SET name=? WHERE id=?',(val('name'),u)); return self.redirect('/')
                r=c.execute('SELECT * FROM users WHERE id=?',(u,)).fetchone(); return self.send(page('Profile',f'<section><form method="post"><label>Name <input name="name" value="{esc(r["name"])}" required></label><p>{esc(r["email"])}</p><button>Save</button></form></section>',u))
            if path=='/delete' and post:
                c.execute('DELETE FROM tasks WHERE id=? AND user_id=?',(val('id'),u)); return self.redirect('/')
            if path in ['/add','/edit']:
                tid=q.get('id',[''])[0]; r=c.execute('SELECT * FROM tasks WHERE id=? AND user_id=?',(tid,u)).fetchone() if path=='/edit' else None
                if path=='/edit' and not r: return self.send('Not found',404)
                cats=[x['name'] for x in c.execute('SELECT name FROM categories ORDER BY id')]; error=''
                if post:
                    try:
                        datetime.date.fromisoformat(val('due_date')); cat=c.execute('SELECT id FROM categories WHERE name=?',(val('category'),)).fetchone()
                        if not val('title') or not cat or val('priority') not in ['High','Medium','Low'] or val('status') not in ['Pending','In Progress','Completed']: raise ValueError()
                        args=(val('title'),val('description'),val('due_date'),val('priority'),val('status'),cat['id'])
                        if r: c.execute('UPDATE tasks SET title=?,description=?,due_date=?,priority=?,status=?,category_id=? WHERE id=? AND user_id=?',args+(tid,u))
                        else: c.execute('INSERT INTO tasks(title,description,due_date,priority,status,category_id,user_id) VALUES(?,?,?,?,?,?,?)',args+(u,))
                        return self.redirect('/')
                    except ValueError: error='Please check the task details.'
                def field(k,default=''): return esc(r[k] if r else default)
                catname=c.execute('SELECT name FROM categories WHERE id=?',(r['category_id'],)).fetchone()['name'] if r else ''
                form=f'<section><p>{error}</p><form method="post"><label>Title <input name="title" required value="{field("title")}"></label><label>Description <textarea name="description">{field("description")}</textarea></label><label>Due date <input type="date" name="due_date" required value="{field("due_date")}"></label><label>Priority <select name="priority">{options(["High","Medium","Low"],r["priority"] if r else "Medium")}</select></label><label>Category <select name="category">{options(cats,catname)}</select></label><label>Status <select name="status">{options(["Pending","In Progress","Completed"],r["status"] if r else "Pending")}</select></label><button>Save task</button></form></section>'
                return self.send(page('Edit Task' if r else 'Add Task',form,u))
            if path!='/': return self.send('Not found',404)
            rows=c.execute('SELECT t.*,c.name category FROM tasks t JOIN categories c ON c.id=t.category_id WHERE user_id=? ORDER BY due_date',(u,)).fetchall()
            today=datetime.date.today().isoformat(); counts=[sum(r['status']=='Completed' for r in rows),sum(r['status']=='Pending' for r in rows),sum(r['due_date']<today and r['status']!='Completed' for r in rows)]
            body='<p><a href="/add" class="btn">+ Add Task</a> <a href="/profile">Profile</a></p><div class="stats">'+''.join(f'<section><b>{n}</b><p>{label}</p></section>' for n,label in zip(counts,['Completed','Pending','Overdue']))+'</div>'
            body+='<section><form><input name="search" placeholder="Search title"><select name="status">'+options(['All','Pending','In Progress','Completed'],q.get('status',['All'])[0])+'</select><select name="category">'+options(['All','Study','Work','Personal'],q.get('category',['All'])[0])+'</select><select name="priority">'+options(['All','High','Medium','Low'],q.get('priority',['All'])[0])+'</select><input type="date" name="date"><button>Filter</button></form></section>'
            for r in rows:
                if q.get('search',[''])[0].lower() not in r['title'].lower(): continue
                if any(q.get(k,['All'])[0] not in ['All',r[k]] for k in ['status','category','priority']): continue
                if q.get('date',[''])[0] and q['date'][0]!=r['due_date']: continue
                reminder=' · Deadline approaching or overdue' if r['status']!='Completed' and r['due_date']<=(datetime.date.today()+datetime.timedelta(days=1)).isoformat() else ''
                body+=f'<article><h2>{esc(r["title"])}</h2><p>{esc(r["description"])}</p><p class="muted">{esc(r["category"])} · {esc(r["priority"])} · {esc(r["status"])} · {esc(r["due_date"])}{reminder}</p><a href="/edit?id={r["id"]}">Edit / change status</a> <form class="inline" method="post" action="/delete" onsubmit="return confirm(\'Delete this task?\')"><input type="hidden" name="id" value="{r["id"]}"><button class="danger">Delete</button></form></article>'
            return self.send(page('Task Dashboard',body,u))
if __name__=='__main__':
    init(); print('Open http://localhost:8000'); HTTPServer(('127.0.0.1',8000),Handler).serve_forever()
