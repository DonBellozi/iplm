import os, sqlite3, ipaddress as ip, re, html, secrets, hashlib, hmac, base64, csv, io
from contextlib import contextmanager
from validator import parse, inspect
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, urlencode
from datetime import datetime, timezone

DB=os.getenv('DB_PATH','/data/iplm.db')
USER=os.getenv('ADMIN_USER','admin'); PASSWORD=os.getenv('ADMIN_PASSWORD','')
SLUG=re.compile(r'[a-z0-9][a-z0-9_-]{0,62}\Z')

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON')
    try:
        with c: yield c
    finally: c.close()

def init():
    os.makedirs(os.path.dirname(os.path.abspath(DB)),exist_ok=True)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS lists(slug TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL, note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS membership(slug TEXT REFERENCES lists ON DELETE CASCADE, entry INTEGER REFERENCES entries ON DELETE CASCADE, PRIMARY KEY(slug,entry));
        CREATE TABLE IF NOT EXISTS publications(id INTEGER PRIMARY KEY, slug TEXT REFERENCES lists ON DELETE CASCADE, v4 TEXT NOT NULL,v6 TEXT NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS active(slug TEXT PRIMARY KEY REFERENCES lists ON DELETE CASCADE, publication INTEGER REFERENCES publications);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, created TEXT, action TEXT);
        CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY AUTOINCREMENT, raw TEXT NOT NULL, note TEXT NOT NULL, suggestion TEXT NOT NULL, reason TEXT NOT NULL, line INTEGER NOT NULL, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS pending_membership(pending INTEGER REFERENCES pending ON DELETE CASCADE, slug TEXT REFERENCES lists ON DELETE CASCADE, PRIMARY KEY(pending,slug));
        CREATE TABLE IF NOT EXISTS downloads(slug TEXT, family INTEGER, client TEXT, created TEXT, PRIMARY KEY(slug,family,client));''')

def compile_feed(values):
    nets=[n for v in values for n in parse(v)[1]]
    return tuple(''.join(f'{n}\n' for n in ip.collapse_addresses(x for x in nets if x.version==family)) for family in (4,6))

def audit(c,msg): c.execute('INSERT INTO audit(created,action) VALUES(?,?)',(now(),msg))
def add_entry(c,value,note,slugs):
    c.execute('INSERT OR IGNORE INTO entries(value,note) VALUES(?,?)',(value,note))
    i=c.execute('SELECT id FROM entries WHERE value=?',(value,)).fetchone()[0]
    before=c.total_changes
    c.executemany('INSERT OR IGNORE INTO membership VALUES(?,?)',[(s,i) for s in slugs])
    return c.total_changes>before

def pending_count(c,slug):
    return c.execute('SELECT count(*) FROM pending_membership WHERE slug=?',(slug,)).fetchone()[0]

def esc(s): return html.escape(str(s),quote=True)
def csrf(): return hmac.new(PASSWORD.encode(),b'iplm-csrf-v1',hashlib.sha256).hexdigest()
def form(action,body): return f'<form method="post" action="/{action}"><input type="hidden" name="csrf" value="{csrf()}">{body}</form>'
def inp(name,placeholder='',value='',required=False): return f'<input name="{name}" placeholder="{esc(placeholder)}" value="{esc(value)}" {"required" if required else ""}>'
def btn(t): return f'<button>{esc(t)}</button>'
def hidden(name,v): return f'<input type="hidden" name="{name}" value="{esc(v)}">'
def page(title,body): return f'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} · IPLM</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f1f5f9;color:#17283b;font:15px system-ui,sans-serif}}header{{background:#14263b;color:white;padding:22px max(24px,calc((100vw - 1200px)/2));font-size:22px;font-weight:700}}main{{max-width:1200px;margin:auto;padding:24px}}section{{background:white;border:1px solid #dce5ee;border-radius:12px;padding:20px;margin-bottom:18px}}h1,h2{{margin:0 0 15px}}h2{{font-size:19px}}a{{color:#075ca8}}input,textarea,select,button{{font:inherit;padding:9px 12px;border:1px solid #c5d1df;border-radius:6px;margin:4px}}button{{background:#1764a5;color:white;border:0;cursor:pointer}}textarea{{width:98%;min-height:110px}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:9px;border-bottom:1px solid #e4e9ef;overflow-wrap:anywhere}}small,.muted{{color:#576b80}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}}.warn{{background:#fff3d4;padding:12px;border-radius:6px}}code{{overflow-wrap:anywhere}}label{{display:inline-block;margin:4px}}nav a{{margin-right:16px}}.scroll{{overflow:auto}}pre{{white-space:pre-wrap}}</style><header>IP List Manager <small style="color:#b6cadd"> / 0.2.0</small></header><main><nav><a href="/">Списки и адреса</a><a href="/pending">Требуют внимания</a><a href="/history">Журнал</a></nav><h1>{esc(title)}</h1>{body}</main></html>'''

class Handler(BaseHTTPRequestHandler):
    def reply(self,status,data,typ='text/html; charset=utf-8',headers=None):
        if isinstance(data,str): data=data.encode('utf-8')
        self.send_response(status); self.send_header('Content-Type',typ); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.end_headers()
        if self.command!='HEAD': self.wfile.write(data)
    def auth(self):
        expected='Basic '+base64.b64encode(f'{USER}:{PASSWORD}'.encode()).decode()
        if hmac.compare_digest(self.headers.get('Authorization','').encode(),expected.encode()): return True
        self.reply(401,'Требуется авторизация','text/plain; charset=utf-8',{'WWW-Authenticate':'Basic realm="IPLM"'}); return False
    def do_HEAD(self): self.do_GET()
    def do_GET(self):
        u=urlsplit(self.path); p=u.path
        m=re.fullmatch(r'/feeds/([a-z0-9_-]+)/(ipv4|ipv6)\.txt',p)
        if m:
            allowed=os.getenv('FEED_ALLOWED_IPS','').strip()
            if allowed and not any(ip.ip_address(self.client_address[0]) in ip.ip_network(x.strip()) for x in allowed.split(',')):
                return self.reply(403,'Forbidden','text/plain')
            slug,family=m.groups(); family=int(family[-1])
            with db() as c:
                row=c.execute('SELECT p.* FROM active a JOIN publications p ON a.publication=p.id WHERE a.slug=?',(slug,)).fetchone()
                if not row: return self.reply(404,'Not published','text/plain')
                content=row['v4' if family==4 else 'v6']
                if not content: return self.reply(404,'Address family not published','text/plain')
                if self.command=='GET': c.execute('INSERT OR REPLACE INTO downloads VALUES(?,?,?,?)',(slug,family,self.client_address[0],now()))
            return self.reply(200,content,'text/plain; charset=utf-8')
        if p=='/health': return self.reply(200,'ok','text/plain')
        if not self.auth(): return
        try:
            if p=='/': return self.reply(200,self.dashboard(parse_qs(u.query)))
            if p=='/pending': return self.reply(200,self.pending_page(parse_qs(u.query)))
            if p=='/history':
                with db() as c: rows=c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 200').fetchall(); dl=c.execute('SELECT * FROM downloads ORDER BY created DESC LIMIT 200').fetchall()
                return self.reply(200,page('Журнал', '<section><h2>Изменения</h2>'+''.join(f'<p>{esc(r["created"])} · {esc(r["action"])}</p>' for r in rows)+'</section><section><h2>Последние загрузки клиентов</h2>'+''.join(f'<p>{esc(r["created"])} · {esc(r["client"])} · {esc(r["slug"])} / IPv{r["family"]}</p>' for r in dl)+'</section>'))
            if p=='/export.csv':
                with db() as c: rows=c.execute('SELECT e.value,e.note,m.slug FROM entries e JOIN membership m ON m.entry=e.id ORDER BY m.slug,e.value').fetchall()
                out=io.StringIO(); w=csv.writer(out); w.writerow(['value','note','list']); w.writerows(tuple(r) for r in rows)
                return self.reply(200,'\ufeff'+out.getvalue(),'text/csv; charset=utf-8',{'Content-Disposition':'attachment; filename="entries.csv"'})
            return self.reply(404,page('Не найдено',''))
        except ValueError as e: return self.reply(400,page('Ошибка',esc(e)))
    def pending_page(self,q):
        with db() as c:
            rows=c.execute('SELECT * FROM pending ORDER BY id').fetchall()
            targets={r['id']:[x[0] for x in c.execute('SELECT slug FROM pending_membership WHERE pending=? ORDER BY slug',(r['id'],))] for r in rows}
        body=f'<section><p>Требуют внимания: {len(rows)}</p>'
        if q.get('msg'): body+=f'<p class="warn">{esc(q["msg"][0])}</p>'
        body+= '<table><tr><th>Строка / исходное значение</th><th>Причина / списки</th><th>Исправление</th></tr>'
        for r in rows:
            i=r['id']
            body+=f'<tr><td>#{r["line"]}<br><code>{esc(r["raw"])}</code><br>{esc(r["note"])}</td><td>{esc(r["reason"])}<br>{esc(", ".join(targets[i]))}</td><td>'
            body+=form('resolve',hidden('id',i)+inp('value','Исправленный адрес',r['suggestion'] or r['raw'],True)+btn('Принять'))
            body+=form('skip',hidden('id',i)+btn('Пропустить'))+'</td></tr>'
        body+='</table></section>'
        return page('Требуют внимания',body)

    def dashboard(self,q):
        query=q.get('q',[''])[0]; message=q.get('msg',[''])[0]
        with db() as c:
            lists=c.execute('SELECT * FROM lists ORDER BY slug').fetchall(); entries=c.execute('SELECT * FROM entries ORDER BY id DESC').fetchall(); memberships=c.execute('SELECT * FROM membership').fetchall(); pubs=c.execute('SELECT * FROM publications ORDER BY id DESC').fetchall(); active={r['slug']:r['publication'] for r in c.execute('SELECT * FROM active')}; pending={l['slug']:pending_count(c,l['slug']) for l in lists}; pending_total=c.execute('SELECT count(*) FROM pending').fetchone()[0]
        member={e['id']:[m['slug'] for m in memberships if m['entry']==e['id']] for e in entries}
        checks=lambda selected: ''.join(f'<label><input type="checkbox" name="lists" value="{esc(l["slug"])}" {"checked" if l["slug"] in selected else ""}>{esc(l["title"])}</label>' for l in lists)
        body=f'<p class="muted">{len(lists)} списков · {len(entries)} уникальных записей. Изменения не попадают в выдачу до публикации.</p>'
        if pending_total: body+=f'<p class="warn"><a href="/pending">Требуют внимания: {pending_total}</a></p>'
        if message: body+=f'<p class="warn">{esc(message)}</p>'
        body+='<div class="grid"><section><h2>Создать список</h2>'+form('list',inp('slug','Код: block-1',required=True)+inp('title','Название',required=True)+inp('description','Описание')+btn('Создать'))+'</section><section><h2>Добавить IP / CIDR / диапазон</h2>'+form('entry',inp('value','192.0.2.0/24',required=True)+inp('note','Комментарий')+'<div>'+checks([])+'</div>'+btn('Добавить'))+'</section></div>'
        body+='<section><h2>Массовый импорт</h2><p class="muted">TXT: одна запись на строку, комментарии после #. CSV: value,note (заголовок обязателен). Выбранные списки будут добавлены к существующим связям.</p>'+form('import','<select name="format"><option>TXT</option><option>CSV</option></select><textarea name="data" required placeholder="Вставьте содержимое файла"></textarea>'+checks([])+btn('Импортировать'))+'</section>'
        body+='<section><h2>Списки и публикации</h2><div class="grid">'
        for l in lists:
            s=l['slug']; values=[e['value'] for e in entries if s in member[e['id']]]; v4,v6=compile_feed(values); old=next((p for p in pubs if p['id']==active.get(s)),None); dirty=not old or (v4,v6)!=(old['v4'],old['v6'])
            body+=f'<div><h3>{esc(l["title"])}</h3><p>{esc(l["description"])}</p><p>{len(values)} записей · IPv4: {len(v4.splitlines())} · IPv6: {len(v6.splitlines())}</p><p>{"Есть неопубликованные изменения" if dirty else "Актуально"}</p>'
            for f in (4,6): body+=f'<div><a href="/feeds/{s}/ipv{f}.txt">/feeds/{s}/ipv{f}.txt</a></div>'
            warning=(f'<p class="warn">Не обработано записей: {pending[s]}</p><label><input type="checkbox" name="allow_pending" value="1">Подтверждаю неполную публикацию</label>' if pending[s] else '')
            body+=form('publish',hidden('slug',s)+warning+btn('Опубликовать')+'<label><input type="checkbox" name="allow_empty" value="1">Подтверждаю удаление последней записи семейства</label>')
            versions=[p for p in pubs if p['slug']==s]
            if versions: body+=form('rollback',hidden('slug',s)+'<select name="version">'+''.join(f'<option value="{p["id"]}">#{p["id"]} {esc(p["created"])}</option>' for p in versions[:50])+'</select>'+btn('Вернуть публикацию'))
            body+=f'<details><summary>Предпросмотр TXT</summary><pre>{esc((v4+v6)[:10000])}</pre></details></div>'
        body+='</div></section><section><h2>Реестр адресов</h2><form method="get"><input name="q" placeholder="IP, диапазон или текст" value="'+esc(query)+'"><button>Поиск</button><a href="/">Сбросить</a> · <a href="/export.csv">Экспорт CSV</a></form><div class="scroll"><table><tr><th>IP / диапазон</th><th>Комментарий и списки</th><th>Пересечения</th></tr>'
        parsed={e['id']:parse(e['value'])[1] for e in entries}
        def overlaps(a,b): return any(x.version==y.version and x.overlaps(y) for x in a for y in b)
        try: qnets=parse(query)[1] if query else []
        except ValueError: qnets=[]
        for e in entries:
            i=e['id']; v=e['value']; note=e['note']; nets=parsed[i]
            if query and not (query.casefold() in (v+' '+note+' '+' '.join(member[i])).casefold() or (qnets and overlaps(nets,qnets))): continue
            hits=[x['value'] for x in entries if x['id']!=i and overlaps(nets,parsed[x['id']])]
            body+=f'<tr><td><code>{esc(v)}</code></td><td>'+form('edit',hidden('id',i)+inp('note','Комментарий',note)+checks(member[i])+btn('Сохранить'))+form('delete',hidden('id',i)+'<label><input type="checkbox" name="confirm" required>Удалить из всех списков</label>'+btn('Удалить'))+f'</td><td>{esc(", ".join(hits[:12]))} {"…" if len(hits)>12 else ""}</td></tr>'
        return page('Управление IP-списками',body+'</table></div></section>')
    def do_POST(self):
        if not self.auth(): return
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<=2_000_000: raise ValueError('Недопустимый размер запроса')
            f=parse_qs(self.rfile.read(size).decode(),keep_blank_values=True); get=lambda k:f.get(k,[''])[0]
            if not hmac.compare_digest(get('csrf').encode(),csrf().encode()): return self.reply(403,'CSRF','text/plain')
            p=urlsplit(self.path).path; slugs=list(set(f.get('lists',[])))
            redirect='/'; message='Операция выполнена'
            with db() as c:
                c.execute('BEGIN IMMEDIATE')
                if p in ('/entry','/import','/edit'):
                    if not slugs or any(not c.execute('SELECT 1 FROM lists WHERE slug=?',(s,)).fetchone() for s in slugs): raise ValueError('Выберите существующие списки')
                if p=='/list':
                    s=get('slug'); title=get('title').strip()
                    if not SLUG.fullmatch(s) or not title: raise ValueError('Код: латиница в нижнем регистре, цифры, дефис или подчеркивание; название обязательно')
                    c.execute('INSERT INTO lists VALUES(?,?,?)',(s,title,get('description'))); audit(c,f'Создан список {s}')
                elif p in ('/entry','/import'):
                    if p=='/entry': items=[(1,get('value'),get('note'),'')]
                    elif get('format')=='CSV':
                        reader=csv.DictReader(io.StringIO(get('data').lstrip('\ufeff')))
                        if not reader.fieldnames or 'value' not in reader.fieldnames: raise ValueError('CSV должен содержать колонку value')
                        items=[]
                        for r in reader:
                            malformed=None in r or any(v is None for v in r.values())
                            raw=r.get('value') or ''
                            if malformed:
                                raw=repr(r)
                            items.append((reader.line_num,raw,r.get('note') or '', 'Некорректные колонки CSV; адрес с запятыми необходимо заключать в кавычки' if malformed else ''))
                    else: items=[(n,line.split('#',1)[0].strip(),line.partition('#')[2].strip(),'') for n,line in enumerate(get('data').splitlines(),1) if line.split('#',1)[0].strip().strip('\ufeff').strip()]
                    if not items: raise ValueError('Нет записей')
                    added=duplicates=queued=normalized=0
                    for line,raw,note,issue in items:
                        value,suggestion,reason=inspect(raw) if not issue else (None,'',issue)
                        if value is None:
                            i=c.execute('INSERT INTO pending(raw,note,suggestion,reason,line,created) VALUES(?,?,?,?,?,?)',(raw,note,suggestion,reason,line,now())).lastrowid
                            c.executemany('INSERT INTO pending_membership VALUES(?,?)',[(i,s) for s in slugs])
                            queued+=1
                            continue
                        if add_entry(c,value,note,slugs): added+=1
                        else: duplicates+=1
                        if raw!=value:
                            normalized+=1; audit(c,f'Нормализация: {raw!r} → {value}')
                    message=f'Обработано: {len(items)}; добавлено: {added}; дубликаты: {duplicates}; нормализовано: {normalized}; требуют внимания: {queued}'
                    audit(c,message+' · '+', '.join(slugs))
                    if queued: redirect='/pending'
                elif p in ('/resolve','/skip'):
                    i=int(get('id'))
                    row=c.execute('SELECT * FROM pending WHERE id=?',(i,)).fetchone()
                    if not row: raise ValueError('Запись уже обработана')
                    targets=[r[0] for r in c.execute('SELECT slug FROM pending_membership WHERE pending=?',(i,))]
                    if p=='/resolve':
                        value,suggestion,reason=inspect(get('value'))
                        if value is None:
                            c.execute('UPDATE pending SET suggestion=?,reason=? WHERE id=?',(suggestion or get('value'),reason,i))
                            message='Исправление не принято: '+reason
                        else:
                            add_entry(c,value,row['note'],targets)
                            audit(c,f'Исправлено: {row["raw"]!r} → {value} · {", ".join(targets)}')
                            c.execute('DELETE FROM pending WHERE id=?',(i,))
                    else:
                        audit(c,f'Пропущено: {row["raw"]!r} · {", ".join(targets)}')
                        c.execute('DELETE FROM pending WHERE id=?',(i,))
                    redirect='/pending'
                elif p=='/edit':
                    i=int(get('id')); c.execute('UPDATE entries SET note=? WHERE id=?',(get('note'),i)); c.execute('DELETE FROM membership WHERE entry=?',(i,)); c.executemany('INSERT INTO membership VALUES(?,?)',[(s,i) for s in slugs]); audit(c,f'Изменена запись #{i}')
                elif p=='/delete':
                    if not get('confirm'): raise ValueError('Требуется подтверждение')
                    c.execute('DELETE FROM entries WHERE id=?',(int(get('id')),)); audit(c,f'Удалена запись #{get("id")}')
                elif p=='/publish':
                    s=get('slug')
                    if pending_count(c,s) and not get('allow_pending'): raise ValueError('Подтвердите публикацию с необработанными записями')
                    values=[r[0] for r in c.execute('SELECT e.value FROM entries e JOIN membership m ON m.entry=e.id WHERE m.slug=?',(s,))]; v4,v6=compile_feed(values)
                    old=c.execute('SELECT p.* FROM active a JOIN publications p ON p.id=a.publication WHERE a.slug=?',(s,)).fetchone()
                    if not (v4 or v6): raise ValueError('Публикация полностью пустого списка запрещена')
                    if old and ((old['v4'] and not v4) or (old['v6'] and not v6)) and not get('allow_empty'): raise ValueError('Подтвердите удаление последней записи семейства')
                    i=c.execute('INSERT INTO publications(slug,v4,v6,created) VALUES(?,?,?,?)',(s,v4,v6,now())).lastrowid; c.execute('INSERT OR REPLACE INTO active VALUES(?,?)',(s,i)); audit(c,f'Опубликован {s} #{i}')
                elif p=='/rollback':
                    s=get('slug'); i=int(get('version'))
                    if not c.execute('SELECT 1 FROM publications WHERE id=? AND slug=?',(i,s)).fetchone(): raise ValueError('Версия не найдена')
                    c.execute('INSERT OR REPLACE INTO active VALUES(?,?)',(s,i)); audit(c,f'Откат {s} к #{i}')
                else: raise ValueError('Неизвестное действие')
            return self.reply(303,'','text/plain',{'Location':redirect+'?'+urlencode({'msg':message})})
        except (ValueError,sqlite3.IntegrityError,TypeError) as e: return self.reply(400,page('Ошибка',f'<section class="warn">{esc(e)}</section><a href="/">Вернуться</a>'))

if __name__=='__main__':
    if len(PASSWORD)<6: raise SystemExit('ADMIN_PASSWORD must contain at least 6 characters')
    for x in os.getenv('FEED_ALLOWED_IPS','').split(','):
        if x.strip(): ip.ip_network(x.strip())
    init(); ThreadingHTTPServer(('0.0.0.0',int(os.getenv('PORT','80'))),Handler).serve_forever()
