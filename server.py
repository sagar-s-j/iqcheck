#!/usr/bin/env python3
"""Zero-dependency backend for accounts, scores, questions, leaderboard and admin tools."""
import hashlib, hmac, json, os, secrets, sqlite3, threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "quiz_history.sqlite3")
SESSIONS, ADMIN_SESSIONS, LOCK = {}, {}, threading.Lock()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")

def init_db():
    with sqlite3.connect(DB) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS submissions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, level TEXT NOT NULL, tier TEXT NOT NULL, score REAL NOT NULL, correct INTEGER NOT NULL, wrong INTEGER NOT NULL, skipped INTEGER NOT NULL, total INTEGER NOT NULL, seconds INTEGER NOT NULL, created_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS questions (id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT NOT NULL, chapter TEXT NOT NULL, difficulty INTEGER NOT NULL, question TEXT NOT NULL, options_json TEXT NOT NULL, correct_index INTEGER NOT NULL, created_at TEXT NOT NULL)""")
        db.commit()

def body(handler):
    size = min(int(handler.headers.get("Content-Length", "0")), 20000)
    return json.loads(handler.rfile.read(size) or b"{}")

def hash_password(password, salt): return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 180000).hex()
def now(): return __import__('datetime').datetime.utcnow().isoformat() + "Z"
def cookie_token(handler, key):
    raw = handler.headers.get("Cookie", "")
    return next((p.strip().split("=", 1)[1] for p in raw.split(";") if p.strip().startswith(key+"=") and "=" in p), None)
def session_name(handler):
    token = cookie_token(handler, "session")
    with LOCK: return SESSIONS.get(token) if token else None
def is_admin(handler):
    token = cookie_token(handler, "admin_session")
    with LOCK: return bool(token and ADMIN_SESSIONS.get(token))

def safe_score(p):
    def integer(key):
        try: return max(0, int(p.get(key, 0)))
        except (TypeError, ValueError): return 0
    try: score = max(0, float(p.get("score", 0)))
    except (TypeError, ValueError): score = 0
    return (str(p.get("level", "general"))[:20], str(p.get("tier", "intermediate"))[:30], score, integer("correct"), integer("wrong"), integer("skipped"), integer("total"), integer("seconds"), str(p.get("createdAt", ""))[:40])

def question_from_row(r):
    return {"id":r["id"],"subject":r["subject"],"chapter":r["chapter"],"difficulty":r["difficulty"],"question":r["question"],"options":json.loads(r["options_json"]),"correctIndex":r["correct_index"],"createdAt":r["created_at"]}

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs): super().__init__(*args, directory=ROOT, **kwargs)
    def send_json(self, code, value, cookie=None):
        raw=json.dumps(value).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(raw))); self.send_header("Cache-Control","no-store")
        if cookie: self.send_header("Set-Cookie",cookie)
        self.end_headers(); self.wfile.write(raw)
    def do_OPTIONS(self): self.send_response(204); self.send_header("Access-Control-Allow-Headers","Content-Type"); self.end_headers()
    def do_GET(self):
        path=urlparse(self.path).path; query=parse_qs(urlparse(self.path).query)
        if path == "/api/me":
            name=session_name(self); self.send_json(200,{"authenticated":bool(name),"name":name}); return
        if path == "/api/questions":
            with sqlite3.connect(DB) as db:
                db.row_factory=sqlite3.Row; rows=db.execute("SELECT * FROM questions ORDER BY id DESC").fetchall()
            self.send_json(200,[question_from_row(r) for r in rows]); return
        if path == "/api/submissions":
            name=session_name(self)
            if not name: self.send_json(401,{"error":"Sign in required"}); return
            with sqlite3.connect(DB) as db:
                db.row_factory=sqlite3.Row; rows=db.execute("SELECT * FROM submissions WHERE name=? ORDER BY id DESC LIMIT 20",(name,)).fetchall()
            self.send_json(200,[dict(r)|{"createdAt":r["created_at"]} for r in rows]); return
        if path == "/api/leaderboard":
            with sqlite3.connect(DB) as db:
                db.row_factory=sqlite3.Row; rows=db.execute("SELECT name,MAX(score) AS best_score,COUNT(*) AS attempts,MAX(created_at) AS latest FROM submissions GROUP BY name ORDER BY best_score DESC,latest ASC LIMIT 100").fetchall()
            self.send_json(200,[{"rank":i+1,"name":r["name"],"score":r["best_score"],"attempts":r["attempts"],"latest":r["latest"]} for i,r in enumerate(rows)]); return
        if path == "/api/admin/submissions":
            if not is_admin(self): self.send_json(401,{"error":"Admin sign-in required"}); return
            with sqlite3.connect(DB) as db:
                db.row_factory=sqlite3.Row; rows=db.execute("SELECT * FROM submissions ORDER BY id DESC LIMIT 500").fetchall()
            self.send_json(200,[dict(r)|{"createdAt":r["created_at"]} for r in rows]); return
        if path == "/api/admin/questions":
            if not is_admin(self): self.send_json(401,{"error":"Admin sign-in required"}); return
            with sqlite3.connect(DB) as db:
                db.row_factory=sqlite3.Row; rows=db.execute("SELECT * FROM questions ORDER BY id DESC").fetchall()
            self.send_json(200,[question_from_row(r) for r in rows]); return
        super().do_GET()
    def do_POST(self):
        path=urlparse(self.path).path
        try:
            if path == "/api/register":
                p=body(self); name=str(p.get("name","")).strip()[:80]; password=str(p.get("password",""))
                if len(name)<2: self.send_json(400,{"error":"Enter a name with at least 2 characters"}); return
                if len(password)<6: self.send_json(400,{"error":"Password must be at least 6 characters"}); return
                salt=secrets.token_hex(16)
                with sqlite3.connect(DB) as db: db.execute("INSERT INTO users(name,salt,password_hash,created_at) VALUES(?,?,?,?)",(name,salt,hash_password(password,salt),now())); db.commit()
                token=secrets.token_urlsafe(32)
                with LOCK: SESSIONS[token]=name
                self.send_json(201,{"ok":True,"name":name},"session="+token+"; HttpOnly; SameSite=Lax; Path=/"); return
            if path == "/api/login":
                p=body(self); name=str(p.get("name","")).strip(); password=str(p.get("password",""))
                with sqlite3.connect(DB) as db: row=db.execute("SELECT * FROM users WHERE lower(name)=lower(?)",(name,)).fetchone()
                if not row or not hmac.compare_digest(row[3],hash_password(password,row[2])): self.send_json(401,{"error":"Name or password is incorrect"}); return
                token=secrets.token_urlsafe(32)
                with LOCK: SESSIONS[token]=row[1]
                self.send_json(200,{"ok":True,"name":row[1]},"session="+token+"; HttpOnly; SameSite=Lax; Path=/"); return
            if path == "/api/logout":
                token=cookie_token(self,"session")
                with LOCK:
                    if token: SESSIONS.pop(token,None)
                self.send_json(200,{"ok":True},"session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/"); return
            if path == "/api/admin/login":
                password=str(body(self).get("password",""))
                if not hmac.compare_digest(password,ADMIN_PASSWORD): self.send_json(401,{"error":"Incorrect admin password"}); return
                token=secrets.token_urlsafe(32)
                with LOCK: ADMIN_SESSIONS[token]=True
                self.send_json(200,{"ok":True},"admin_session="+token+"; HttpOnly; SameSite=Lax; Path=/"); return
            if path == "/api/admin/logout":
                token=cookie_token(self,"admin_session")
                with LOCK:
                    if token: ADMIN_SESSIONS.pop(token,None)
                self.send_json(200,{"ok":True},"admin_session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/"); return
            if path == "/api/admin/questions":
                if not is_admin(self): self.send_json(401,{"error":"Admin sign-in required"}); return
                p=body(self); subject=str(p.get("subject","General"))[:60]; chapter=str(p.get("chapter","Mixed"))[:80]; question=str(p.get("question",""))[:500]; options=p.get("options",[]); difficulty=int(p.get("difficulty",1)); correct=int(p.get("correctIndex",0))
                if not question or not isinstance(options,list) or len(options)!=4 or correct not in range(4) or difficulty not in (1,2,3): self.send_json(400,{"error":"Provide a question, four options, valid difficulty and correct answer"}); return
                with sqlite3.connect(DB) as db: cur=db.execute("INSERT INTO questions(subject,chapter,difficulty,question,options_json,correct_index,created_at) VALUES(?,?,?,?,?,?,?)",(subject,chapter,difficulty,question,json.dumps([str(x)[:180] for x in options]),correct,now())); db.commit()
                self.send_json(201,{"ok":True,"id":cur.lastrowid}); return
            if path == "/api/submissions":
                name=session_name(self)
                if not name: self.send_json(401,{"error":"Sign in before submitting a score"}); return
                level,tier,score,correct,wrong,skipped,total,seconds,created=safe_score(body(self))
                with sqlite3.connect(DB) as db: db.execute("INSERT INTO submissions(name,level,tier,score,correct,wrong,skipped,total,seconds,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",(name,level,tier,score,correct,wrong,skipped,total,seconds,created)); db.commit()
                self.send_json(201,{"ok":True}); return
            self.send_error(404)
        except sqlite3.IntegrityError: self.send_json(409,{"error":"That name already has an account"})
        except Exception as exc: self.send_json(400,{"error":str(exc)})
    def do_DELETE(self):
        if not is_admin(self): self.send_json(401,{"error":"Admin sign-in required"}); return
        path=urlparse(self.path).path
        if path.startswith("/api/admin/questions/"):
            try: qid=int(path.rsplit("/",1)[1])
            except ValueError: self.send_json(400,{"error":"Invalid question id"}); return
            with sqlite3.connect(DB) as db: db.execute("DELETE FROM questions WHERE id=?",(qid,)); db.commit()
            self.send_json(200,{"ok":True}); return
        self.send_error(404)

if __name__ == "__main__":
    init_db(); port=int(os.environ.get("PORT","8000")); print(f"IQ test running at http://127.0.0.1:{port}"); ThreadingHTTPServer(("0.0.0.0",port),Handler).serve_forever()
