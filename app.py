#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""低值易耗品使用关联系统 — Python3 标准库 only + SQLite. Run: python3 app.py --host 0.0.0.0 --port 8090 [--tls --cert X --key Y]"""
import os, sys, json, csv, io, re, hashlib, hmac, secrets, sqlite3, argparse, ssl, math, struct, zlib, binascii
from datetime import date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

DATA_DIR = os.environ.get("LOWVALUE_DATA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
BASE_PATH = os.environ.get("LOWVALUE_BASE_PATH","").rstrip("/")
os.makedirs(DATA_DIR, exist_ok=True)
DB = os.path.join(DATA_DIR, "lowvalue.db")

# Embedded image assets (base64 data URIs, see assets_data.py) so the app
# ships as text only. If an entry is missing, img() returns the original
# filename and the image is referenced / served as a real file next to app.py.
try:
    from assets_data import IMAGES
except Exception:
    IMAGES = {}
def img(name):
    return IMAGES.get(name, name)
def _embedded_image(name):
    uri = IMAGES.get(name)
    if uri and "," in uri:
        import base64 as _b64
        try:
            return _b64.b64decode(uri.split(",", 1)[1])
        except Exception:
            return None
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), "rb") as f:
            return f.read()
    except Exception:
        return None

PERMS = ["组织管理","种类管理","人员管理","库存管理","领用发放","报损审核","离职办理","采购管理","报表查看","账号权限管理","导入导出","系统设置"]
MODULES = [("/dashboard","仪表盘"),("/orgs","组织/人员/种类/库存管理"),("/categories","组织/人员/种类/库存管理"),("/employees","组织/人员/种类/库存管理"),("/inventory","组织/人员/种类/库存管理"),("/warnings","库存预警"),("/analytics","周期统计"),("/issuance","领用"),("/damages","报损"),("/reports","报表"),("/procurement","采购"),("/import-export","导入导出"),("/my","个人查询"),("/login","登录"),("/settings","组织/人员/种类/库存管理"),("/departures","离职办理"),("/audit","组织/人员/种类/库存管理")]
def module_for(path):
    for p,m in MODULES:
        if path==p or path.startswith(p+"/") or path.startswith(p+"?"):
            return m
    return "其他"

def db():
    c = sqlite3.connect(DB, timeout=30, check_same_thread=False); c.row_factory = sqlite3.Row
    try: c.execute("PRAGMA foreign_keys=ON")
    except Exception: pass
    return c

def init_db():
    c=db(); c.execute("PRAGMA journal_mode=WAL"); cur=c.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS roles(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, is_superadmin INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS role_perms(role_id INTEGER, perm TEXT, PRIMARY KEY(role_id,perm));
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, pw_hash TEXT, salt TEXT, role_id INTEGER, employee_id INTEGER, must_change_pw INTEGER DEFAULT 0, active INTEGER DEFAULT 1, created_at TEXT);
    CREATE TABLE IF NOT EXISTS orgs(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, level INTEGER, parent_id INTEGER, code TEXT);
    CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, code TEXT UNIQUE, unit TEXT, ref_price REAL DEFAULT 0, cycle_days INTEGER DEFAULT 365, low_threshold INTEGER DEFAULT 5, mgmt_type TEXT DEFAULT '消耗品', remark TEXT, active INTEGER DEFAULT 1, stock INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS employees(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, code TEXT UNIQUE, org_id INTEGER, phone TEXT, position TEXT, status TEXT DEFAULT '在职', departed_at TEXT, handover_note TEXT);
    CREATE TABLE IF NOT EXISTS issuances(id INTEGER PRIMARY KEY AUTOINCREMENT, number TEXT UNIQUE, employee_id INTEGER, category_id INTEGER, qty INTEGER, returned_qty INTEGER DEFAULT 0, damaged_qty INTEGER DEFAULT 0, issue_date TEXT, cycle_days INTEGER, expiry_date TEXT, status TEXT DEFAULT '在用', approval TEXT DEFAULT '已通过', remark TEXT, created_by TEXT);
    CREATE TABLE IF NOT EXISTS return_records(id INTEGER PRIMARY KEY AUTOINCREMENT, issuance_id INTEGER, qty INTEGER, date TEXT, condition TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS damages(id INTEGER PRIMARY KEY AUTOINCREMENT, issuance_id INTEGER, employee_id INTEGER, category_id INTEGER, qty INTEGER, report_date TEXT, reason TEXT, judge TEXT, amount REAL DEFAULT 0, pay_status TEXT DEFAULT '未赔', pay_date TEXT, receipt TEXT, override_reason TEXT, audit_status TEXT DEFAULT '已确认', created_by TEXT);
    CREATE TABLE IF NOT EXISTS suppliers(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, contact TEXT, phone TEXT);
    CREATE TABLE IF NOT EXISTS proc_orders(id INTEGER PRIMARY KEY AUTOINCREMENT, number TEXT UNIQUE, status TEXT DEFAULT '待审批', created_at TEXT, note TEXT, approved_by TEXT);
    CREATE TABLE IF NOT EXISTS proc_items(id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER, category_id INTEGER, qty INTEGER, price REAL DEFAULT 0, received_qty INTEGER DEFAULT 0, basis TEXT);
    CREATE TABLE IF NOT EXISTS stock_records(id INTEGER PRIMARY KEY AUTOINCREMENT, category_id INTEGER, type TEXT, qty INTEGER, price REAL DEFAULT 0, supplier TEXT, date TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS access_log(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, path TEXT, module TEXT, ip TEXT, ua TEXT, ts TEXT);
    CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, action TEXT, detail TEXT, ts TEXT);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS persistent_sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, created_at TEXT, expires_at TEXT);
    """)
    c.commit()
    # superadmin role + user
    r=cur.execute("SELECT id FROM roles WHERE is_superadmin=1").fetchone()
    if not r:
        cur.execute("INSERT INTO roles(name,is_superadmin) VALUES('超级管理员',1)"); rid=cur.lastrowid
        for p in PERMS: cur.execute("INSERT OR IGNORE INTO role_perms VALUES(?,?)",(rid,p))
        cur.execute("INSERT INTO roles(name,is_superadmin) VALUES('普通员工',0)"); rid2=cur.lastrowid
        cur.execute("INSERT OR IGNORE INTO role_perms VALUES(?,?)",(rid2,'个人查询'))
    else: rid=r[0]
    if not cur.execute("SELECT id FROM users WHERE username='admin'").fetchone():
        salt=secrets.token_hex(16); h=hashlib.pbkdf2_hmac('sha256',b'Demo@2026',salt.encode(),200000).hex()
        cur.execute("INSERT INTO users(username,pw_hash,salt,role_id,must_change_pw,created_at) VALUES('admin',?,?,?,1,?)",(h,salt,rid,datetime.now().isoformat()))
    for k,v in [("approval_issuance","0"),("approval_damage","0"),("approval_procurement","1")]:
        cur.execute("INSERT OR IGNORE INTO settings VALUES(?,?)",(k,v))
    c.commit()
    if cur.execute("SELECT COUNT(*) FROM categories").fetchone()[0]==0:
        seed(c)
    # V2 migration (idempotent, works on v1 DBs lacking scope columns). Runs
    # after seeding so seed users also get correct defaults. Only fills NULL
    # scope_level rows; never overwrites an explicitly set scope.
    migrate_user_scopes(cur)
    c.commit()
    c.close()

def seed(c):
    cur=c.cursor()
    cats=[("安全帽","AQM001","顶",68,730,10,"周转品","施工现场必备"),("绝缘手套","JYST002","双",45,180,20,"周转品",""),("光纤熔接保护套管","GXBH003","根",0.8,0,500,"消耗品",""),("扎带","ZD004","包",12,0,100,"消耗品",""),("绝缘胶带","JYJD005","卷",8,0,100,"消耗品",""),("标签打印机色带","BQSD006","卷",60,0,20,"消耗品",""),("光纤跳线","GXTx007","条",25,365,30,"周转品",""),("压线钳","YXQ008","把",120,1095,5,"周转品",""),("万用表","WYB009","台",180,1095,3,"周转品",""),("光功率计","GGLJ010","台",450,1095,3,"周转品",""),("脚扣/安全带","JKAQ011","套",280,730,5,"周转品","登高必备"),("对讲机","DJJ012","台",320,1095,5,"周转品",""),("电动工具电池","DDDC013","块",150,730,10,"周转品",""),("光纤清洁笔","GXQJ014","支",35,365,20,"消耗品","")]
    for x in cats: cur.execute("INSERT INTO categories(name,code,unit,ref_price,cycle_days,low_threshold,mgmt_type,remark,stock) VALUES(?,?,?,?,?,?,?,?,?)",(*x,50))
    # orgs: 3 depts
    def org(name,level,parent=None,code=""):
        cur.execute("INSERT INTO orgs(name,level,parent_id,code) VALUES(?,?,?,?)",(name,level,parent,code)); return cur.lastrowid
    depts={}
    for d in ["示例部门一","示例部门二","示例部门三"]:
        depts[d]=org(d,1,None,d[:2])
    centers={}; teams={}
    for d,cs in [("示例部门一",["示例中心一","示例中心二"]),("示例部门二",["示例中心三","示例中心四"]),("示例部门三",["示例中心五","示例中心六"])]:
        for cn in cs:
            cid=org(cn,2,depts[d],cn); centers[cn]=cid
            for tn in [cn+"一班组",cn+"二班组"]:
                teams[tn]=org(tn,3,cid,tn)
    emps=[("示例员工01","E001","示例中心一一班组","班组长"),("示例员工02","E002","示例中心一一班组","员工"),("示例员工03","E003","示例中心一二班组","员工"),("示例员工04","E004","示例中心二一班组","员工"),("示例员工05","E005","示例中心二二班组","班组长"),("示例员工06","E006","示例中心三一班组","维护员"),("示例员工07","E007","示例中心三二班组","维护员"),("示例员工08","E008","示例中心四一班组","班组长"),("示例员工09","E009","示例中心四二班组","维护员"),("示例员工10","E010","示例中心五一班组","员工"),("示例员工11","E011","示例中心五二班组","员工"),("示例员工12","E012","示例中心六一班组","工程师"),("示例员工13","E013","示例中心六二班组","工程师"),("示例员工14","E014","示例中心一一班组","员工"),("示例员工15","E015","示例中心三一班组","维护员")]
    emp_ids={}
    for name,code,team,pos in emps:
        cur.execute("INSERT INTO employees(name,code,org_id,phone,position) VALUES(?,?,?, ?,?)",(name,code,teams[team],"1380000"+code[1:],pos)); emp_ids[code]=cur.lastrowid
    # employee role users for E001/E002 for isolation test
    erole=cur.execute("SELECT id FROM roles WHERE name='普通员工'").fetchone()[0]
    for code,uname,pw in [("E001","demo1","Demo@2026"),("E002","demo2","Demo@2026")]:
        salt=secrets.token_hex(16); h=hashlib.pbkdf2_hmac('sha256',pw.encode(),salt.encode(),200000).hex()
        cur.execute("INSERT INTO users(username,pw_hash,salt,role_id,employee_id,created_at) VALUES(?,?,?,?,?,?)",(uname,h,salt,erole,emp_ids[code],datetime.now().isoformat()))
    cat={r[0]:r[1] for r in cur.execute("SELECT name,id FROM categories").fetchall()}
    today=date.today()
    def iss(emp,catname,qty,days_ago,cycle,returned=0):
        issd=today-timedelta(days=days_ago); exp=issd+timedelta(days=cycle)
        num=f"LY-{issd.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"
        cur.execute("INSERT INTO issuances(number,employee_id,category_id,qty,returned_qty,issue_date,cycle_days,expiry_date,status,created_by) VALUES(?,?,?,?,?,?,?,?,?, 'seed')",(num,emp_ids[emp],cat[catname],qty,returned,issd.isoformat(),cycle,exp.isoformat(),"在用" if returned<qty else "已归还"))
        return cur.lastrowid
    # in-cycle damage case: 安全帽 issued 30d ago cycle 730 -> in cycle
    i1=iss("E001","安全帽",1,30,730); cur.execute("INSERT INTO damages(issuance_id,employee_id,category_id,qty,report_date,reason,judge,amount,pay_status) VALUES(?,?,?,?,?,?, '个人补充',68,'未赔')",(i1,emp_ids["E001"],cat["安全帽"],1,today.isoformat(),"高空坠落损坏"))
    cur.execute("UPDATE issuances SET damaged_qty=1 WHERE id=?",(i1,))
    # out-of-cycle: 绝缘手套 issued 200d ago cycle 180 -> expired 20d ago
    i2=iss("E002","绝缘手套",2,200,180); cur.execute("INSERT INTO damages(issuance_id,employee_id,category_id,qty,report_date,reason,judge,amount,pay_status) VALUES(?,?,?,?,?,?, '公司补充',0,'已赔')",(i2,emp_ids["E002"],cat["绝缘手套"],1,today.isoformat(),"正常老化破损"))
    cur.execute("UPDATE issuances SET damaged_qty=1 WHERE id=?",(i2,))
    iss("E001","光纤跳线",3,10,365); iss("E003","万用表",1,5,1095); iss("E006","脚扣/安全带",1,20,730); iss("E010","绝缘胶带",10,2,0); iss("E002","扎带",5,3,0)
    cur.execute("INSERT INTO suppliers(name,contact,phone) VALUES('示例供应商甲','示例联系人甲','13900001111'),('示例供应商乙','示例联系人乙','13900002222')")
    c.commit()

def migrate_user_scopes(cur):
    """Add users.scope_level/scope_org_id if missing and fill NULL defaults.
    Rules (never silently grant global to a non-superadmin):
    - superadmin -> global
    - user bound to an employee -> team scope, scope_org_id = employee's org
    - other non-superadmin, unbound -> self (sees only own employee record,
      or no data if unbound)
    """
    cols=[r[1] for r in cur.execute("PRAGMA table_info(users)").fetchall()]
    if "scope_level" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN scope_level TEXT")
    if "scope_org_id" not in cols:
        cur.execute("ALTER TABLE users ADD COLUMN scope_org_id INTEGER")
    for u in cur.execute("SELECT u.id,u.employee_id,r.is_superadmin FROM users u LEFT JOIN roles r ON r.id=u.role_id WHERE u.scope_level IS NULL OR u.scope_level=''").fetchall():
        uid, eid, is_sup = u[0], u[1], u[2]
        if is_sup:
            cur.execute("UPDATE users SET scope_level='global',scope_org_id=NULL WHERE id=?", (uid,))
        elif eid:
            org = cur.execute("SELECT org_id FROM employees WHERE id=?", (eid,)).fetchone()
            cur.execute("UPDATE users SET scope_level='team',scope_org_id=? WHERE id=?", (org[0] if org else None, uid))
        else:
            cur.execute("UPDATE users SET scope_level='self',scope_org_id=NULL WHERE id=?", (uid,))

def org_subtree_ids(org_id):
    """All org ids in the subtree rooted at org_id (itself + descendants)."""
    if not org_id:
        return []
    c=db(); seen=[]; frontier=[int(org_id)]
    while frontier:
        nxt=[]
        for oid in frontier:
            if oid in seen:
                continue
            seen.append(oid)
            nxt += [r[0] for r in c.execute("SELECT id FROM orgs WHERE parent_id=?", (oid,)).fetchall()]
        frontier=nxt
    c.close(); return seen

def org_level_of(org_id):
    if not org_id:
        return None
    c=db(); r=c.execute("SELECT level FROM orgs WHERE id=?", (org_id,)).fetchone(); c.close()
    return r[0] if r else None

def visible_org_ids(sess):
    """None = all orgs (global/superadmin); else list of org ids in scope.
    For 'self' this is only the bound employee's org (used to resolve that
    employee; data filtering for self is by employee_id, not org)."""
    if not sess:
        return []
    if sess.get("is_superadmin"):
        return None
    lvl=sess.get("scope_level") or "self"
    if lvl=="global":
        return None
    if lvl=="self":
        eid=sess.get("employee_id")
        if not eid:
            return []
        c=db(); r=c.execute("SELECT org_id FROM employees WHERE id=?", (eid,)).fetchone(); c.close()
        return [r[0]] if r and r[0] else []
    oid=sess.get("scope_org_id")
    if not oid:
        return []
    return org_subtree_ids(oid)

def visible_employee_ids(sess):
    """None = all employees; else list of employee ids visible to sess."""
    if not sess:
        return []
    if sess.get("is_superadmin"):
        return None
    lvl=sess.get("scope_level") or "self"
    if lvl=="global":
        return None
    if lvl=="self":
        return [sess["employee_id"]] if sess.get("employee_id") else []
    orgs=visible_org_ids(sess)
    if not orgs:
        return []
    c=db(); rows=c.execute("SELECT id FROM employees WHERE org_id IN (%s)" % ",".join("?"*len(orgs)), orgs).fetchall(); c.close()
    return [r[0] for r in rows]

def emp_in_clause(sess, col="employee_id"):
    """(sql_fragment, params) to restrict a query to visible employees.
    Empty fragment = no restriction (global)."""
    ids=visible_employee_ids(sess)
    if ids is None:
        return ("", [])
    if not ids:
        return (" AND 1=0 ", [])
    return (" AND %s IN (%s)" % (col, ",".join("?"*len(ids))), list(ids))

def scope_label(sess):
    if not sess:
        return "未登录"
    if sess.get("is_superadmin"):
        return "全局"
    lvl=sess.get("scope_level") or "self"
    if lvl=="global":
        return "全局"
    if lvl=="self":
        return "仅本人"
    oid=sess.get("scope_org_id")
    name=org_name(oid) if oid else ""
    return {"dept": f"部门：{name}", "center": f"中心：{name}", "team": f"班组：{name}"}.get(lvl, "仅本人")

def scope_text_for_account(row):
    """Readable scope text for a users-table row (has scope_level/org/role)."""
    if row["is_superadmin"]:
        return "全局"
    lvl=row["scope_level"] or "self"
    if lvl=="global":
        return "全局"
    if lvl=="self":
        return "仅本人"
    name=org_name(row["scope_org_id"]) if row["scope_org_id"] else ""
    return {"dept": f"部门：{name}", "center": f"中心：{name}", "team": f"班组：{name}"}.get(lvl, "仅本人")

def org_chain(oid):
    """{level: org_id} for oid and its ancestors."""
    out={}; c=db()
    while oid:
        r=c.execute("SELECT level,parent_id FROM orgs WHERE id=?", (oid,)).fetchone()
        if not r:
            break
        out[r[0]]=oid; oid=r[1]
    c.close(); return out

def resolve_view(sess, q):
    """Resolve the dashboard/analytics org view from query params + sess scope.
    Returns (view_org_id_or_None, selected_dept, selected_center, selected_team, forced_notice).
    view_org_id None means global view (only for global/superadmin).
    Out-of-scope params are ignored with a notice (never trusted)."""
    allowed=visible_org_ids(sess)
    is_self=(not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="self"
    def _int(v):
        try:
            return int(v) if v not in (None, "") else None
        except Exception:
            return None
    req_dept=_int(q.get("dept", [""])[0]); req_center=_int(q.get("center", [""])[0]); req_team=_int(q.get("team", [""])[0])
    forced=""
    def _ok(oid, level):
        if oid is None:
            return False
        if org_level_of(oid)!=level:
            return False
        if allowed is not None and oid not in allowed:
            return False
        return True
    for req, lvl in ((req_dept, 1), (req_center, 2), (req_team, 3)):
        if req is not None and not _ok(req, lvl):
            forced="注意：你请求的组织范围超出了你的权限范围，已回到你的权限范围。"
            req_dept=req_center=req_team=None
            break
    if is_self:
        # Self users filter by employee, not by an org view.
        return (None, None, None, None, forced)
    if req_team is not None:
        chain=org_chain(req_team); return (req_team, chain.get(1), chain.get(2), req_team, forced)
    if req_center is not None:
        chain=org_chain(req_center); return (req_center, chain.get(1), req_center, None, forced)
    if req_dept is not None:
        return (req_dept, req_dept, None, None, forced)
    if allowed is None:
        return (None, None, None, None, forced)
    # Scoped default: the user's own scope root.
    oid=sess.get("scope_org_id")
    if not oid:
        return (None, None, None, None, forced)
    chain=org_chain(oid); lvl=org_level_of(oid)
    if lvl==1:
        return (oid, oid, None, None, forced)
    if lvl==2:
        return (oid, chain.get(1), oid, None, forced)
    return (oid, chain.get(1), chain.get(2), oid, forced)

def view_employee_ids(sess, view_org_id):
    """Employee ids for a dashboard/analytics view: intersect session scope
    with the view subtree (or the session scope if view is global)."""
    sess_ids=visible_employee_ids(sess)
    if view_org_id is None:
        return sess_ids
    sub_orgs=org_subtree_ids(view_org_id)
    if not sub_orgs:
        return []
    c=db(); rows=c.execute("SELECT id FROM employees WHERE org_id IN (%s)" % ",".join("?"*len(sub_orgs)), sub_orgs).fetchall(); c.close()
    view_ids=[r[0] for r in rows]
    if sess_ids is None:
        return view_ids
    return [i for i in view_ids if i in sess_ids]

def warning_levels():
    """(rows, counts) for inventory warnings. Row: dict with level etc."""
    c=db(); cats=c.execute("SELECT * FROM categories WHERE active=1 ORDER BY id").fetchall()
    t30=(date.today()-timedelta(days=30)).isoformat()
    rows=[]; counts={"断货": 0, "紧急": 0, "预警": 0, "正常": 0}
    for cat in cats:
        inuse=c.execute("SELECT COALESCE(SUM(qty-returned_qty-damaged_qty),0) FROM issuances WHERE category_id=? AND status='在用'", (cat["id"],)).fetchone()[0]
        last30=c.execute("SELECT COALESCE(SUM(qty),0) FROM issuances WHERE category_id=? AND issue_date>=?", (cat["id"], t30)).fetchone()[0]
        daily=round(last30/30, 2)
        eta=round(cat["stock"]/daily, 1) if daily>0 else None
        stock=cat["stock"]; thr=cat["low_threshold"]
        if stock==0:
            level="断货"
        elif stock<=thr*0.5:
            level="紧急"
        elif stock<=thr:
            level="预警"
        else:
            level="正常"
        counts[level]+=1
        sugg=max(0, thr*2-stock) if level!="正常" else 0
        rows.append({"cat": cat, "inuse": inuse, "last30": last30, "daily": daily, "eta": eta, "level": level, "sugg": sugg})
    c.close(); return rows, counts

SESSIONS={}  # token -> dict(user_id,username,role_id,is_superadmin,perms,employee_id,csrf)
def hash_pw(pw,salt): return hashlib.pbkdf2_hmac('sha256',pw.encode(),salt.encode(),200000).hex()
PW_HINT="新密码至少 10 位，须包含大写字母、小写字母、数字、符号中的至少 3 类，不能包含用户名，不能与旧密码相同，不能是常见弱口令。"
COMMON_WEAK={"123456","12345678","123456789","1234567890","12345678910","password","password1","password123","123456a","qwerty","qwerty123","111111","000000","abc123","123abc","letmein","welcome","changeme","12345","1234567"}
def pw_strength_error(pw, username="", old_hash=None, old_salt=None):
    if len(pw) < 10: return "密码至少 10 位"
    cats=0
    if any(c.isupper() for c in pw): cats+=1
    if any(c.islower() for c in pw): cats+=1
    if any(c.isdigit() for c in pw): cats+=1
    if any(not c.isalnum() for c in pw): cats+=1
    if cats < 3: return "须包含大写字母、小写字母、数字、符号中的至少 3 类"
    if username and len(username) >= 3 and username.lower() in pw.lower(): return "不能包含用户名"
    if old_hash and old_salt and hash_pw(pw, old_salt) == old_hash: return "不能与旧密码相同"
    if pw.lower() in COMMON_WEAK: return "不能使用常见弱口令"
    return ""
def get_user(uid):
    c=db(); r=c.execute("SELECT u.*,r.name rname,r.is_superadmin FROM users u LEFT JOIN roles r ON r.id=u.role_id WHERE u.id=?",(uid,)).fetchone(); c.close(); return r
def user_perms(role_id):
    c=db(); ps=[r[0] for r in c.execute("SELECT perm FROM role_perms WHERE role_id=?",(role_id,)).fetchall()]; c.close(); return set(ps)
def org_name(oid):
    if not oid: return ""
    c=db(); r=c.execute("SELECT name FROM orgs WHERE id=?",(oid,)).fetchone(); c.close(); return r[0] if r else ""
def org_path(oid):
    parts=[]; c=db()
    while oid:
        r=c.execute("SELECT name,parent_id FROM orgs WHERE id=?",(oid,)).fetchone()
        if not r: break
        parts.append(r[0]); oid=r[1]
    c.close(); return "/".join(reversed(parts))
def cat_map():
    c=db(); m={r[0]:dict(r) for r in c.execute("SELECT * FROM categories").fetchall()}; c.close(); return m
def audit(uid,uname,action,detail,conn=None):
    if conn is not None:
        conn.execute("INSERT INTO audit_log(user_id,username,action,detail,ts) VALUES(?,?,?,?,?)",(uid,uname,action,detail,datetime.now().isoformat())); return
    c=db(); c.execute("INSERT INTO audit_log(user_id,username,action,detail,ts) VALUES(?,?,?,?,?)",(uid,uname,action,detail,datetime.now().isoformat())); c.commit(); c.close()
def setting(k):
    c=db(); r=c.execute("SELECT v FROM settings WHERE k=?",(k,)).fetchone(); c.close(); return r[0] if r else ""
def today_s(): return date.today().isoformat()
def esc(s): return ("" if s is None else str(s)).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;")

CSS=""":root{--bg:#f1f5f9;--card:#fff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--primary:#4f46e5;--primary-dark:#4338ca;--sidebar-w:240px}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;margin:0;background:var(--bg);color:var(--text);line-height:1.6;font-size:14px}
a{color:var(--primary);text-decoration:none}
a:hover{color:#6366f1}
.layout{display:flex;min-height:100vh}
.sidebar{width:var(--sidebar-w);flex-shrink:0;background:#fff;border-right:1px solid var(--border);padding:20px 14px;position:sticky;top:0;height:100vh;overflow-y:auto}
.sidebar .brand{display:flex;gap:12px;align-items:center;font-size:17px;font-weight:700;padding:2px 8px 20px;color:#0f172a}
.brand-logo{display:inline-flex;width:36px;height:36px;background:linear-gradient(135deg,#818cf8,#06b6d4);color:#fff;border-radius:10px;align-items:center;justify-content:center;font-size:20px;flex-shrink:0;box-shadow:0 4px 12px rgba(99,102,241,.4)}
.sidebar .brand small{display:block;font-size:12px;font-weight:400;color:#64748b;margin-top:2px}
.side-nav{display:flex;flex-direction:column;gap:2px}
.side-nav a{display:flex;align-items:center;gap:12px;padding:11px 12px;border-radius:10px;color:#475569;font-size:14px}
.side-nav a:hover{background:#f1f5f9;color:#0f172a}
.side-nav a.active{background:#eef2ff;color:#4f46e5;font-weight:600;box-shadow:inset 3px 0 0 #4f46e5}
.side-nav .nav-ic{width:20px;text-align:center}
.nav-ic-img{width:20px;height:20px;object-fit:cover;border-radius:5px;flex-shrink:0}
.mobile-nav .nav-ic-img{width:24px;height:24px;border-radius:6px}
.kpi-icon-img{width:52px;height:52px;object-fit:cover;border-radius:14px;flex-shrink:0}
.brand-logo img{width:100%;height:100%;object-fit:cover;border-radius:10px;display:block}
.nav-label{padding:18px 12px 6px;font-size:11px;color:#64748b;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.nav-label:first-child{padding-top:4px}
.maincol{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{background:#fff;border-bottom:1px solid var(--border);padding:0 28px;height:64px;display:flex;align-items:center;gap:18px;position:sticky;top:0;z-index:10;box-shadow:0 1px 3px rgba(15,23,42,.06)}
.topbar .sysname{font-size:18px;font-weight:700;letter-spacing:-.01em;white-space:nowrap}
.scope-badge{display:inline-block;background:#eef2ff;color:#4f46e5;border:1px solid #c7d2fe;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.menu-btn{display:none;border:1px solid #e2e8f0;background:#fff;border-radius:10px;width:38px;height:38px;font-size:18px;cursor:pointer;color:#475569}
.avatar{display:inline-flex;width:34px;height:34px;border-radius:50%;background:linear-gradient(135deg,#818cf8,#06b6d4);color:#fff;align-items:center;justify-content:center;font-weight:700;font-size:14px}
main{max-width:1280px;width:100%;margin:0 auto;padding:28px;flex:1}
main h2{font-size:22px;font-weight:700;margin:0 0 18px;letter-spacing:-.01em}
.page-foot{text-align:center;color:#94a3b8;font-size:12px;padding:16px 28px 96px}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:22px 24px;margin-bottom:18px;box-shadow:0 1px 3px rgba(15,23,42,.06);transition:box-shadow .2s}
main .card{overflow-x:auto;-webkit-overflow-scrolling:touch}
.stat-hero{background:linear-gradient(135deg,#4f46e5,#7c3aed 55%,#06b6d4);color:#fff;border:none;border-radius:20px;padding:28px 30px;margin-bottom:18px;box-shadow:0 12px 32px rgba(79,70,229,.28)}
.stat-hero h2{color:#fff;margin:0 0 8px}
.stat-hero p{color:#e0e7ff;margin:4px 0}
.stat-hero .hero-nums{display:flex;gap:32px;flex-wrap:wrap;margin-top:18px}
.stat-hero .hero-nums div b{display:block;font-size:34px;line-height:1.2}
.stat-hero .hero-nums div span{color:#c7d2fe;font-size:13px}
.bar-track{background:#f1f5f9;border-radius:999px;height:8px;overflow:hidden;min-width:120px}
.bar-fill{background:linear-gradient(90deg,#6366f1,#06b6d4);height:100%;border-radius:999px}
.month-card{background:#fff}
.filterbar{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 20px;margin-bottom:18px;display:flex;gap:12px;flex-wrap:wrap;align-items:center;box-shadow:0 1px 3px rgba(15,23,42,.04)}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{padding:14px 16px;text-align:left;vertical-align:top}
th{background:#f8fafc;color:#64748b;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;border-bottom:1px solid var(--border)}
td{border-bottom:1px solid #f1f5f9}
tbody tr:hover{background:#f8fafc}
td.num,th.num{text-align:right}
input,select,textarea{padding:10px 14px;border:1px solid #e2e8f0;border-radius:10px;margin:3px;font-size:14px;background:#f8fafc;color:#0f172a}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--primary);background:#fff;box-shadow:0 0 0 3px rgba(79,70,229,.15)}
button,.btn{background:var(--primary);color:#fff;border:0;padding:10px 18px;border-radius:10px;cursor:pointer;text-decoration:none;display:inline-block;font-size:14px;font-weight:600;box-shadow:0 1px 2px rgba(79,70,229,.3);transition:background .15s,box-shadow .15s}
button:hover,.btn:hover{background:#6366f1;color:#fff}
.btn-ghost{background:#fff;color:#334155;border:1px solid #e2e8f0;box-shadow:none}
.btn-ghost:hover{background:#f8fafc;border-color:#c7d2fe;color:var(--primary)}
.btn-danger{background:#e11d48;box-shadow:0 1px 2px rgba(225,29,72,.3)}
.btn-danger:hover{background:#f43f5e}
.warn{color:#be123c;font-weight:600} .ok{color:#15803d;font-weight:600}
.tag,.badge{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:600;background:#fff1f2;color:#be123c;border:1px solid #fecdd3}
.badge-warn{background:#fffbeb;color:#b45309;border-color:#fde68a}
.badge-ok{background:#f0fdf4;color:#15803d;border-color:#bbf7d0}
.badge-info{background:#eef2ff;color:#4f46e5;border-color:#c7d2fe}
.badge-danger{background:#fff1f2;color:#be123c;border-color:#fecdd3}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:18px;margin-bottom:18px}
.kpi-label{color:var(--muted);font-size:13px}
.stat,.kpi-value{font-size:30px;font-weight:700;line-height:1.2;margin-top:4px}
.kpi-sub{color:var(--muted);font-size:12px;margin-top:2px}
.kpi-card{display:flex;gap:16px;align-items:flex-start;transition:transform .2s,box-shadow .2s}
.kpi-card:hover{transform:translateY(-2px);box-shadow:0 8px 24px rgba(15,23,42,.10)}
.kpi-icon{width:52px;height:52px;border-radius:14px;display:flex;align-items:center;justify-content:center;font-size:23px;flex-shrink:0;color:#fff}
.kpi-blue{background:linear-gradient(135deg,#6366f1,#4f46e5)} .kpi-green{background:linear-gradient(135deg,#34d399,#059669)} .kpi-orange{background:linear-gradient(135deg,#fbbf24,#f97316)} .kpi-red{background:linear-gradient(135deg,#fb7185,#e11d48)} .kpi-purple{background:linear-gradient(135deg,#c084fc,#7c3aed)}
.auth-wrap{max-width:520px;margin:80px auto;padding:0 16px}
.flash-ok{background:#f0fdf4;border-color:#bbf7d0;color:#15803d}
.flash-err{background:#fff1f2;border-color:#fecdd3;color:#be123c}
.quick-actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.quick-actions b{margin-right:4px}
.topbar-search{display:flex;gap:6px;align-items:center}
.topbar-search input{margin:0;width:200px;padding:9px 14px;background:#f1f5f9;border-color:transparent;border-radius:999px}
.topbar-search input:focus{background:#fff}
.topbar-search button{padding:9px 16px}
.trend-up{color:#15803d;font-weight:600}
.trend-down{color:#be123c;font-weight:600}
.dash-cols{display:grid;grid-template-columns:1fr;gap:18px;margin-bottom:18px}
.dash-cols .card{margin-bottom:0}
.activity li{padding:8px 0;border-bottom:1px solid #f1f5f9}
.activity li:last-child{border-bottom:none}
.mobile-nav{display:none}
.login-page{color:#0f172a;min-height:100vh;background:radial-gradient(1000px 600px at 12% 8%,rgba(129,140,248,.18) 0%,rgba(129,140,248,0) 55%),radial-gradient(900px 600px at 90% 90%,rgba(6,182,212,.14) 0%,rgba(6,182,212,0) 55%),linear-gradient(180deg,#eef2ff 0%,#f1f5f9 55%,#f8fafc 100%);background-attachment:fixed}
.login-shell{max-width:1120px;margin:0 auto;padding:32px 20px 24px;display:grid;grid-template-columns:1.15fr .85fr;gap:36px;align-items:stretch;align-content:center;min-height:100vh}
.login-brand h1{font-size:36px;line-height:1.25;margin:0 0 12px;letter-spacing:-.02em}
.login-brand p{font-size:15px;line-height:1.7;color:#475569;margin:0 0 16px}
.login-brand .pill{display:inline-block;background:#eef2ff;border:1px solid #c7d2fe;padding:6px 14px;border-radius:999px;font-size:13px;margin-bottom:14px;color:#4f46e5}
.login-points{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.login-points div{background:#f8fafc;border:1px solid #e2e8f0;border-radius:16px;padding:11px 13px;font-size:13px;line-height:1.6}
.login-card{background:#fff;color:#0f172a;border-radius:20px;padding:26px 28px;box-shadow:0 16px 48px rgba(15,23,42,.12);align-self:center}
.login-card h2{color:#0f172a;margin:0 0 6px;font-size:25px}
.login-card .sub{color:#64748b;font-size:14px;margin-bottom:18px}
.login-card input{width:100%;padding:12px 14px;font-size:15px}
.login-card button{width:100%;padding:12px;font-size:16px;margin-top:12px}
.login-foot{grid-column:1 / -1;text-align:center;color:#64748b;font-size:13px}
.login-brand{background:#fff;border-radius:20px;overflow:hidden;box-shadow:0 8px 32px rgba(15,23,42,.08);display:flex;flex-direction:column}
.login-hero-img{width:100%;flex:1;min-height:120px;background-color:#e0e7ff;background-image:url('login-hero.jpg');background-size:cover;background-position:center;background-repeat:no-repeat}
.login-brand-body{padding:20px 26px 22px}
.login-brand .pill img{width:16px;height:16px;object-fit:cover;border-radius:4px;vertical-align:-3px;margin-right:6px}
.login-points img{width:20px;height:20px;object-fit:cover;border-radius:5px;vertical-align:-4px;margin-right:6px}
.stat-hero .hero-ic{width:28px;height:28px;object-fit:cover;border-radius:7px;vertical-align:-6px;margin-right:8px}
@media (max-width:900px){
.login-shell{grid-template-columns:1fr;padding:24px 16px;gap:24px}.login-brand h1{font-size:32px}.login-hero-img{height:140px;flex:none}
.layout{flex-direction:column}
.sidebar{position:fixed;left:0;top:0;bottom:0;z-index:30;width:260px;transform:translateX(-110%);transition:transform .2s;box-shadow:0 0 32px rgba(15,23,42,.2);background:#fff}
body.sidebar-open .sidebar{transform:none}
.menu-btn{display:inline-flex;align-items:center;justify-content:center}
.topbar{flex-wrap:wrap;height:auto;padding:12px 16px;gap:10px}
.topbar-search{order:3;width:100%}
.topbar-search input{flex:1;width:auto;border-radius:999px}
main{padding:18px;padding-bottom:96px}
.grid{grid-template-columns:repeat(2,1fr)}
.card{padding:18px}
input,select,textarea{font-size:16px}
button,.btn{min-height:44px}
.card form input,.card form select{width:100%;box-sizing:border-box}
.card form input[type=checkbox]{width:auto}
.card form button{width:100%;margin-top:8px}
table button,table .btn{min-height:36px}
.mobile-nav{display:flex;position:fixed;left:0;right:0;bottom:0;z-index:20;background:#fff;border-top:1px solid var(--border);padding:6px 4px calc(6px + env(safe-area-inset-bottom))}
.mobile-nav a{flex:1;display:flex;flex-direction:column;align-items:center;gap:2px;padding:6px 2px;border-radius:10px;color:#64748b;font-size:11px}
.mobile-nav a.active{background:#eef2ff;color:var(--primary);font-weight:600}
.mobile-nav .nav-ic{font-size:20px;width:auto}
.page-foot{padding-bottom:96px}
}
@media (max-width:600px){
.grid{grid-template-columns:1fr}
.stat-hero .hero-nums{gap:18px}
}
@media (min-width:1440px){
main{max-width:1440px}
.sidebar{width:260px}
.login-shell{max-width:1240px}
}
@media (min-width:1920px){
main{max-width:1720px}
.grid{grid-template-columns:repeat(auto-fill,minmax(250px,1fr))}
.dash-cols{grid-template-columns:1fr 1fr}
}
@media (min-width:2560px){
main{max-width:2040px}
}

/* ---- 动效：入场 + 悬停（主界面与登录后页面共用） ---- */
@keyframes lv-rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
@keyframes lv-fade{from{opacity:0}to{opacity:1}}
@keyframes lv-slide-l{from{opacity:0;transform:translateX(-18px)}to{opacity:1;transform:translateX(0)}}
@keyframes lv-slide-d{from{opacity:0;transform:translateY(-10px)}to{opacity:1;transform:translateY(0)}}
@keyframes lv-slide-u{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
@keyframes lv-kenburns{from{transform:scale(1)}to{transform:scale(1.07)}}
@keyframes lv-grad{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%}}
@keyframes lv-shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-7px)}40%{transform:translateX(7px)}60%{transform:translateX(-5px)}80%{transform:translateX(5px)}}
/* 登录页（主界面）入场 */
.login-brand{animation:lv-slide-l .55s cubic-bezier(.2,.7,.2,1) backwards}
.login-brand-body>*:not(.login-points){animation:lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
.login-brand-body>*:nth-child(2){animation-delay:.06s}
.login-brand-body>*:nth-child(3){animation-delay:.12s}
.login-hero-img{animation:lv-kenburns 20s ease-in-out infinite alternate}
.login-points div{animation:lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
.login-points div:nth-child(1){animation-delay:.18s}
.login-points div:nth-child(2){animation-delay:.26s}
.login-points div:nth-child(3){animation-delay:.34s}
.login-points div:nth-child(4){animation-delay:.42s}
.login-card{animation:lv-rise .55s .1s cubic-bezier(.2,.7,.2,1) backwards}
.login-card button{transition:background .15s,box-shadow .15s,transform .15s}
.login-card button:hover{transform:translateY(-1px)}
.login-foot{animation:lv-fade .8s .35s backwards}
.flash-err{animation:lv-shake .45s ease}
/* 登录后：顶栏、侧栏入场 */
.topbar{animation:lv-slide-d .45s cubic-bezier(.2,.7,.2,1) backwards}
.sidebar{animation:lv-slide-l .5s cubic-bezier(.2,.7,.2,1) backwards}
.sidebar .brand{animation:lv-fade .5s .1s backwards}
.side-nav a{transition:background .15s,color .15s,transform .15s}
.side-nav a:hover{transform:translateX(3px)}
.mobile-nav{animation:lv-slide-u .45s .15s cubic-bezier(.2,.7,.2,1) backwards}
.avatar{transition:transform .2s}
.avatar:hover{transform:scale(1.1)}
/* 登录后：正文分区依次入场；网格卡片逐张入场 */
main>h2{animation:lv-rise .45s cubic-bezier(.2,.7,.2,1) backwards}
main>*{animation:lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
main>*:nth-child(2){animation-delay:.05s}
main>*:nth-child(3){animation-delay:.1s}
main>*:nth-child(4){animation-delay:.15s}
main>*:nth-child(5){animation-delay:.2s}
main>*:nth-child(6){animation-delay:.25s}
main>*:nth-child(n+7){animation-delay:.3s}
main>.grid,main>.dash-cols{animation:none}
.grid>*{animation:lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
.grid>*:nth-child(2){animation-delay:.06s}
.grid>*:nth-child(3){animation-delay:.12s}
.grid>*:nth-child(4){animation-delay:.18s}
.grid>*:nth-child(5){animation-delay:.24s}
.grid>*:nth-child(6){animation-delay:.3s}
.grid>*:nth-child(7){animation-delay:.36s}
.grid>*:nth-child(n+8){animation-delay:.42s}
.dash-cols>*{animation:lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
.dash-cols>*:nth-child(2){animation-delay:.08s}
/* 卡片与元素悬停 */
.card{transition:box-shadow .2s,transform .2s}
.kpi-icon-img{transition:transform .25s ease}
.kpi-card:hover .kpi-icon-img{transform:scale(1.1) rotate(-3deg)}
.stat{font-variant-numeric:tabular-nums}
.stat-hero{background-size:200% 200%;animation:lv-grad 14s ease infinite,lv-rise .5s cubic-bezier(.2,.7,.2,1) backwards}
.bar-fill{transition:width .9s cubic-bezier(.2,.7,.2,1)}
tbody tr{transition:background .15s ease}
tbody tr:nth-child(-n+10){animation:lv-fade .4s backwards}
tbody tr:nth-child(2){animation-delay:.04s}
tbody tr:nth-child(3){animation-delay:.08s}
tbody tr:nth-child(4){animation-delay:.12s}
tbody tr:nth-child(5){animation-delay:.16s}
tbody tr:nth-child(6){animation-delay:.2s}
tbody tr:nth-child(7){animation-delay:.24s}
tbody tr:nth-child(8){animation-delay:.28s}
tbody tr:nth-child(9){animation-delay:.32s}
tbody tr:nth-child(n+10){animation-delay:.36s}
button,.btn{transition:background .15s,box-shadow .15s,transform .15s,border-color .15s}
button:active,.btn:active{transform:scale(.97)}
@media (prefers-reduced-motion:reduce){
.login-brand,.login-brand-body>*,.login-points div,.login-card,.login-foot,.topbar,.sidebar,.sidebar .brand,.mobile-nav,main>*,.grid>*,.dash-cols>*,tbody tr,.stat-hero{animation:none!important}
.login-hero-img{animation:none}
.bar-fill{transition:none}
}

/* ---- 持续动效 + 悬停动效（标题常驻流动渐变；卡片/输入框悬停有反馈） ---- */
@keyframes lv-title-flow{to{background-position:200% center}}
@keyframes lv-shine{0%{transform:translateX(-130%)}55%,100%{transform:translateX(130%)}}
@keyframes lv-btn-pulse{0%,100%{box-shadow:0 1px 2px rgba(79,70,229,.3),0 0 0 0 rgba(79,70,229,.22)}50%{box-shadow:0 1px 2px rgba(79,70,229,.3),0 0 0 9px rgba(79,70,229,0)}}
.lv-title{position:relative;overflow:hidden;background:linear-gradient(90deg,#4f46e5,#7c3aed,#d946ef,#06b6d4,#4f46e5);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;-webkit-text-fill-color:transparent;animation:lv-title-flow 3s linear infinite}
.lv-title::after{content:"";position:absolute;inset:0;background:linear-gradient(105deg,transparent 42%,rgba(255,255,255,.8) 50%,transparent 58%);transform:translateX(-130%);animation:lv-shine 3.4s ease-in-out infinite;pointer-events:none}
main>h2.lv-title{animation:lv-rise .45s cubic-bezier(.2,.7,.2,1) backwards,lv-title-flow 3s linear infinite}
.login-brand-body h1.lv-title{animation:lv-rise .5s .06s cubic-bezier(.2,.7,.2,1) backwards,lv-title-flow 3s linear infinite}
/* 卡片悬停：上浮 + 加深阴影 + 描边变亮；光晕跟随鼠标更明显 */
main .card:hover{transform:translateY(-4px);box-shadow:0 14px 34px rgba(15,23,42,.12);border-color:#c7d2fe}
.login-card{transition:box-shadow .25s,transform .25s}
.login-card:hover{transform:translateY(-3px);box-shadow:0 22px 56px rgba(15,23,42,.16)}
.login-brand{transition:box-shadow .25s,transform .25s}
.login-brand:hover{transform:translateY(-3px);box-shadow:0 14px 40px rgba(15,23,42,.12)}
.card.fx-halo::before{background:radial-gradient(280px circle at var(--mx,50%) var(--my,50%),rgba(79,70,229,.20),transparent 70%)}
.filterbar{transition:box-shadow .2s,transform .2s,border-color .2s}
.filterbar:hover{transform:translateY(-2px);box-shadow:0 8px 24px rgba(15,23,42,.10);border-color:#c7d2fe}
tbody tr{transition:background .15s ease,box-shadow .15s ease}
tbody tr:hover{box-shadow:inset 3px 0 0 #4f46e5}
/* 输入框悬停 */
input,select,textarea{transition:border-color .15s,box-shadow .15s,background .15s}
input:hover,select:hover,textarea:hover{border-color:#a5b4fc;background:#fff;box-shadow:0 2px 10px rgba(79,70,229,.12)}
/* 登录按钮持续呼吸光晕 */
.login-card button{animation:lv-btn-pulse 2.6s ease-in-out infinite}
/* 背景跟随鼠标：柔和光晕跟着指针走（--mx/--my 由页面脚本更新） */
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;background:radial-gradient(560px circle at var(--mx,50%) var(--my,40%),rgba(79,70,229,.12),transparent 70%),radial-gradient(420px circle at calc(var(--mx,50%) + 130px) calc(var(--my,40%) + 100px),rgba(6,182,212,.09),transparent 70%)}
.layout{position:relative;z-index:1}
.login-shell{position:relative;z-index:1}
@media (prefers-reduced-motion:reduce){
.lv-title{animation:none;background:none;color:inherit;-webkit-text-fill-color:inherit}
.lv-title::after{display:none}
.login-card button{animation:none}
body::before{display:none}
}
"""
# Login hero artwork embedded as a data URI (assets_data.py); removing the
# entry there and placing login-hero.jpg next to app.py restores file use.
CSS = CSS.replace("url('login-hero.jpg')", "url('" + img("login-hero.jpg") + "')")

def page(sess, title, body, extra=""):
    if not sess:
        return f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)}</title><style>{CSS}</style></head>
<body class="login-page"><div class="login-shell"><div class="login-brand"><div class="login-hero-img" role="img" aria-label="低值易耗品管理示意图"></div><div class="login-brand-body"><span class="pill"><img src="{img('icon-brand.webp')}" alt="">低值易耗品管理</span><h1 class='lv-title'>低值易耗品使用关联系统</h1><p>部门 — 中心 — 班组三级管理，领用、周期、报损、离职、采购、报表一站式管好。</p><div class="login-points"><div><img src="{img('icon-issuance.webp')}" alt="">领用发放<br><span style="color:#64748b">自动算周期到期，自动扣库存</span></div><div><img src="{img('icon-damage.webp')}" alt="">周期报损<br><span style="color:#64748b">周期内个人补，周期外公司补</span></div><div><img src="{img('icon-departure.webp')}" alt="">离职收缴<br><span style="color:#64748b">在用物品不清，办不了离职</span></div><div><img src="{img('icon-analytics.webp')}" alt="">周期统计<br><span style="color:#64748b">分月、总计一直累积</span></div></div></div></div><div class="login-card"><h2>{esc(title)}</h2><div class="sub">请使用管理员或员工账号登录</div>{body}</div><div class="login-foot">请勿将账号转借他人 · 首次登录请立即修改初始密码</div></div>{extra}<script>document.addEventListener("pointermove",function(e){{var r=document.documentElement;r.style.setProperty("--mx",e.clientX+"px");r.style.setProperty("--my",e.clientY+"px");}},{{passive:true}});</script></body></html>"""
    perms=sess["perms"]
    def lk(p,label,icon,perm=None):
        if perm is None or perm in perms or sess["is_superadmin"]:
            return f'<a href="{p}"><img class="nav-ic-img" src="{img(icon)}" alt="">{label}</a>'
        return ""
    mobile_items=(lk('/dashboard','仪表盘','icon-dashboard.webp')+lk('/issuance','领用','icon-issuance.webp','领用发放')+lk('/damages','报损','icon-damage.webp','报损审核')+lk('/warnings','预警','icon-warning.webp','库存管理')+lk('/my','我的','icon-personal.webp'))
    def grp(label, items):
        return f'<div class="nav-label">{label}</div>{items}' if '<a ' in items else ''
    nav_items=(grp('总览', lk('/dashboard','仪表盘','icon-dashboard.webp'))
        +grp('组织与人员', lk('/orgs','组织管理','icon-org.webp','组织管理')+lk('/employees','人员管理','icon-people.webp','人员管理'))
        +grp('物资业务', lk('/categories','种类管理','icon-category.webp','种类管理')+lk('/inventory','库存管理','icon-inventory.webp','库存管理')+lk('/warnings','库存预警','icon-warning.webp','库存管理')
        +lk('/issuance','领用发放','icon-issuance.webp','领用发放')+lk('/damages','报损','icon-damage.webp','报损审核')+lk('/departures','离职办理','icon-departure.webp','离职办理')
        +lk('/procurement','采购管理','icon-procurement.webp','采购管理'))
        +grp('报表与工具', lk('/reports','报表','icon-reports.webp','报表查看')+lk('/analytics','周期统计','icon-analytics.webp','报表查看')
        +lk('/import-export','导入导出','icon-import.webp','导入导出')+lk('/my','个人查询','icon-personal.webp')
        +lk('/settings','账号权限','icon-settings.webp','账号权限管理')
        +lk('/audit','审计日志','icon-audit.webp','系统设置')))
    script="""<script>document.querySelectorAll('.side-nav a,.mobile-nav a').forEach(function(a){if(location.pathname===a.pathname){a.classList.add('active');}});var mb=document.getElementById('menuBtn');if(mb){mb.onclick=function(){document.body.classList.toggle('sidebar-open');};}document.querySelectorAll('.side-nav a').forEach(function(a){a.addEventListener('click',function(){document.body.classList.remove('sidebar-open');});});/* 动效：KPI 数字滚动累加 + 占比条从 0 展开；减弱动效时直接显示终值。 */(function(){function rm(){try{return window.matchMedia("(prefers-reduced-motion: reduce)").matches;}catch(e){return false;}}if(rm())return;document.querySelectorAll(".stat").forEach(function(el){var t=el.textContent.trim();var m=/^(¥)?([0-9]+(?:[.][0-9]+)?)$/.exec(t);if(!m)return;var pre=m[1]||"";var dec=(m[2].split(".")[1]||"").length;var target=parseFloat(m[2]);if(isNaN(target))return;var st=null,dur=900;function step(ts){if(!st)st=ts;var p=Math.min((ts-st)/dur,1);var e=1-Math.pow(1-p,3);el.textContent=pre+(target*e).toFixed(dec);if(p<1)requestAnimationFrame(step);else el.textContent=pre+target.toFixed(dec);}requestAnimationFrame(step);});document.querySelectorAll(".bar-fill").forEach(function(el){var w=el.style.width||"0%";el.style.width="0%";requestAnimationFrame(function(){requestAnimationFrame(function(){el.style.width=w;});});});})();document.addEventListener("pointermove",function(e){var r=document.documentElement;r.style.setProperty("--mx",e.clientX+"px");r.style.setProperty("--my",e.clientY+"px");},{passive:true});</script>"""
    return f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)}</title><style>{CSS}</style></head>
<body><div class="layout"><aside class="sidebar"><div class="brand"><span class="brand-logo"><img src="{img('icon-brand.webp')}" alt=""></span><span>低值易耗品系统<small>部门 · 中心 · 班组</small></span></div><nav class="side-nav">{nav_items}</nav></aside>
<div class="maincol"><header class="topbar"><button class="menu-btn" id="menuBtn" aria-label="菜单">☰</button><div><span class="sysname">{esc(title)}</span> <span class="scope-badge">范围：{esc(scope_label(sess))}</span></div><form method="get" action="/search" class="topbar-search"><input name="q" placeholder="搜索人员 / 种类 / 单号"><button>搜索</button></form><div><span class="avatar">{esc(sess['username'][:1])}</span> &nbsp; {esc(sess['username'])} &nbsp; <a href='/logout'>退出</a></div></header>
<main><h2 class="lv-title">{esc(title)}</h2>{body}</main><footer class="page-foot">低值易耗品使用管理系统 · 数据保存在本地数据库</footer><nav class="mobile-nav">{mobile_items}</nav></div></div>{extra}{script}</body></html>"""
def csrf_input(sess): return f'<input type="hidden" name="csrf" value="{sess["csrf"]}">'
def flash(msg):
    if not msg: return ""
    err=any(k in msg for k in ["失败","无法","超出","不能","无效","错误","被阻止","过于频繁"])
    return f'<div class="card {"flash-err" if err else "flash-ok"}">{msg}</div>'
def parse_multipart(body, ctype):
    # returns (fields dict, files dict name->(filename,bytes))
    m=re.search(r'boundary=([^;]+)', ctype or ""); 
    if not m: return {},{}
    b=m.group(1).strip().strip('"').encode(); parts=body.split(b"--"+b); fields={}; files={}
    for p in parts:
        if b"Content-Disposition" not in p: continue
        head,_,content=p.partition(b"\r\n\r\n"); content=content.rsplit(b"\r\n",1)[0]
        hm=re.search(rb'name="([^"]+)"(?:; filename="([^"]*)")?', head)
        if not hm: continue
        name=hm.group(1).decode()
        if hm.group(2) is not None: files[name]=(hm.group(2).decode(), content)
        else: fields[name]=content.decode(errors="ignore")
    return fields, files
def parse_body(h):
    ln=int(h.headers.get("Content-Length") or 0); raw=h.rfile.read(ln) if ln else b""
    ct=h.headers.get("Content-Type") or ""
    if "multipart/form-data" in ct: return parse_multipart(raw,ct), None
    q=parse_qs(raw.decode(errors="ignore")); return {k:v[0] for k,v in q.items()}, None
def send(h, code, body, ctype="text/html; charset=utf-8", extra_headers=None):
    if isinstance(body,str) and BASE_PATH and ctype.startswith("text/html"):
        body=body.replace('href="/',f'href="{BASE_PATH}/').replace("href='/",f"href='{BASE_PATH}/").replace('action="/',f'action="{BASE_PATH}/').replace("action='/",f"action='{BASE_PATH}/")
    b=body.encode() if isinstance(body,str) else body
    h.send_response(code); h.send_header("Content-Type",ctype); h.send_header("Content-Length",str(len(b)))
    if ctype.startswith("text/html") and not (extra_headers and any(k.lower()=="cache-control" for k,_ in extra_headers)):
        h.send_header("Cache-Control","no-store")
    if extra_headers:
        for k,v in extra_headers:
            if BASE_PATH and k.lower()=="location" and v.startswith("/") and not v.startswith(BASE_PATH+"/") and v!=BASE_PATH:
                v=BASE_PATH+v
            h.send_header(k,v)
    h.end_headers(); h.wfile.write(b)
def csv_response(h, filename, rows):
    buf=io.StringIO(); w=csv.writer(buf); w.writerows(rows)
    data=b"\xef\xbb\xbf"+buf.getvalue().encode()
    send(h,200,data,"text/csv; charset=utf-8",[("Content-Disposition",f"attachment; filename*=UTF-8''{filename}")])
def _midnight_today():
    return datetime.combine(date.today()+timedelta(days=1), datetime.min.time())
def need_login(h):
    ck=h.headers.get("Cookie") or ""; m=re.search(r'session=([A-Za-z0-9_-]+)',ck)
    if not m: return None
    tok=m.group(1); s=SESSIONS.get(tok)
    if s:
        exp=s.get("expires_at")
        if exp and datetime.now() > datetime.fromisoformat(exp):
            SESSIONS.pop(tok, None)
            try:
                c=db(); c.execute("DELETE FROM persistent_sessions WHERE token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),)); c.commit(); c.close()
            except Exception: pass
            return None
        return s
    # Not in memory (browser reopened, or server restarted): restore a
    # remember-me session from the DB, with fresh perms/scope from today.
    try:
        th=hashlib.sha256(tok.encode()).hexdigest()
        c=db(); c.execute("CREATE TABLE IF NOT EXISTS persistent_sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, created_at TEXT, expires_at TEXT)")
        row=c.execute("SELECT * FROM persistent_sessions WHERE token_hash=?", (th,)).fetchone()
        if not row: c.close(); return None
        if datetime.now() > datetime.fromisoformat(row["expires_at"]):
            c.execute("DELETE FROM persistent_sessions WHERE token_hash=?", (th,)); c.commit(); c.close(); return None
        u=c.execute("SELECT * FROM users WHERE id=? AND active=1", (row["user_id"],)).fetchone()
        if not u: c.close(); return None
        role=c.execute("SELECT * FROM roles WHERE id=?", (u["role_id"],)).fetchone(); c.close()
        perms=user_perms(u["role_id"])
        if role and role["is_superadmin"]: perms=set(PERMS)
        s={"user_id":u["id"],"username":u["username"],"role_id":u["role_id"],"is_superadmin":bool(role and role["is_superadmin"]),"perms":perms,"employee_id":u["employee_id"],"scope_level":(u["scope_level"] if "scope_level" in u.keys() else None) or "self","scope_org_id":(u["scope_org_id"] if "scope_org_id" in u.keys() else None),"csrf":secrets.token_urlsafe(16),"must_change_pw":bool(u["must_change_pw"]),"expires_at":row["expires_at"],"persistent":True}
        SESSIONS[tok]=s; return s
    except Exception:
        return None
def check_csrf(h, sess, fields):
    return sess and fields.get("csrf")==sess["csrf"]
def deny(h, sess, msg="无权限"):
    send(h,403,page(sess,"无权限",f'<div class="card warn">{esc(msg)}</div>'))
def has_perm(sess, perm): return sess and (sess["is_superadmin"] or perm in sess["perms"])
def log_access(sess, h, path):
    try: _log_access(sess, h, path)
    except Exception: pass
def _log_access(sess, h, path):
    c=db(); c.execute("INSERT INTO access_log(user_id,username,path,module,ip,ua,ts) VALUES(?,?,?,?,?,?,?)",(sess["user_id"] if sess else None, sess["username"] if sess else "匿名", path, module_for(path), h.client_address[0], h.headers.get("User-Agent","")[:200], datetime.now().isoformat())); c.commit(); c.close()
def org_options(selected=None, level_filter=None):
    c=db(); rows=c.execute("SELECT * FROM orgs ORDER BY level,id").fetchall(); c.close(); out=""
    for r in rows:
        if level_filter and r["level"]!=level_filter: continue
        sel=" selected" if str(selected)==str(r["id"]) else ""
        out+=f'<option value="{r["id"]}"{sel}>{esc(org_path(r["id"]))}</option>'
    return out
def org_options_scoped(sess, selected=None):
    allowed=visible_org_ids(sess)
    c=db(); rows=c.execute("SELECT * FROM orgs ORDER BY level,id").fetchall(); c.close(); out=""
    for r in rows:
        if allowed is not None and r["id"] not in allowed: continue
        sel=" selected" if str(selected)==str(r["id"]) else ""
        out+=f'<option value="{r["id"]}"{sel}>{esc(org_path(r["id"]))}</option>'
    return out
def emp_options_scoped(sess, selected=None):
    ids=visible_employee_ids(sess)
    c=db()
    if ids is None:
        rows=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id ORDER BY e.id").fetchall()
    elif ids:
        rows=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE e.id IN (%s) ORDER BY e.id" % ",".join("?"*len(ids)), ids).fetchall()
    else:
        rows=[]
    c.close(); out=""
    for r in rows:
        sel=" selected" if str(selected)==str(r["id"]) else ""
        out+=f'<option value="{r["id"]}"{sel}>{esc(r["name"])}({esc(r["code"])})-{esc(r["oname"] or "")}</option>'
    return out
def emp_options(selected=None):
    c=db(); rows=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id ORDER BY e.id").fetchall(); c.close(); out=""
    for r in rows:
        sel=" selected" if str(selected)==str(r["id"]) else ""
        out+=f'<option value="{r["id"]}"{sel}>{esc(r["name"])}({esc(r["code"])})-{esc(r["oname"] or "")}</option>'
    return out
def cat_options(selected=None):
    c=db(); rows=c.execute("SELECT * FROM categories WHERE active=1 ORDER BY id").fetchall(); c.close(); out=""
    for r in rows:
        sel=" selected" if str(selected)==str(r["id"]) else ""
        out+=f'<option value="{r["id"]}"{sel}>{esc(r["name"])}({esc(r["code"])}) 库存:{r["stock"]} 周期:{r["cycle_days"]}天</option>'
    return out


CAPTCHAS={}
CAPTCHA_CHARS="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
def captcha_new():
    now=datetime.now()
    for k in list(CAPTCHAS):
        if CAPTCHAS[k][1] < now: del CAPTCHAS[k]
    code="".join(secrets.choice(CAPTCHA_CHARS) for _ in range(5))
    tok=secrets.token_urlsafe(16)
    CAPTCHAS[tok]=(code, now+timedelta(minutes=5))
    return tok, code
def captcha_check(tok, submitted):
    if not tok or tok not in CAPTCHAS: return False
    code, exp=CAPTCHAS.pop(tok)
    if datetime.now() > exp: return False
    return (submitted or "").strip().upper()==code
# 5x7 bitmap font for PNG captcha. The code is rendered as PIXELS only:
# no text, no alt text, no code in the PNG metadata, so a machine cannot
# simply read the image source to get the answer (unlike the old SVG text).
CAPTCHA_FONT={
"A":["01110","10001","10001","11111","10001","10001","10001"],
"B":["11110","10001","10001","11110","10001","10001","11110"],
"C":["01110","10001","10000","10000","10000","10001","01110"],
"D":["11110","10001","10001","10001","10001","10001","11110"],
"E":["11111","10000","10000","11110","10000","10000","11111"],
"F":["11111","10000","10000","11110","10000","10000","10000"],
"G":["01110","10001","10000","10111","10001","10001","01111"],
"H":["10001","10001","10001","11111","10001","10001","10001"],
"I":["01110","00100","00100","00100","00100","00100","01110"],
"J":["00111","00010","00010","00010","00010","10010","01100"],
"K":["10001","10010","10100","11000","10100","10010","10001"],
"L":["10000","10000","10000","10000","10000","10000","11111"],
"M":["10001","11011","10101","10101","10001","10001","10001"],
"N":["10001","11001","10101","10011","10001","10001","10001"],
"O":["01110","10001","10001","10001","10001","10001","01110"],
"P":["11110","10001","10001","11110","10000","10000","10000"],
"Q":["01110","10001","10001","10001","10101","10010","01101"],
"R":["11110","10001","10001","11110","10100","10010","10001"],
"S":["01111","10000","10000","01110","00001","00001","11110"],
"T":["11111","00100","00100","00100","00100","00100","00100"],
"U":["10001","10001","10001","10001","10001","10001","01110"],
"V":["10001","10001","10001","10001","10001","01010","00100"],
"W":["10001","10001","10001","10101","10101","10101","01010"],
"X":["10001","10001","01010","00100","01010","10001","10001"],
"Y":["10001","10001","01010","00100","00100","00100","00100"],
"Z":["11111","00001","00010","00100","01000","10000","11111"],
"2":["01110","10001","00001","00110","01000","10000","11111"],
"3":["11110","00001","00001","01110","00001","00001","11110"],
"4":["00010","00110","01010","10010","11111","00010","00010"],
"5":["11111","10000","11110","00001","00001","10001","01110"],
"6":["00110","01000","10000","11110","10001","10001","01110"],
"7":["11111","00001","00010","00100","01000","01000","01000"],
"8":["01110","10001","10001","01110","10001","10001","01110"],
"9":["01110","10001","10001","01111","00001","00010","01100"],
}
def _png_chunk(typ, data):
    return struct.pack(">I", len(data)) + typ + data + struct.pack(">I", binascii.crc32(typ + data) & 0xffffffff)
def captcha_png(code):
    W, H = 170, 60; BG = (248, 250, 252)
    pix = [[BG for _ in range(W)] for _ in range(H)]
    def setp(x, y, col):
        if 0 <= x < W and 0 <= y < H: pix[y][x] = col
    def line(x1, y1, x2, y2, col):
        n = max(abs(x2-x1), abs(y2-y1), 1)
        for i in range(n+1):
            setp(int(x1 + (x2-x1)*i/n), int(y1 + (y2-y1)*i/n), col)
    # Anti-machine elements: light-gray noise dots + lines (humans ignore them
    # by colour, grayscale template matching does not), per-char random dark
    # colour, random vertical offset, and a sine wave shift per column.
    for _ in range(180):
        setp(secrets.randbelow(W), secrets.randbelow(H), (203, 213, 225))
    for _ in range(4):
        line(secrets.randbelow(W), secrets.randbelow(H), secrets.randbelow(W), secrets.randbelow(H), (148, 163, 184))
    dark = [(22, 119, 255), (124, 58, 237), (185, 28, 28), (15, 118, 110), (17, 24, 39)]
    phase = secrets.randbelow(628) / 100.0
    for i, ch in enumerate(code):
        glyph = CAPTCHA_FONT[ch]; col = dark[secrets.randbelow(len(dark))]
        x0 = 12 + i * 30; y0 = 12 + secrets.randbelow(9)
        for r in range(7):
            for c in range(5):
                if glyph[r][c] == "1":
                    wave = int(1.0 * math.sin((x0 + c * 3) / 8.0 + phase))
                    for dx in range(3):
                        for dy in range(3):
                            setp(x0 + c * 3 + dx, y0 + r * 3 + dy + wave, col)
    raw = b"".join(b"\x00" + b"".join(bytes(px) for px in row) for row in pix)
    ihdr = struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", zlib.compress(raw, 9)) + _png_chunk(b"IEND", b"")

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self): self.route()
    def do_POST(self): self.route()
    def route(self):
        u=urlparse(self.path); path=u.path; q=parse_qs(u.query)
        if BASE_PATH:
            if path==BASE_PATH: path="/"
            elif path.startswith(BASE_PATH+"/"): path=path[len(BASE_PATH):]
        sess=need_login(self)
        # manual / function introduction: public, no login required.
        if path in ("/manual", "/manual.html"):
            send(self,200,self.manual_page()); return
        # login hero image: public, no login required (embedded in assets_data.py;
        # falls back to a login-hero.jpg file next to app.py).
        if path == "/login-hero.jpg":
            _data = _embedded_image("login-hero.jpg")
            if _data is not None:
                send(self, 200, _data, "image/jpeg", [("Cache-Control", "public, max-age=86400")]); return
            send(self, 404, "not found"); return
        # generated nav/KPI icons: public, no login required (embedded in
        # assets_data.py; falls back to icon files next to app.py).
        if path.startswith("/icon-") and path.endswith(".webp"):
            _nm = path[1:]
            _data = None if ("/" in _nm or ".." in _nm) else _embedded_image(_nm)
            if _data is not None:
                send(self, 200, _data, "image/webp", [("Cache-Control", "public, max-age=86400")]); return
            send(self, 404, "not found"); return
        # captcha image: public, no login required. Both /captcha.png and the
        # old /captcha.svg URL return the PNG (content-type image/png).
        if path in ("/captcha.png", "/captcha.svg"):
            ck=self.headers.get("Cookie") or ""; m=re.search(r'captcha_id=([A-Za-z0-9_-]+)', ck)
            tok=m.group(1) if m else None
            extra=[("Cache-Control", "no-store")]
            if not tok or tok not in CAPTCHAS or CAPTCHAS[tok][1] < datetime.now():
                tok, code=captcha_new(); extra.append(("Set-Cookie", f"captcha_id={tok}; HttpOnly; Path=/; Max-Age=300"))
            else:
                # 每次加载图片都生成新字符：刷新登录页、点图刷新都换内容。
                # 旧逻辑是复用旧字符、只换随机颜色/噪点/扭曲样式，
                # 所以刷新后看起来样式变了、内容却没变。
                code="".join(secrets.choice(CAPTCHA_CHARS) for _ in range(5)); CAPTCHAS[tok]=(code, datetime.now()+timedelta(minutes=5))
            send(self,200,captcha_png(code),"image/png",extra); return
        if path not in ("/login",) and not sess:
            if self.command=="GET" and path!="/": send(self,302,"",extra_headers=[("Location","/login")]); return
            if path=="/": send(self,302,"",extra_headers=[("Location","/login")]); return
            send(self,401,page(None,"请登录",'<div class="card">请先 <a href="/login">登录</a></div>')); return
        if sess: log_access(sess,self,path)
        try: self.dispatch(path,q,sess)
        except BrokenPipeError: pass
        except Exception as e:
            send(self,500,page(sess,"系统错误",f'<div class="card warn">系统错误：{esc(str(e))}</div>'))
    def dispatch(self,path,q,sess):
        m=self.command
        if path=="/login": return self.login(q) if m=="GET" else self.do_login()
        if path=="/logout": return self.do_logout()
        # Forced password change must block EVERYTHING (including /dashboard,
        # which previously slipped past this check because it was handled above).
        if sess and sess.get("must_change_pw") and path not in ("/change-password","/logout"):
            return send(self,302,"",extra_headers=[("Location","/change-password")])
        if path=="/" : return send(self,302,"",extra_headers=[("Location","/dashboard")])
        if path=="/dashboard": return self.dashboard(q,sess)
        if path=="/change-password": return self.change_pw(q,sess) if m=="GET" else self.do_change_pw(sess)
        routes={
         "/orgs":(self.orgs,"组织管理"),"/categories":(self.categories,"种类管理"),"/employees":(self.employees,"人员管理"),
         "/inventory":(self.inventory,"库存管理"),"/warnings":(self.warnings,"库存管理"),"/analytics":(self.analytics,"报表查看"),
         "/issuance":(self.issuance,"领用发放"),"/damages":(self.damages,"报损审核"),
         "/departures":(self.departures,"离职办理"),"/procurement":(self.procurement,"采购管理"),"/reports":(self.reports,"报表查看"),
         "/import-export":(self.imp_exp,"导入导出"),"/my":(self.my_page,None),"/settings":(self.settings_page,"账号权限管理"),
         "/audit":(self.audit_page,"系统设置"),"/api/my/items":(self.api_my,None),"/search":(self.search_page,None),
        }
        if path in routes:
            fn,perm=routes[path]
            if perm and not has_perm(sess,perm): return deny(self,sess,f"无{perm}权限")
            return fn(q,sess)
        send(self,404,page(sess,"页面不存在",'<div class="card">页面不存在</div>'))
    # ---- auth ----
    def login(self,q):
        ck=self.headers.get("Cookie") or ""; m=re.search(r'captcha_id=([A-Za-z0-9_-]+)', ck)
        tok=m.group(1) if m else None; extra=[]
        if not tok or tok not in CAPTCHAS or CAPTCHAS[tok][1] < datetime.now():
            tok, _code=captcha_new(); extra=[("Set-Cookie", f"captcha_id={tok}; HttpOnly; Path=/; Max-Age=300")]
        body='<form method="post" action="/login"><label>用户名</label><input name="username" required placeholder="请输入用户名"><label>密码</label><input type="password" name="password" required placeholder="请输入密码"><label>验证码</label><div style="display:flex;gap:10px;align-items:center"><input name="captcha" required placeholder="请输入图中字符" style="flex:1" maxlength="5"><img src="captcha.png" alt="验证码" title="看不清？点击换一张" onclick="this.src=\'captcha.png?refresh=1&r=\'+Date.now()" style="cursor:pointer;border:1px solid #d1d5db;border-radius:8px;height:48px"></div><label style="display:flex;gap:8px;align-items:center;margin-top:10px;font-size:14px"><input type="checkbox" name="remember" checked style="width:auto"> 记住我，当天内不用重复登录</label><button>登 录</button></form><p style="color:#6b7280;font-size:13px;line-height:1.8;margin-top:14px">验证码不区分大小写，点击图片可换一张；验证码 5 分钟内有效，每次登录仅可使用一次。<br>勾选“记住我”后，当天内关闭浏览器再打开、服务重启后都不用重新登录；次日需要重新登录。公共电脑请用完后点“退出”。</p>'
        send(self,200,page(None,"登录",body),extra_headers=extra or None)
    def do_login(self):
        f,_=parse_body(self)
        ck=self.headers.get("Cookie") or ""; m=re.search(r'captcha_id=([A-Za-z0-9_-]+)', ck)
        if not captcha_check(m.group(1) if m else None, f.get("captcha","")):
            return send(self,200,page(None,"登录失败",'<div class="card warn">验证码错误，请重新登录</div><p><a href="/login">返回</a></p>'))
        c=db(); r=c.execute("SELECT * FROM users WHERE username=? AND active=1",(f.get("username",""),)).fetchone()
        if not r or not hmac.compare_digest(hash_pw(f.get("password",""),r["salt"]),r["pw_hash"]):
            c.close(); return send(self,200,page(None,"登录失败",'<div class="card warn">用户名或密码错误</div><p><a href="/login">返回</a></p>'))
        role=c.execute("SELECT * FROM roles WHERE id=?",(r["role_id"],)).fetchone(); c.close()
        tok=secrets.token_urlsafe(32); perms=user_perms(r["role_id"])
        if role and role["is_superadmin"]: perms=set(PERMS)
        remember=f.get("remember") in ("on","1","true")
        expires_at=None; cookie=f"session={tok}; HttpOnly; Path=/"
        if remember:
            midnight=_midnight_today(); expires_at=midnight.isoformat()
            secs=int((midnight-datetime.now()).total_seconds())
            cookie=f"session={tok}; HttpOnly; Path=/; Max-Age={secs}"
            try:
                c2=db(); c2.execute("CREATE TABLE IF NOT EXISTS persistent_sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, created_at TEXT, expires_at TEXT)")
                c2.execute("DELETE FROM persistent_sessions WHERE expires_at<?", (datetime.now().isoformat(),))
                c2.execute("INSERT INTO persistent_sessions VALUES(?,?,?,?)", (hashlib.sha256(tok.encode()).hexdigest(), r["id"], datetime.now().isoformat(), expires_at)); c2.commit(); c2.close()
            except Exception: pass
        SESSIONS[tok]={"user_id":r["id"],"username":r["username"],"role_id":r["role_id"],"is_superadmin":bool(role and role["is_superadmin"]),"perms":perms,"employee_id":r["employee_id"],"scope_level":(r["scope_level"] if "scope_level" in r.keys() else None) or "self","scope_org_id":(r["scope_org_id"] if "scope_org_id" in r.keys() else None),"csrf":secrets.token_urlsafe(16),"must_change_pw":bool(r["must_change_pw"]),"expires_at":expires_at,"persistent":remember}
        audit(r["id"],r["username"],"登录","登录成功"+("（记住我，当天内有效）" if remember else ""))
        dest="/change-password" if r["must_change_pw"] else "/dashboard"
        send(self,302,"",extra_headers=[("Location",dest),("Set-Cookie",cookie)])
    def do_logout(self):
        ck=self.headers.get("Cookie") or ""; m=re.search(r'session=([A-Za-z0-9_-]+)',ck)
        if m:
            SESSIONS.pop(m.group(1),None)
            try:
                c=db(); c.execute("DELETE FROM persistent_sessions WHERE token_hash=?", (hashlib.sha256(m.group(1).encode()).hexdigest(),)); c.commit(); c.close()
            except Exception: pass
        send(self,302,"",extra_headers=[("Location","/login"),("Set-Cookie","session=; HttpOnly; Path=/; Max-Age=0")])
    def change_pw(self,q,sess,msg=""):
        send(self,200,page(sess,"首次登录请修改密码",f'{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}新密码 <input type="password" name="pw" required minlength="10"> <button>确认修改</button></form><p style="color:#6b7280;font-size:13px">{PW_HINT}</p></div>'))
    def do_change_pw(self,sess):
        f,_=parse_body(self)
        if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
        new_pw=f.get("pw","")
        c=db(); cur=c.execute("SELECT pw_hash,salt FROM users WHERE id=?",(sess["user_id"],)).fetchone(); c.close()
        err=pw_strength_error(new_pw, sess["username"], cur["pw_hash"] if cur else None, cur["salt"] if cur else None)
        if err: return self.change_pw(None, sess, "密码不符合强度要求："+err)
        c=db(); salt=secrets.token_hex(16); c.execute("UPDATE users SET pw_hash=?,salt=?,must_change_pw=0 WHERE id=?",(hash_pw(new_pw,salt),salt,sess["user_id"])); c.commit(); c.close()
        sess["must_change_pw"]=False; audit(sess["user_id"],sess["username"],"改密","首次登录改密")
        send(self,302,"",extra_headers=[("Location","/dashboard")])


    def manual_page(self):
        hero = f"""<div class="stat-hero"><h2><img class="hero-ic" src="{img('icon-brand.webp')}" alt="">低值易耗品使用管理系统 — 功能介绍</h2><p>部门 — 中心 — 班组三级管理，领用、周期、报损、离职、采购、报表一站式管好。低值易耗品从入库到离职收缴全流程留痕。</p><p><a class="btn" href="login" style="background:#fff;color:#4f46e5">进入系统 →</a></p></div>"""
        sections = """<div class="card"><h3 style="margin-top:0">核心规则（一句话讲清）</h3><ul>
        <li><b>周期内损坏 → 个人补充</b>：报损日期在周期到期日之内，系统自动算出应赔金额（数量 × 参考价），生成待赔付记录。</li>
        <li><b>周期外损坏 → 公司补充</b>：报损日期超过周期到期日，不产生个人赔付；管理员可覆写判定并记录原因。</li>
        <li><b>离职如数上缴</b>：员工有在用物品未收缴时，离职无法办结；一键收缴全部在用物品（周转品回库存）后方可办结，账号自动锁定。</li>
        <li><b>库存全公司统一</b>：库存不按组织拆分；领用、在用、报损数字按登录账号的组织范围统计。</li></ul></div>
        <div class="card"><h3 style="margin-top:0">功能一览</h3><table>
        <tr><th>功能</th><th>能做什么</th></tr>
        <tr><td><b>仪表盘</b></td><td>全局或按部门 / 中心 / 班组查看累计领用、在用、报损、应赔与未赔、30 天内到期、待离职；快捷操作与最新动态。</td></tr>
        <tr><td><b>组织管理</b></td><td>部门 — 中心 — 班组三级组织的新增与删除（有下级或人员时禁止删除）。</td></tr>
        <tr><td><b>种类管理</b></td><td>自定义物资种类：编码、单位、参考价、默认周期天数、低库存阈值、消耗品 / 周转品。</td></tr>
        <tr><td><b>人员管理</b></td><td>人员档案与所属组织、岗位、电话；在职 / 待离职 / 已离职状态。</td></tr>
        <tr><td><b>库存管理</b></td><td>采购入库、盘点调整、库存流水；周转品归还回库存，消耗品不回库存。</td></tr>
        <tr><td><b>库存预警</b></td><td>断货 / 紧急 / 预警 / 正常四档，预计可用天数与建议补货量，可导出 CSV。</td></tr>
        <tr><td><b>领用发放</b></td><td>批量领用（最多 5 行），单号自动生成，库存自动扣减；完好归还回库存，损坏归还不回库存；可开启领用审批。</td></tr>
        <tr><td><b>报损管理</b></td><td>按领用记录报损，系统自动判定个人补充或公司补充；标记赔付、覆写判定、审核确认。</td></tr>
        <tr><td><b>离职办理</b></td><td>标记待离职、一键收缴、确认办结、导出交接清单 CSV。</td></tr>
        <tr><td><b>采购管理</b></td><td>采购建议自动计算（公式输入全部展示）、建单、审批、部分入库与全部入库。</td></tr>
        <tr><td><b>报表与周期统计</b></td><td>消耗汇总报表；按周 / 月 / 季度 / 年统计领用、归还、报损与报损率，周期内 / 外损坏对比、到期分布、按种类周期分析。</td></tr>
        <tr><td><b>导入导出</b></td><td>组织、人员、种类、库存的 CSV 导入模板与导入，各类报表 CSV 导出，JSON 备份与恢复，一键清空演示数据。</td></tr>
        <tr><td><b>个人查询</b></td><td>员工只看本人的在用物品、领用与报损记录；与他人数据严格隔离。</td></tr>
        <tr><td><b>账号权限</b></td><td>自定义角色权限矩阵；账号按全局 / 部门 / 中心 / 班组 / 仅本人划分范围，越权筛选会被强制拉回本人的范围。</td></tr>
        </table></div>
        <div class="card"><h3 style="margin-top:0">使用流程</h3><ol>
        <li>管理员先建好部门、中心、班组三级组织，再建物资种类（周期天数与低库存阈值是关键）。</li>
        <li>库存管理里做采购入库，库存就有了。</li>
        <li>领用发放里给员工批量领用，系统自动算周期到期日并扣库存。</li>
        <li>日常归还走领用页的归还，损坏走报损页，系统自动判定谁补充。</li>
        <li>员工离职时先在离职办理里一键收缴，再确认办结。</li>
        <li>库存不足或快到期时看库存预警与采购建议，建采购单、审批、收货。</li>
        <li>月底看报表与周期统计，掌握各组织、各种类的消耗与报损情况。</li></ol></div>
        <div class="card"><h3 style="margin-top:0">常见问题</h3><ul>
        <li><b>验证码看不清？</b>点击验证码图片即可换一张；验证码不区分大小写，5 分钟内有效，每次登录仅可使用一次。</li>
        <li><b>登录后要一直重复登录吗？</b>不用。登录时勾选“记住我”，当天内关闭浏览器再打开、服务重启后都不用重新登录；次日需要重新登录。公共电脑用完请点“退出”，退出后记忆立即失效。</li>
        <li><b>首次登录要改密码？</b>是的，新账号首次登录会强制修改初始密码，改完才能进入系统。</li>
        <li><b>密码有什么要求？</b>至少 10 位，须包含大写字母、小写字母、数字、符号中的至少 3 类，不能包含用户名，不能与旧密码相同，不能是常见弱口令。</li>
        <li><b>报损判定错了怎么办？</b>有报损审核权限的账号可以在报损页覆写判定，并填写覆写原因留痕。</li>
        <li><b>离职办不了怎么办？</b>先看该员工的在用物品，用“一键收缴全部”收缴后，再点确认办结。</li>
        <li><b>为什么我看不到某些人或数据？</b>你的账号有组织范围（全局 / 部门 / 中心 / 班组 / 仅本人），只能看到范围内的情况；需要更大范围请联系管理员调整账号范围。</li>
        <li><b>登录失败怎么办？</b>先确认用户名、密码与验证码是否正确；验证码错误时系统不会校验密码，需要重新登录并输入新的验证码。</li></ul></div>
        <div class="card"><h3 style="margin-top:0">数据与安全</h3><p>系统只用 Python 标准库与本地数据库，不依赖外部服务；登录有验证码，全部关键操作记审计日志，数据可 JSON 备份与恢复，也可 CSV 导出。</p></div>"""
        return f"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>低值易耗品使用管理系统 — 功能介绍</title><style>{CSS}</style></head><body><header class='topbar'><div class='sysname'>功能介绍</div><div><a href='login'>进入系统</a></div></header><main>{hero}{sections}</main></body></html>"
    def search_page(self,q,sess):
        kw=q.get("q",[""])[0].strip()
        body=f"""<div class="card"><form method="get"><input name="q" value="{esc(kw)}" placeholder="人员姓名/工号、种类名称/编码、领用单号" style="width:320px"> <button>搜索</button></form><p style="color:#6b7280;font-size:13px">搜索范围仅限你权限内的人员与领用；种类为全公司共用。</p></div>"""
        if kw:
            pat="%"+kw.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")+"%"
            c=db()
            ids=visible_employee_ids(sess)
            if ids is None:
                emps=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE (e.name LIKE ? ESCAPE '\\' OR e.code LIKE ? ESCAPE '\\') ORDER BY e.id LIMIT 30", (pat, pat)).fetchall()
                iss=c.execute("SELECT i.*,e.name ename,cat.name cname FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE i.number LIKE ? ESCAPE '\\' ORDER BY i.id DESC LIMIT 30", (pat,)).fetchall()
            elif ids:
                ph=",".join("?"*len(ids))
                emps=c.execute(f"SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE (e.name LIKE ? ESCAPE '\\' OR e.code LIKE ? ESCAPE '\\') AND e.id IN ({ph}) ORDER BY e.id LIMIT 30", [pat, pat]+ids).fetchall()
                iss=c.execute(f"SELECT i.*,e.name ename,cat.name cname FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE i.number LIKE ? ESCAPE '\\' AND i.employee_id IN ({ph}) ORDER BY i.id DESC LIMIT 30", [pat]+ids).fetchall()
            else:
                emps=[]; iss=[]
            if sess.get("employee_id") and (sess.get("scope_level") or "self")=="self":
                emps=[r for r in emps if r["id"]==sess["employee_id"]]; iss=[r for r in iss if r["employee_id"]==sess["employee_id"]]
            cats=c.execute("SELECT * FROM categories WHERE name LIKE ? ESCAPE '\\' OR code LIKE ? ESCAPE '\\' ORDER BY id LIMIT 30", (pat, pat)).fetchall()
            c.close()
            def sec(title, rows_html):
                return f"<div class='card'><b>{title}</b>{rows_html}</div>"
            body+=sec("人员", "<ul>"+"".join(f"<li>{esc(r['name'])}（{esc(r['code'])}）· {esc(r['oname'] or '')} · {esc(r['status'])}</li>" for r in emps)+"</ul>" if emps else "<p>暂无匹配人员</p>")
            body+=sec("种类", "<ul>"+"".join(f"<li>{esc(r['name'])}（{esc(r['code'])}）· 库存 {r['stock']} · 周期 {r['cycle_days']} 天</li>" for r in cats)+"</ul>" if cats else "<p>暂无匹配种类</p>")
            body+=sec("领用单", "<ul>"+"".join(f"<li>{esc(r['number'])} · {esc(r['ename'])} · {esc(r['cname'])}×{r['qty']} · {r['issue_date']} · {esc(r['status'])}</li>" for r in iss)+"</ul>" if iss else "<p>暂无匹配领用单</p>")
        send(self,200,page(sess,"全局搜索",body))
    # ---- dashboard ----
    def _org_selects(self, sess, sel_dept, sel_center, sel_team):
        """Filter-bar selects limited to the session scope. Returns HTML."""
        allowed=visible_org_ids(sess)
        c=db(); rows=c.execute("SELECT * FROM orgs ORDER BY level,id").fetchall(); c.close()
        def opts(level, parent=None, selected=None):
            out='<option value="">全部</option>'
            for r in rows:
                if r["level"]!=level: continue
                if allowed is not None and r["id"] not in allowed: continue
                if parent is not None and r["parent_id"]!=parent: continue
                sel=" selected" if str(selected)==str(r["id"]) else ""
                out+=f'<option value="{r["id"]}"{sel}>{esc(r["name"])}</option>'
            return out
        # A team-scoped user gets no selector (banner only).
        if (not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="team":
            return ""
        if (not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="center":
            return f'班组 <select name="team">{opts(3, parent=sel_center, selected=sel_team)}</select>'
        if (not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="dept":
            return (f'中心 <select name="center">{opts(2, parent=sel_dept, selected=sel_center)}</select> '
                    f'班组 <select name="team">{opts(3, parent=sel_center, selected=sel_team)}</select>')
        return (f'部门 <select name="dept">{opts(1, selected=sel_dept)}</select> '
                f'中心 <select name="center">{opts(2, parent=sel_dept, selected=sel_center)}</select> '
                f'班组 <select name="team">{opts(3, parent=sel_center, selected=sel_team)}</select>')
    def dashboard(self,q,sess):
        view_org, sel_dept, sel_center, sel_team, forced = resolve_view(sess, q)
        is_self=(not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="self"
        emp_ids=view_employee_ids(sess, view_org) if not is_self else ([sess["employee_id"]] if sess.get("employee_id") else [])
        # For a self user the view is their own employee only.
        if is_self:
            view_label="仅本人"
        elif view_org:
            view_label=org_path(view_org)
        else:
            view_label="全局"
        c=db(); t=today_s(); d30=(date.today()+timedelta(days=30)).isoformat(); d7=(date.today()+timedelta(days=7)).isoformat()
        def emp_cond(col="employee_id"):
            if emp_ids is None: return ("", [])
            if not emp_ids: return (" AND 1=0 ", [])
            return (" AND %s IN (%s)" % (col, ",".join("?"*len(emp_ids))), list(emp_ids))
        ec, ea = emp_cond()
        tot=c.execute(f"SELECT COUNT(*) FROM issuances WHERE 1=1{ec}", ea).fetchone()[0]
        inuse=c.execute(f"SELECT COALESCE(SUM(qty-returned_qty-damaged_qty),0) FROM issuances WHERE status='在用'{ec}", ea).fetchone()[0]
        dmg=c.execute(f"SELECT COUNT(*) FROM damages WHERE 1=1{ec}", ea).fetchone()[0]
        comp=c.execute(f"SELECT COALESCE(SUM(amount),0) FROM damages WHERE judge='个人补充'{ec}", ea).fetchone()[0]
        unpaid=c.execute(f"SELECT COALESCE(SUM(amount),0) FROM damages WHERE judge='个人补充' AND pay_status='未赔'{ec}", ea).fetchone()[0]
        unpaid_n=c.execute(f"SELECT COUNT(*) FROM damages WHERE judge='个人补充' AND pay_status='未赔'{ec}", ea).fetchone()[0]
        exp=c.execute(f"SELECT COUNT(*) FROM issuances WHERE status='在用' AND expiry_date BETWEEN ? AND ?{ec}", [t, d30]+ea).fetchone()[0]
        pend_iss=c.execute(f"SELECT COUNT(*) FROM issuances WHERE approval='待审批'{ec}", ea).fetchone()[0]
        cur_mon=date.today().strftime("%Y-%m"); prev_mon=(date.today().replace(day=1)-timedelta(days=1)).strftime("%Y-%m")
        iss_cur=c.execute(f"SELECT COUNT(*) FROM issuances WHERE issue_date LIKE ?{ec}", [cur_mon+"%"]+ea).fetchone()[0]
        iss_prev=c.execute(f"SELECT COUNT(*) FROM issuances WHERE issue_date LIKE ?{ec}", [prev_mon+"%"]+ea).fetchone()[0]
        # Recent activity within scope: latest issuances + damages, merged by date.
        act_iss=c.execute(f"SELECT i.issue_date d,i.number,e.name ename,cat.name cname,i.qty FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE 1=1{ec} ORDER BY i.issue_date DESC, i.id DESC LIMIT 8", ea).fetchall()
        act_dmg=c.execute(f"SELECT d.report_date d,e.name ename,cat.name cname,d.qty,d.judge,d.amount FROM damages d JOIN employees e ON e.id=d.employee_id JOIN categories cat ON cat.id=d.category_id WHERE 1=1{ec} ORDER BY d.report_date DESC, d.id DESC LIMIT 8", ea).fetchall()
        acts=[]
        for r in act_iss: acts.append((r["d"], f"{esc(r['ename'])} 领用 {esc(r['cname'])}×{r['qty']}（{esc(r['number'])}）"))
        for r in act_dmg: acts.append((r["d"], f"{esc(r['ename'])} 报损 {esc(r['cname'])}×{r['qty']} · {esc(r['judge'])}" + (f" ¥{r['amount']:.2f}" if r['judge']=='个人补充' else "")))
        acts.sort(key=lambda x: x[0], reverse=True); acts=acts[:8]
        pend_po=c.execute("SELECT COUNT(*) FROM proc_orders WHERE status='待审批'").fetchone()[0]
        # Organisation-filtered pending departures: employees in view orgs.
        if emp_ids is None:
            pend_dep=c.execute("SELECT COUNT(*) FROM employees WHERE status='待离职'").fetchone()[0]
        elif not emp_ids:
            pend_dep=0
        else:
            pend_dep=c.execute("SELECT COUNT(*) FROM employees WHERE status='待离职' AND id IN (%s)" % ",".join("?"*len(emp_ids)), emp_ids).fetchone()[0]
        low=c.execute("SELECT COUNT(*) FROM categories WHERE stock<=low_threshold AND active=1").fetchone()[0]
        lows=c.execute("SELECT name,stock,low_threshold FROM categories WHERE stock<=low_threshold AND active=1").fetchall()
        exps=c.execute(f"SELECT i.*,e.name ename,cat.name cname FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE i.status='在用' AND i.expiry_date BETWEEN ? AND ?{ec} ORDER BY i.expiry_date LIMIT 20", [t, d30]+ea).fetchall()
        warn_rows, warn_counts = warning_levels()
        warn_urgent=warn_counts["断货"]+warn_counts["紧急"]
        c.close()
        # Per-organisation breakdown.
        breakdown=""
        if view_org is None and not is_self:
            child_level=2; parents=None
        elif view_org and org_level_of(view_org) in (1, None):
            child_level=2; parents=[view_org] if view_org else None
        elif view_org and org_level_of(view_org)==2:
            child_level=3; parents=[view_org]
        else:
            child_level=None; parents=None
        if child_level:
            c=db()
            if parents:
                child_orgs=c.execute("SELECT * FROM orgs WHERE level=? AND parent_id=? ORDER BY id", (child_level, parents[0])).fetchall()
            else:
                child_orgs=c.execute("SELECT * FROM orgs WHERE level=? ORDER BY id", (child_level,)).fetchall()
            brows=""
            for co in child_orgs:
                sub=org_subtree_ids(co["id"])
                emps_c=c.execute("SELECT id FROM employees WHERE org_id IN (%s)" % ",".join("?"*len(sub)), sub).fetchall()
                eids=[r[0] for r in emps_c]
                if not eids:
                    brows+=f"<tr><td>{esc(org_path(co['id']))}</td><td>0</td><td>0</td><td>0</td><td>0</td><td>¥0.00</td></tr>"; continue
                ph=",".join("?"*len(eids))
                n_iss=c.execute(f"SELECT COUNT(*) FROM issuances WHERE employee_id IN ({ph})", eids).fetchone()[0]
                n_inuse=c.execute(f"SELECT COALESCE(SUM(qty-returned_qty-damaged_qty),0) FROM issuances WHERE status='在用' AND employee_id IN ({ph})", eids).fetchone()[0]
                n_dmg=c.execute(f"SELECT COUNT(*) FROM damages WHERE employee_id IN ({ph})", eids).fetchone()[0]
                n_unpaid=c.execute(f"SELECT COALESCE(SUM(amount),0) FROM damages WHERE judge='个人补充' AND pay_status='未赔' AND employee_id IN ({ph})", eids).fetchone()[0]
                brows+=f"<tr><td>{esc(org_path(co['id']))}</td><td>{len(eids)}</td><td>{n_iss}</td><td>{n_inuse}</td><td>{n_dmg}</td><td>¥{n_unpaid:.2f}</td></tr>"
            c.close()
            breakdown=f"""<div class="card"><b>组织 breakdown（{'中心' if child_level==2 else '班组'}）</b><table><tr><th>组织</th><th>人员数</th><th>领用单数</th><th>在用数量</th><th>报损数</th><th>个人应赔未赔金额</th></tr>{brows or '<tr><td colspan=6>暂无</td></tr>'}</table></div>"""
        elif view_org and org_level_of(view_org)==3:
            c=db(); emps_c=c.execute("SELECT e.*, (SELECT COALESCE(SUM(qty-returned_qty-damaged_qty),0) FROM issuances WHERE employee_id=e.id AND status='在用') inuse, (SELECT COUNT(*) FROM damages WHERE employee_id=e.id) ndmg FROM employees e WHERE e.org_id=? ORDER BY e.id", (view_org,)).fetchall(); c.close()
            erows="".join(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['code'])}</td><td>{esc(r['position'] or '')}</td><td>{r['inuse']}</td><td>{r['ndmg']}</td><td>{esc(r['status'])}</td></tr>" for r in emps_c)
            breakdown=f"""<div class="card"><b>班组人员情况（{esc(view_label)}）</b><table><tr><th>姓名</th><th>工号</th><th>岗位</th><th>在用数量</th><th>报损数</th><th>状态</th></tr>{erows or '<tr><td colspan=6>暂无人员</td></tr>'}</table></div>"""
        elif is_self:
            breakdown=f"""<div class="card"><b>个人范围</b><p>你当前为“仅本人”范围，仪表盘数字仅统计你本人的领用、报损与赔付；完整明细请见“个人查询”。</p></div>"""
        search=q.get("q",[""])[0]
        s_html=""
        if search:
            c=db()
            if emp_ids is None:
                rows=c.execute("SELECT e.name,e.code,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE e.name LIKE ? OR e.code LIKE ?", (f"%{search}%", f"%{search}%")).fetchall()
            elif emp_ids:
                rows=c.execute("SELECT e.name,e.code,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE (e.name LIKE ? OR e.code LIKE ?) AND e.id IN (%s)" % ",".join("?"*len(emp_ids)), [f"%{search}%", f"%{search}%"]+emp_ids).fetchall()
            else:
                rows=[]
            c.close()
            s_html="<div class='card'><b>搜索结果（人员，仅权限范围内）</b><ul>"+"".join(f"<li>{esc(r[0])} {esc(r[1])} {esc(r[2] or '')}</li>" for r in rows)+"</ul></div>"
        selects=self._org_selects(sess, sel_dept, sel_center, sel_team)
        filterbar=f"""<div class="filterbar"><form method="get">{selects} <button>查看</button> <a class="btn btn-ghost" href="/dashboard">全局</a></form></div>""" if selects else ""
        scope_note="（你只能看到自己权限范围内的情况）" if (not sess.get("is_superadmin") and (sess.get("scope_level") or "self")!="global") else ""
        qa=""
        if has_perm(sess,"领用发放"): qa+='<a class="btn" href="/issuance">新增领用</a> '
        if has_perm(sess,"报损审核"): qa+='<a class="btn btn-ghost" href="/damages">登记报损</a> '
        if has_perm(sess,"库存管理"): qa+='<a class="btn btn-ghost" href="/warnings">库存预警</a> '
        if has_perm(sess,"离职办理"): qa+='<a class="btn btn-ghost" href="/departures">离职办理</a> '
        if has_perm(sess,"采购管理"): qa+='<a class="btn btn-ghost" href="/procurement">采购管理</a> '
        qa+='<a class="btn btn-ghost" href="/my">个人查询</a>'
        activity="<ul class='activity'>"+"".join(f"<li>{esc(d)} · {txt}</li>" for d, txt in acts)+"</ul>" if acts else "<p>暂无动态</p>"
        trend='<span class="trend-up">▲ 环比上升</span>' if iss_cur>iss_prev else ('<span class="trend-down">▼ 环比下降</span>' if iss_cur<iss_prev else '<span style="color:#8c8c8c">— 与上月持平</span>')
        body=f"""<div class="card"><b>当前范围：{esc(view_label)}</b> {esc(scope_note)} {f'<span class="warn">{esc(forced)}</span>' if forced else ''}</div>
        <div class="card quick-actions"><b>快捷操作</b> {qa}</div>
        {filterbar}
        <form method="get"><div class="filterbar">全局搜索（人员）：<input name="q" value="{esc(search)}" placeholder="姓名/工号"> <button>搜索</button></div></form>
        <div class="grid">
        <div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-issuance.webp')}" alt=""><div><div class="kpi-label">累计领用单</div><div class="stat">{tot}</div><div class="kpi-sub">本月 {iss_cur} 单 · 上月 {iss_prev} 单 {trend}</div></div></div><div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-inventory.webp')}" alt=""><div><div class="kpi-label">在用数量</div><div class="stat">{inuse}</div></div></div>
        <div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-damage.webp')}" alt=""><div><div class="kpi-label">报损记录</div><div class="stat">{dmg}</div></div></div><div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-money.webp')}" alt=""><div><div class="kpi-label">个人应赔金额</div><div class="stat">¥{comp:.2f}</div></div></div>
        <div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-warning.webp')}" alt=""><div><div class="kpi-label">库存预警（断货+紧急）</div><div class="stat">{warn_urgent}</div><div class="kpi-sub">低库存种类（全公司仓库）：{low} · <a href="/warnings">查看库存预警 →</a></div></div></div><div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-clock.webp')}" alt=""><div><div class="kpi-label">30天内到期</div><div class="stat">{exp}</div></div></div>
        <div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-departure.webp')}" alt=""><div><div class="kpi-label">待离职</div><div class="stat">{pend_dep}</div></div></div><div class="card kpi-card"><img class="kpi-icon-img" src="{img('icon-money.webp')}" alt=""><div><div class="kpi-label">未赔付</div><div class="stat">{unpaid_n} 笔 · ¥{unpaid:.2f}</div></div></div></div>
        <div class="dash-cols">
        {breakdown}
        <div class="card"><b>待办中心</b><ul><li>待审批领用：{pend_iss} 单 · <a href="/issuance">去审批 →</a></li><li>待审批采购（全公司）：{pend_po} 单 · <a href="/procurement">去审批 →</a></li><li>低库存（全公司仓库）：{low} 种；断货+紧急：{warn_urgent} 种 · <a href="/warnings">查看预警 →</a></li><li>30天内到期：{exp} 条</li><li>未赔付：{unpaid_n} 笔 · <a href="/damages">去处理 →</a></li><li>待离职未收缴：{pend_dep} 人 · <a href="/departures">去办理 →</a></li></ul></div>
        <div class="card"><b>最新动态（权限范围内）</b>{activity}</div>
        <div class="card"><b>低库存预警（全公司仓库）</b><ul>{"".join(f"<li>{esc(r[0])} 库存 {r[1]} / 阈值 {r[2]}</li>" for r in lows) or "<li>暂无</li>"}</ul><p><a href="/warnings">查看库存预警 →</a></p></div>
        <div class="card"><b>周期到期提醒（7/30天）</b><ul>{"".join(f"<li>{esc(r['ename'])} · {esc(r['cname'])} 到期 {r['expiry_date']} {'<span class=tag>7天内</span>' if r['expiry_date']<=d7 else ''}</li>" for r in exps) or "<li>暂无</li>"}</ul></div></div>{s_html}
        <div class="card"><p><b>核心规则：</b>周期内损坏 → 个人补充（金额=数量×参考价）；周期外损坏 → 公司补充；离职时在用物品须全部收缴后方可办结。</p><p>库存为全公司统一库存，不按组织划分；领用/在用/报损数字按当前组织范围统计。演示数据已内置，可在“导入导出”页一键清空演示数据。</p></div>"""
        send(self,200,page(sess,"仪表盘",body))
    # ---- orgs ----
    def orgs(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            if f.get("act")=="del":
                oid=int(f["id"]); kids=c.execute("SELECT COUNT(*) FROM orgs WHERE parent_id=?",(oid,)).fetchone()[0]; em=c.execute("SELECT COUNT(*) FROM employees WHERE org_id=?",(oid,)).fetchone()[0]
                if kids or em: msg=f"不能删除：下级 {kids} 个 / 人员 {em} 人"
                else: c.execute("DELETE FROM orgs WHERE id=?",(oid,)); audit(sess["user_id"],sess["username"],"删除组织",f"id={oid}",c); msg="已删除"
            else:
                name=f.get("name","").strip(); level=int(f.get("level","1")); parent=int(f["parent"]) if f.get("parent") else None
                if level>1 and not parent: msg="中心/班组必须选择上级"
                elif f.get("id"): c.execute("UPDATE orgs SET name=?,level=?,parent_id=?,code=? WHERE id=?",(name,level,parent,f.get("code",""),f["id"])); msg="已更新"
                else: c.execute("INSERT INTO orgs(name,level,parent_id,code) VALUES(?,?,?,?)",(name,level,parent,f.get("code",""))); msg="已新增"
                audit(sess["user_id"],sess["username"],"组织管理",msg+" "+name,c)
            c.commit(); c.close()
        c=db()
        _ao=visible_org_ids(sess)
        if _ao is None: rows=c.execute("SELECT * FROM orgs ORDER BY level,id").fetchall()
        elif _ao: rows=c.execute("SELECT * FROM orgs WHERE id IN (%s) ORDER BY level,id" % ",".join("?"*len(_ao)), _ao).fetchall()
        else: rows=[]
        c.close()
        tr="".join(f"<tr><td>{esc(org_path(r['id']))}</td><td>{['','部门','中心','班组'][r['level']]}</td><td>{esc(r['code'] or '')}</td><td><form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='del'><input type='hidden' name='id' value='{r['id']}'><button onclick='return confirm(\"确认删除？\")'>删除</button></form></td></tr>" for r in rows)
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}名称 <input name="name" required> 级别 <select name="level"><option value="1">部门</option><option value="2">中心</option><option value="3">班组</option></select> 上级 <select name="parent"><option value="">无</option>{org_options_scoped(sess)}</select> 编码 <input name="code"> <button>新增/保存（编辑请用下方删除重建或直接改名后提交id，新增为主）</button></form><p>提示：删除有下级或人员的节点将被阻止。</p></div>
        <div class="card"><table><tr><th>组织路径</th><th>级别</th><th>编码</th><th>操作</th></tr>{tr}</table></div>"""
        send(self,200,page(sess,"组织管理",body))
    # ---- categories ----
    def categories(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            if f.get("act")=="toggle": c.execute("UPDATE categories SET active=1-active WHERE id=?",(f["id"],)); msg="状态已切换"
            else:
                try:
                    vals=(f.get("name","").strip(),f.get("code","").strip(),f.get("unit",""),float(f.get("ref_price") or 0),int(f.get("cycle_days") or 0),int(f.get("low_threshold") or 0),f.get("mgmt_type","消耗品"),f.get("remark",""))
                    if f.get("id"): c.execute("UPDATE categories SET name=?,code=?,unit=?,ref_price=?,cycle_days=?,low_threshold=?,mgmt_type=?,remark=? WHERE id=?",(*vals,f["id"]))
                    else: c.execute("INSERT INTO categories(name,code,unit,ref_price,cycle_days,low_threshold,mgmt_type,remark,stock) VALUES(?,?,?,?,?,?,?,?,0)",(*vals,))
                    msg="已保存"
                except Exception as e: msg=f"保存失败：{e}（编码可能重复）"
                audit(sess["user_id"],sess["username"],"种类管理",msg+" "+vals[0],c)
            c.commit(); c.close()
        c=db(); rows=c.execute("SELECT * FROM categories ORDER BY id").fetchall(); c.close()
        tr="".join(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['code'])}</td><td>{esc(r['unit'])}</td><td>{r['ref_price']}</td><td>{r['cycle_days']}天</td><td>{r['stock']}</td><td>{r['low_threshold']}</td><td>{esc(r['mgmt_type'])}</td><td>{'启用' if r['active'] else '停用'}</td><td><form method='post'>{csrf_input(sess)}<input type='hidden' name='act' value='toggle'><input type='hidden' name='id' value='{r['id']}'><button>切换启用</button></form></td></tr>" for r in rows)
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}名称 <input name="name" required> 编码 <input name="code" required> 单位 <input name="unit" value="件"> 参考价 <input name="ref_price" type="number" step="0.01" value="0"> 周期天数 <input name="cycle_days" type="number" value="365"> 低库存阈值 <input name="low_threshold" type="number" value="5"> 类型 <select name="mgmt_type"><option>消耗品</option><option>周转品</option></select> 备注 <input name="remark"> <button>新增种类</button></form><p>周期天数=0 表示消耗品无周期（损坏按公司补充处理，除非另有约定）。</p></div>
        <div class="card"><table><tr><th>名称</th><th>编码</th><th>单位</th><th>参考价</th><th>周期</th><th>库存</th><th>阈值</th><th>类型</th><th>状态</th><th>操作</th></tr>{tr}</table></div>"""
        send(self,200,page(sess,"种类管理",body))
    # ---- employees ----
    def employees(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            try:
                _oa=visible_org_ids(sess)
                if f.get("act")!="depart_req" and f.get("org_id") and _oa is not None and int(f["org_id"]) not in _oa:
                    raise ValueError("超出权限范围：组织不在你的权限范围内")
                if f.get("act")=="depart_req":
                    _vis=visible_employee_ids(sess)
                    if _vis is not None and int(f["id"]) not in _vis: msg="超出权限范围，无法操作该人员"
                    else:
                        c.execute("UPDATE employees SET status='待离职' WHERE id=?",(f["id"],)); msg="已标记待离职，请到离职办理页收缴"
                elif f.get("id"): c.execute("UPDATE employees SET name=?,code=?,org_id=?,phone=?,position=? WHERE id=?",(f["name"],f["code"],f["org_id"],f.get("phone",""),f.get("position",""),f["id"])); msg="已更新"
                else: c.execute("INSERT INTO employees(name,code,org_id,phone,position) VALUES(?,?,?,?,?)",(f["name"],f["code"],f["org_id"],f.get("phone",""),f.get("position",""))); msg="已新增"
                audit(sess["user_id"],sess["username"],"人员管理",msg,c)
            except Exception as e: msg=f"失败：{e}（工号可能重复）"
            c.commit(); c.close()
        c=db()
        _eids=visible_employee_ids(sess)
        if _eids is None: rows=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id ORDER BY e.id").fetchall()
        elif _eids: rows=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE e.id IN (%s) ORDER BY e.id" % ",".join("?"*len(_eids)), _eids).fetchall()
        else: rows=[]
        c.close()
        tr="".join(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['code'])}</td><td>{esc(org_path(r['org_id']))}</td><td>{esc(r['position'] or '')}</td><td>{esc(r['phone'] or '')}</td><td>{esc(r['status'])}</td><td><form method='post'>{csrf_input(sess)}<input type='hidden' name='act' value='depart_req'><input type='hidden' name='id' value='{r['id']}'><button>标记待离职</button></form></td></tr>" for r in rows)
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}姓名 <input name="name" required> 工号 <input name="code" required> 组织 <select name="org_id">{org_options_scoped(sess)}</select> 岗位 <input name="position"> 电话 <input name="phone"> <button>新增人员</button></form></div>
        <div class="card"><table><tr><th>姓名</th><th>工号</th><th>组织</th><th>岗位</th><th>电话</th><th>状态</th><th>操作</th></tr>{tr}</table></div>"""
        send(self,200,page(sess,"人员管理",body))
    # ---- inventory ----
    def inventory(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db(); cid=int(f["category_id"]); qty=int(f.get("qty") or 0)
            if f.get("act")=="inbound":
                c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(qty,cid)); c.execute("INSERT INTO stock_records(category_id,type,qty,price,supplier,date,note) VALUES(?,?,?,?,?,?,?)",(cid,"采购入库",qty,float(f.get("price") or 0),f.get("supplier",""),f.get("date") or today_s(),f.get("note",""))); msg="入库成功"
            elif f.get("act")=="adjust":
                c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(qty,cid)); c.execute("INSERT INTO stock_records(category_id,type,qty,price,supplier,date,note) VALUES(?,?,?,0,'',?,?)",(cid,"盘点调整",qty,f.get("date") or today_s(),f.get("note",""))); msg="调整成功（数量可为负）"
            audit(sess["user_id"],sess["username"],"库存管理",msg+f" cat={cid} qty={qty}",c); c.commit(); c.close()
        if q.get("export")==["1"]:
            c=db(); rows=c.execute("SELECT cat.name,cat.code,cat.stock,COALESCE((SELECT SUM(qty-returned_qty-damaged_qty) FROM issuances WHERE category_id=cat.id AND status='在用'),0) FROM categories cat").fetchall(); c.close()
            return csv_response(self,"inventory.csv",[["种类","编码","账面库存","在用数量"]]+[list(r) for r in rows])
        c=db(); rows=c.execute("SELECT * FROM categories ORDER BY id").fetchall(); recs=c.execute("SELECT s.*,cat.name cname FROM stock_records s JOIN categories cat ON cat.id=s.category_id ORDER BY s.id DESC LIMIT 50").fetchall(); c.close()
        tr="".join(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['code'])}</td><td>{r['stock']}</td><td>{r['low_threshold']}</td><td>{'<span class=warn>低库存</span>' if r['stock']<=r['low_threshold'] else '<span class=ok>正常</span>'}</td></tr>" for r in rows)
        rr="".join(f"<tr><td>{esc(r['cname'])}</td><td>{esc(r['type'])}</td><td>{r['qty']}</td><td>{r['price']}</td><td>{esc(r['supplier'] or '')}</td><td>{r['date']}</td><td>{esc(r['note'] or '')}</td></tr>" for r in recs)
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}种类 <select name="category_id">{cat_options()}</select> 数量 <input name="qty" type="number" required> 单价 <input name="price" type="number" step="0.01"> 供应商 <input name="supplier"> 日期 <input name="date" type="date" value="{today_s()}"> 备注 <input name="note"> <button name="act" value="inbound">采购入库</button> <button name="act" value="adjust">盘点调整</button></form><p><a class="btn" href="/inventory?export=1">导出库存CSV</a> &nbsp;盘点视图：账面库存见上表，在用数量见报表/领用页。</p></div>
        <div class="card"><p>库存为全公司统一库存，不按组织划分；按组织的在用/领用/报损数字请见仪表盘、报表与周期统计。</p><table><tr><th>种类</th><th>编码</th><th>库存</th><th>阈值</th><th>状态</th></tr>{tr}</table></div>
        <div class="card"><b>出入库记录</b><table><tr><th>种类</th><th>类型</th><th>数量</th><th>单价</th><th>供应商</th><th>日期</th><th>备注</th></tr>{rr}</table></div>"""
        send(self,200,page(sess,"库存管理",body))
    # ---- issuance ----
    def issuance(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            try:
                _vis=visible_employee_ids(sess)
                if f.get("act") in ("return","approve"):
                    _rr=c.execute("SELECT employee_id FROM issuances WHERE id=?", (f["id"],)).fetchone()
                    if _rr and _vis is not None and _rr[0] not in _vis: raise ValueError("超出权限范围")
                if f.get("employee_id") and _vis is not None and int(f["employee_id"]) not in _vis: raise ValueError("超出权限范围")
                if f.get("act")=="return":
                    iid=int(f["id"]); qty=int(f["qty"]); cond=f.get("condition","完好")
                    r=c.execute("SELECT * FROM issuances WHERE id=?",(iid,)).fetchone(); avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]
                    if qty<=0 or qty>avail: msg=f"归还数量无效，可归还 {avail}"
                    else:
                        c.execute("UPDATE issuances SET returned_qty=returned_qty+? WHERE id=?",(qty,iid))
                        if cond=="完好": c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(qty,r["category_id"]))
                        c.execute("INSERT INTO return_records(issuance_id,qty,date,condition,note) VALUES(?,?,?,?,?)",(iid,qty,f.get("date") or today_s(),cond,f.get("note","")))
                        r2=c.execute("SELECT * FROM issuances WHERE id=?",(iid,)).fetchone()
                        if r2["returned_qty"]+r2["damaged_qty"]>=r2["qty"]: c.execute("UPDATE issuances SET status='已归还' WHERE id=?",(iid,))
                        msg="归还成功（完好才回库存，损坏不回库存）"
                    audit(sess["user_id"],sess["username"],"归还",msg,c)
                elif f.get("act")=="approve":
                    iid=int(f["id"]); r=c.execute("SELECT * FROM issuances WHERE id=?",(iid,)).fetchone()
                    cat=c.execute("SELECT stock FROM categories WHERE id=?",(r["category_id"],)).fetchone()
                    if cat["stock"]<r["qty"]: msg="库存不足，无法审批通过"
                    else:
                        c.execute("UPDATE categories SET stock=stock-? WHERE id=?",(r["qty"],r["category_id"])); c.execute("UPDATE issuances SET approval='已通过' WHERE id=?",(iid,)); msg="审批通过并扣库存"
                    audit(sess["user_id"],sess["username"],"领用审批",msg,c)
                else:
                    # batch: lines as category_id|qty repeated via fields cat1,qty1,cat2,qty2,cat3,qty3
                    emp=int(f["employee_id"]); issd=f.get("issue_date") or today_s(); lines=[]
                    for i in range(1,6):
                        if f.get(f"cat{i}") and f.get(f"qty{i}"):
                            lines.append((int(f[f"cat{i}"]),int(f[f"qty{i}"])))
                    if not lines: msg="请至少填写一行领用"
                    else:
                        need_approval=setting("approval_issuance")=="1"
                        for cid,qty in lines:
                            cat=c.execute("SELECT * FROM categories WHERE id=?",(cid,)).fetchone()
                            cyc=int(f.get("cycle_days") or cat["cycle_days"]); exp=(date.fromisoformat(issd)+timedelta(days=cyc)).isoformat()
                            num=f"LY-{issd.replace('-','')}-{secrets.token_hex(2).upper()}"
                            appr="待审批" if need_approval else "已通过"
                            c.execute("INSERT INTO issuances(number,employee_id,category_id,qty,issue_date,cycle_days,expiry_date,status,approval,remark,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(num,emp,cid,qty,issd,cyc,exp,"在用",appr,f.get("remark",""),sess["username"]))
                            if not need_approval:
                                if cat["stock"]<qty: raise ValueError(f"{cat['name']} 库存不足（{cat['stock']} < {qty}）")
                                c.execute("UPDATE categories SET stock=stock-? WHERE id=?",(qty,cid))
                        msg=f"领用成功 {len(lines)} 行" + ("（待审批，审批后扣库存）" if need_approval else "")
                        audit(sess["user_id"],sess["username"],"领用发放",msg,c)
            except Exception as e: msg=f"失败：{e}"
            c.commit(); c.close()
        _ec,_ea=emp_in_clause(sess)
        if q.get("export")==["1"]:
            c=db(); rows=c.execute(f"SELECT i.number,e.name,cat.name,i.qty,i.returned_qty,i.damaged_qty,i.issue_date,i.expiry_date,i.status FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE 1=1{_ec} ORDER BY i.id", _ea).fetchall(); c.close()
            return csv_response(self,"issuance.csv",[["领用单号","员工","种类","数量","已归还","已报损","领用日期","周期到期","状态"]]+[list(r) for r in rows])
        c=db(); rows=c.execute(f"SELECT i.*,e.name ename,cat.name cname,cat.unit FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE 1=1{_ec} ORDER BY i.id DESC LIMIT 100", _ea).fetchall(); c.close()
        tr=""
        for r in rows:
            avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]
            tr+=f"<tr><td>{esc(r['number'])}</td><td>{esc(r['ename'])}</td><td>{esc(r['cname'])}</td><td>{r['qty']}</td><td>{avail}</td><td>{r['issue_date']}</td><td>{r['expiry_date']}</td><td>{esc(r['status'])} / {esc(r['approval'])}</td><td><form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='return'><input type='hidden' name='id' value='{r['id']}'><input name='qty' type='number' value='1' style='width:60px'><select name='condition'><option>完好</option><option>损坏</option></select><button>归还</button></form> <form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='approve'><input type='hidden' name='id' value='{r['id']}'><button>审批通过</button></form></td></tr>"
        line_html="".join(f"<div>种类 <select name='cat{i}'><option value=''>—</option>{cat_options()}</select> 数量 <input name='qty{i}' type='number'></div>" for i in range(1,6))
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}员工 <select name="employee_id">{emp_options_scoped(sess)}</select> 领用日期 <input name="issue_date" type="date" value="{today_s()}"> 周期天数（留空用种类默认） <input name="cycle_days" type="number"> 备注 <input name="remark">{line_html}<button>批量领用（最多5行，单号自动生成 LY-YYYYMMDD-XXXX，库存自动扣减）</button></form><p>审批开关：系统设置中“领用审批”默认关闭；开启后领用先待审批，审批通过才扣库存。</p></div>
        <div class="card"><a class="btn" href="/issuance?export=1">导出领用CSV</a><table><tr><th>单号</th><th>员工</th><th>种类</th><th>数量</th><th>在用</th><th>领用日</th><th>到期日</th><th>状态</th><th>操作</th></tr>{tr}</table></div>"""
        send(self,200,page(sess,"领用发放",body))
    # ---- damages ----
    def damages(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            try:
                _vis=visible_employee_ids(sess)
                if f.get("act") in ("pay","override","audit"):
                    _rr=c.execute("SELECT employee_id FROM damages WHERE id=?", (f["id"],)).fetchone()
                    if _rr and _vis is not None and _rr[0] not in _vis: raise ValueError("超出权限范围")
                if f.get("issuance_id"):
                    _rr=c.execute("SELECT employee_id FROM issuances WHERE id=?", (f["issuance_id"],)).fetchone()
                    if _rr and _vis is not None and _rr[0] not in _vis: raise ValueError("超出权限范围")
                if f.get("act")=="pay":
                    c.execute("UPDATE damages SET pay_status='已赔',pay_date=?,receipt=? WHERE id=?",(f.get("date") or today_s(),f.get("receipt",""),f["id"])); msg="已标记赔付"
                elif f.get("act")=="override":
                    c.execute("UPDATE damages SET judge=?,override_reason=? WHERE id=?",(f["judge"],f.get("reason",""),f["id"])); msg="已覆写判定（原因已记录）"
                elif f.get("act")=="audit":
                    c.execute("UPDATE damages SET audit_status='已确认' WHERE id=?",(f["id"],)); msg="报损已审核确认"
                else:
                    iid=int(f["issuance_id"]); qty=int(f["qty"]); rpt=f.get("report_date") or today_s()
                    r=c.execute("SELECT * FROM issuances WHERE id=?",(iid,)).fetchone(); cat=c.execute("SELECT * FROM categories WHERE id=?",(r["category_id"],)).fetchone()
                    avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]
                    if qty<=0 or qty>avail: msg=f"报损数量无效，可报损 {avail}"
                    else:
                        # AUTO-JUDGE: report <= expiry => personal; else company. cycle 0 => company.
                        if r["cycle_days"] and r["expiry_date"] and rpt<=r["expiry_date"]: judge="个人补充"; amt=qty*cat["ref_price"]; pay="未赔"
                        else: judge="公司补充"; amt=0; pay="已赔"
                        aud="待审核" if setting("approval_damage")=="1" else "已确认"
                        c.execute("INSERT INTO damages(issuance_id,employee_id,category_id,qty,report_date,reason,judge,amount,pay_status,audit_status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(iid,r["employee_id"],r["category_id"],qty,rpt,f.get("reason",""),judge,amt,pay,aud,sess["username"]))
                        c.execute("UPDATE issuances SET damaged_qty=damaged_qty+? WHERE id=?",(qty,iid))
                        r2=c.execute("SELECT * FROM issuances WHERE id=?",(iid,)).fetchone()
                        if r2["returned_qty"]+r2["damaged_qty"]>=r2["qty"]: c.execute("UPDATE issuances SET status='已归还' WHERE id=?",(iid,))
                        msg=f"报损已登记，系统判定：{judge}" + (f"，应赔 ¥{amt:.2f}" if judge=="个人补充" else "（公司补充，不产生个人赔付）")
                audit(sess["user_id"],sess["username"],"报损",msg,c)
            except Exception as e: msg=f"失败：{e}"
            c.commit(); c.close()
        _ec,_ea=emp_in_clause(sess,"d.employee_id")
        if q.get("export")==["1"]:
            c=db(); rows=c.execute(f"SELECT d.report_date,e.name,cat.name,d.qty,d.judge,d.amount,d.pay_status,d.reason FROM damages d JOIN employees e ON e.id=d.employee_id JOIN categories cat ON cat.id=d.category_id WHERE 1=1{_ec} ORDER BY d.id", _ea).fetchall(); c.close()
            return csv_response(self,"damages.csv",[["报损日期","员工","种类","数量","判定","金额","赔付状态","原因"]]+[list(r) for r in rows])
        c=db(); rows=c.execute(f"SELECT d.*,e.name ename,cat.name cname,i.expiry_date FROM damages d JOIN employees e ON e.id=d.employee_id JOIN categories cat ON cat.id=d.category_id JOIN issuances i ON i.id=d.issuance_id WHERE 1=1{_ec} ORDER BY d.id DESC", _ea).fetchall()
        _ec2,_ea2=emp_in_clause(sess,"i.employee_id")
        iss_opts="".join(f"<option value='{r[0]}'>{esc(r[1])} · {esc(r[2])} · 在用{r[3]} · 到期{r[4]}</option>" for r in c.execute(f"SELECT i.id,e.name,cat.name,i.qty-i.returned_qty-i.damaged_qty,i.expiry_date FROM issuances i JOIN employees e ON e.id=i.employee_id JOIN categories cat ON cat.id=i.category_id WHERE i.status='在用'{_ec2}", _ea2).fetchall())
        c.close()
        tr="".join(f"<tr><td>{r['report_date']}</td><td>{esc(r['ename'])}</td><td>{esc(r['cname'])}</td><td>{r['qty']}</td><td>到期 {r['expiry_date']}</td><td><b>{esc(r['judge'])}</b></td><td>{r['amount']:.2f}</td><td>{esc(r['pay_status'])} / {esc(r['audit_status'])}</td><td>{esc(r['reason'] or '')}</td><td><form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='pay'><input type='hidden' name='id' value='{r['id']}'><input name='receipt' placeholder='收款备注'><button>标记已赔</button></form> <form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='override'><input type='hidden' name='id' value='{r['id']}'><select name='judge'><option>个人补充</option><option>公司补充</option></select><input name='reason' placeholder='覆写原因'><button>覆写判定</button></form></td></tr>" for r in rows)
        body=f"""{flash(msg)}<div class="card"><form method="post">{csrf_input(sess)}领用记录 <select name="issuance_id">{iss_opts}</select> 数量 <input name="qty" type="number" value="1" required> 报损日期 <input name="report_date" type="date" value="{today_s()}"> 原因 <input name="reason" required> <button>提交报损（系统自动判定）</button></form><p><b>判定规则：</b>报损日期 ≤ 周期到期日 → 个人补充（金额=数量×参考价，生成待赔付）；报损日期 &gt; 到期日 → 公司补充。管理员可覆写判定并记录原因。</p></div>
        <div class="card"><a class="btn" href="/damages?export=1">导出报损/赔付CSV</a><table><tr><th>日期</th><th>员工</th><th>种类</th><th>数量</th><th>周期到期</th><th>判定</th><th>金额</th><th>赔付/审核</th><th>原因</th><th>操作</th></tr>{tr}</table></div>"""
        send(self,200,page(sess,"报损管理",body))
    # ---- departures ----
    def departures(self,q,sess):
        msg=""; emp_id=q.get("emp",[""])[0]
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db(); eid=int(f["emp_id"])
            _vis=visible_employee_ids(sess)
            if _vis is not None and eid not in _vis: msg="超出权限范围，无法操作该人员"; c.commit(); c.close(); return send(self,200,page(sess,"离职办理",f"{flash(msg)}<div class='card'><a href='/departures'>返回离职办理</a></div>"))
            if f.get("act")=="return_all":
                rows=c.execute("SELECT * FROM issuances WHERE employee_id=? AND status='在用'",(eid,)).fetchall()
                for r in rows:
                    avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]
                    if avail>0:
                        c.execute("UPDATE issuances SET returned_qty=returned_qty+? ,status='已归还' WHERE id=?",(avail,r["id"]))
                        c.execute("INSERT INTO return_records(issuance_id,qty,date,condition,note) VALUES(?,?,?,?,?)",(r["id"],avail,today_s(),"完好","离职收缴"))
                        cat=c.execute("SELECT mgmt_type FROM categories WHERE id=?",(r["category_id"],)).fetchone()
                        if cat and cat["mgmt_type"]=="周转品": c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(avail,r["category_id"]))
                msg="已一键收缴全部在用物品（周转品回库存）"; audit(sess["user_id"],sess["username"],"离职收缴",msg+f" emp={eid}",c)
            elif f.get("act")=="complete":
                left=c.execute("SELECT COUNT(*) FROM issuances WHERE employee_id=? AND status='在用'",(eid,)).fetchone()[0]
                if left>0: msg=f"无法办结：仍有 {left} 条在用物品未收缴"
                else:
                    c.execute("UPDATE employees SET status='已离职',departed_at=?,handover_note=? WHERE id=?",(today_s(),f.get("note",""),eid))
                    u=c.execute("SELECT id FROM users WHERE employee_id=?",(eid,)).fetchone()
                    if u: c.execute("UPDATE users SET active=0 WHERE id=?",(u[0],))
                    msg="离职已办结，员工账号已锁定"; audit(sess["user_id"],sess["username"],"离职办结",msg+f" emp={eid}",c)
            elif f.get("act")=="mark":
                c.execute("UPDATE employees SET status='待离职' WHERE id=?",(eid,)); msg="已标记待离职"
            c.commit(); c.close()
        if q.get("checklist")==["1"] and emp_id:
            _vis=visible_employee_ids(sess)
            if _vis is not None and int(emp_id) not in _vis: return deny(self,sess,"超出权限范围")
            c=db(); rows=c.execute("SELECT i.number,cat.name,i.qty,i.returned_qty,i.damaged_qty,i.status FROM issuances i JOIN categories cat ON cat.id=i.category_id WHERE i.employee_id=?",(emp_id,)).fetchall(); e=c.execute("SELECT name,code FROM employees WHERE id=?",(emp_id,)).fetchone(); c.close()
            return csv_response(self,"departure_checklist.csv",[["员工",e[0] if e else "", "工号",e[1] if e else ""],["单号","种类","领用数","已归还","已报损","状态"]]+[list(r) for r in rows])
        c=db()
        _eids=visible_employee_ids(sess)
        if _eids is None: emps=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE e.status IN ('待离职','在职') ORDER BY e.id").fetchall()
        elif _eids: emps=c.execute("SELECT e.*,o.name oname FROM employees e LEFT JOIN orgs o ON o.id=e.org_id WHERE e.status IN ('待离职','在职') AND e.id IN (%s) ORDER BY e.id" % ",".join("?"*len(_eids)), _eids).fetchall()
        else: emps=[]
        c.close()
        detail=""
        if emp_id and (_eids is None or int(emp_id) in _eids):
            c=db(); rows=c.execute("SELECT i.*,cat.name cname FROM issuances i JOIN categories cat ON cat.id=i.category_id WHERE i.employee_id=? AND i.status='在用'",(emp_id,)).fetchall(); e=c.execute("SELECT name FROM employees WHERE id=?",(emp_id,)).fetchone(); c.close()
            lis="".join(f"<li>{esc(r['number'])} {esc(r['cname'])} 在用 {r['qty']-r['returned_qty']-r['damaged_qty']} 到期 {r['expiry_date']}</li>" for r in rows) or "<li>无在用物品，可办结</li>"
            detail=f"""<div class="card"><b>{esc(e[0]) if e else ''} 在用物品（未收缴将阻塞办结）</b><ul>{lis}</ul>
            <form method="post">{csrf_input(sess)}<input type="hidden" name="emp_id" value="{emp_id}"><button name="act" value="return_all">一键收缴全部</button></form>
            <form method="post">{csrf_input(sess)}<input type="hidden" name="emp_id" value="{emp_id}">交接备注 <input name="note"> <button name="act" value="complete">确认办结离职</button></form>
            <p><a class="btn" href="/departures?checklist=1&emp={emp_id}">导出交接清单CSV</a></p></div>"""
        tr="".join(f"<tr><td>{esc(r['name'])}</td><td>{esc(r['code'])}</td><td>{esc(r['oname'] or '')}</td><td>{esc(r['status'])}</td><td><a href='/departures?emp={r['id']}'>办理</a> <form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='emp_id' value='{r['id']}'><button name='act' value='mark'>标记待离职</button></form></td></tr>" for r in emps)
        send(self,200,page(sess,"离职办理",f"{flash(msg)}{detail}<div class='card'><table><tr><th>姓名</th><th>工号</th><th>组织</th><th>状态</th><th>操作</th></tr>{tr}</table></div>"))
    # ---- warnings ----
    def warnings(self,q,sess):
        lvl_filter=q.get("level",[""])[0]
        rows, counts = warning_levels()
        if lvl_filter in counts:
            rows=[r for r in rows if r["level"]==lvl_filter]
        if q.get("export")==["1"]:
            out=[["种类","库存","阈值","在用数量","近30天领用量","日均消耗","预计可用天数","预警等级","建议补货量"]]
            for r in rows:
                out.append([r["cat"]["name"], r["cat"]["stock"], r["cat"]["low_threshold"], r["inuse"], r["last30"], r["daily"], (r["eta"] if r["eta"] is not None else ""), r["level"], r["sugg"]])
            return csv_response(self,"warnings.csv",out)
        badges="".join(f'<span class="badge{" badge-danger" if k in ("断货","紧急") else (" badge-warn" if k=="预警" else " badge-ok")}">{k}：{v}</span> ' for k,v in counts.items())
        def badge(level):
            cls={"断货":"badge-danger","紧急":"badge-danger","预警":"badge-warn","正常":"badge-ok"}[level]
            return f'<span class="badge {cls}">{level}</span>'
        tr="".join(f"<tr><td>{esc(r['cat']['name'])}</td><td class='num'>{r['cat']['stock']}</td><td class='num'>{r['cat']['low_threshold']}</td><td class='num'>{r['inuse']}</td><td class='num'>{r['last30']}</td><td class='num'>{r['daily']}</td><td class='num'>{(str(r['eta'])+'天') if r['eta'] is not None else '—'}</td><td>{badge(r['level'])}</td><td class='num'>{r['sugg']}</td></tr>" for r in rows)
        opts="".join(f'<option value="{k}"{" selected" if lvl_filter==k else ""}>{k}</option>' for k in ["断货","紧急","预警","正常"])
        body=f"""<div class="filterbar">{badges}<form method="get" style="display:inline">等级 <select name="level"><option value="">全部</option>{opts}</select> <button>筛选</button> <a class="btn btn-ghost" href="/warnings?export=1">导出预警CSV</a></form></div>
        <div class="card"><p>预警等级：断货（库存=0）、紧急（库存 ≤ 阈值×0.5）、预警（库存 ≤ 阈值）、正常。建议补货量 = max(0, 阈值×2 − 库存)（仅非正常等级，否则为 0）。预计可用天数 = 库存 ÷ 近30天日均消耗（无消耗时为 —）。库存为全公司统一库存，不按组织划分。</p>
        <table><tr><th>种类</th><th class="num">库存</th><th class="num">阈值</th><th class="num">在用数量</th><th class="num">近30天领用量</th><th class="num">日均消耗</th><th class="num">预计可用天数</th><th>预警等级</th><th class="num">建议补货量</th></tr>{tr or '<tr><td colspan=9>暂无</td></tr>'}</table></div>"""
        send(self,200,page(sess,"库存预警",body))
    # ---- analytics ----
    def _periods(self, start, end, gran):
        """List of (label, period_start_iso, period_end_iso) covering [start,end]."""
        out=[]
        if gran=="week":
            cur=start-timedelta(days=start.weekday())
            while cur<=end:
                pe=min(cur+timedelta(days=6), end); out.append((f"{cur.isoformat()}~{pe.isoformat()}", cur.isoformat(), pe.isoformat())); cur+=timedelta(days=7)
        elif gran=="month":
            cur=date(start.year, start.month, 1)
            while cur<=end:
                nm=date(cur.year+1,1,1) if cur.month==12 else date(cur.year,cur.month+1,1)
                pe=min(nm-timedelta(days=1), end); out.append((f"{cur.year}年{cur.month:02d}月", cur.isoformat(), pe.isoformat())); cur=nm
        elif gran=="quarter":
            cur=date(start.year, ((start.month-1)//3)*3+1, 1)
            while cur<=end:
                nm=date(cur.year+1,1,1) if cur.month==10 else date(cur.year,cur.month+3,1)
                pe=min(nm-timedelta(days=1), end); qnum=(cur.month-1)//3+1; out.append((f"{cur.year}年Q{qnum}", cur.isoformat(), pe.isoformat())); cur=nm
        else:  # year
            cur=date(start.year,1,1)
            while cur<=end:
                pe=min(date(cur.year,12,31), end); out.append((f"{cur.year}年", cur.isoformat(), pe.isoformat())); cur=date(cur.year+1,1,1)
        return out[:60]
    def analytics(self,q,sess):
        view_org, sel_dept, sel_center, sel_team, forced = resolve_view(sess, q)
        is_self=(not sess.get("is_superadmin")) and (sess.get("scope_level") or "self")=="self"
        emp_ids=view_employee_ids(sess, view_org) if not is_self else ([sess["employee_id"]] if sess.get("employee_id") else [])
        view_label="仅本人" if is_self else (org_path(view_org) if view_org else "全局")
        gran=q.get("gran",["month"])[0]
        if gran not in ("week","month","quarter","year"): gran="month"
        f_cat=q.get("cat",[""])[0]
        try: start=date.fromisoformat(q.get("start",[""])[0]) if q.get("start",[""])[0] else date.today()-timedelta(days=180)
        except Exception: start=date.today()-timedelta(days=180)
        try: end=date.fromisoformat(q.get("end",[""])[0]) if q.get("end",[""])[0] else date.today()
        except Exception: end=date.today()
        if end<start: start,end=end,start
        def emp_cond(col="employee_id"):
            if emp_ids is None: return ("", [])
            if not emp_ids: return (" AND 1=0 ", [])
            return (" AND %s IN (%s)" % (col, ",".join("?"*len(emp_ids))), list(emp_ids))
        def cat_cond(col, args):
            if f_cat:
                return (f" AND {col}=?", args+[f_cat])
            return ("", args)
        periods=self._periods(start, end, gran)
        c=db(); prow=[]
        for label, ps, pe in periods:
            ec, ea = emp_cond()
            cc, ca = cat_cond("i.category_id", list(ea))
            iss=c.execute(f"SELECT COALESCE(SUM(qty),0) FROM issuances i WHERE i.issue_date BETWEEN ? AND ?{ec}{cc}", [ps, pe]+ca).fetchone()[0]
            # returns: join issuances for employee/category filters
            rec_c, rec_a = emp_cond("i.employee_id"); rec_cc, rec_ca = cat_cond("i.category_id", list(rec_a))
            ret=c.execute(f"SELECT COALESCE(SUM(r.qty),0) FROM return_records r JOIN issuances i ON i.id=r.issuance_id WHERE r.date BETWEEN ? AND ?{rec_c}{rec_cc}", [ps, pe]+rec_ca).fetchone()[0]
            dmg_c, dmg_a = emp_cond("d.employee_id"); dmg_cc, dmg_ca = cat_cond("d.category_id", list(dmg_a))
            dmg=c.execute(f"SELECT COALESCE(SUM(qty),0) FROM damages d WHERE d.report_date BETWEEN ? AND ?{dmg_c}{dmg_cc}", [ps, pe]+dmg_ca).fetchone()[0]
            p_amt=c.execute(f"SELECT COALESCE(SUM(amount),0) FROM damages d WHERE d.report_date BETWEEN ? AND ? AND d.judge='个人补充'{dmg_c}{dmg_cc}", [ps, pe]+dmg_ca).fetchone()[0]
            c_qty=c.execute(f"SELECT COALESCE(SUM(qty),0) FROM damages d WHERE d.report_date BETWEEN ? AND ? AND d.judge='公司补充'{dmg_c}{dmg_cc}", [ps, pe]+dmg_ca).fetchone()[0]
            c_amt=c.execute(f"SELECT COALESCE(SUM(amount),0) FROM damages d WHERE d.report_date BETWEEN ? AND ? AND d.judge='公司补充'{dmg_c}{dmg_cc}", [ps, pe]+dmg_ca).fetchone()[0]
            rate=round(dmg/iss*100, 1) if iss else 0.0
            prow.append({"label": label, "iss": iss, "ret": ret, "dmg": dmg, "rate": rate, "p_amt": p_amt, "c_qty": c_qty, "c_amt": c_amt, "net": iss-ret-dmg})
        if q.get("export")==["1"]:
            c.close()
            return csv_response(self,"analytics.csv",[["周期","领用数量","归还数量","报损数量","报损率%","个人补充金额","公司补充数量","公司补充金额","在用净增"]]+[[r["label"],r["iss"],r["ret"],r["dmg"],r["rate"],r["p_amt"],r["c_qty"],r["c_amt"],r["net"]] for r in prow])
        # Cycle analysis (snapshot + damages in range, filtered by org/category).
        ec, ea = emp_cond()
        cc, ca = cat_cond("d.category_id", list(ea))
        # In/out by date comparison (cycle_days>0 and report<=expiry = in-cycle).
        cyc_rows=c.execute(f"""SELECT d.*, i.issue_date, i.expiry_date, i.cycle_days FROM damages d JOIN issuances i ON i.id=d.issuance_id
            WHERE d.report_date BETWEEN ? AND ?{ec.replace('employee_id','d.employee_id') if ec else ''}{cc}""", [start.isoformat(), end.isoformat()]+ca).fetchall()
        in_n=in_q=out_n=out_q=0; in_amt=out_amt=0.0; day_sum=0; day_n=0
        for r in cyc_rows:
            try: days=(date.fromisoformat(r["report_date"])-date.fromisoformat(r["issue_date"])).days
            except Exception: days=0
            day_sum+=days; day_n+=1
            if r["cycle_days"] and r["expiry_date"] and r["report_date"]<=r["expiry_date"]:
                in_n+=1; in_q+=r["qty"]; in_amt+=r["amount"] or 0
            else:
                out_n+=1; out_q+=r["qty"]; out_amt+=r["amount"] or 0
        tot_dmg=in_n+out_n
        avg_days=round(day_sum/day_n, 1) if day_n else 0
        # Expiry distribution: current 在用 issuances, cycle_days>0 only, org/category filtered.
        exp_c, exp_a = emp_cond("i.employee_id"); exp_cc, exp_ca = cat_cond("i.category_id", list(exp_a))
        today=today_s(); d30=(date.today()+timedelta(days=30)).isoformat()
        exp_old=c.execute(f"SELECT COUNT(*) FROM issuances i WHERE i.status='在用' AND i.cycle_days>0 AND i.expiry_date<?{exp_c}{exp_cc}", [today]+exp_ca).fetchone()[0]
        exp_30=c.execute(f"SELECT COUNT(*) FROM issuances i WHERE i.status='在用' AND i.cycle_days>0 AND i.expiry_date BETWEEN ? AND ?{exp_c}{exp_cc}", [today, d30]+exp_ca).fetchone()[0]
        exp_far=c.execute(f"SELECT COUNT(*) FROM issuances i WHERE i.status='在用' AND i.cycle_days>0 AND i.expiry_date>?{exp_c}{exp_cc}", [d30]+exp_ca).fetchone()[0]
        # Per-category cycle table.
        cat_c, cat_a = emp_cond("i.employee_id")
        if f_cat:
            cats=c.execute("SELECT * FROM categories WHERE id=?", (f_cat,)).fetchall()
        else:
            cats=c.execute("SELECT * FROM categories WHERE active=1 ORDER BY id").fetchall()
        cat_rows=[]
        for cat in cats:
            iss_q=c.execute(f"SELECT COALESCE(SUM(qty),0) FROM issuances i WHERE i.category_id=?{cat_c}", [cat["id"]]+cat_a).fetchone()[0]
            dmg_q=c.execute(f"SELECT COALESCE(SUM(d.qty),0) FROM damages d JOIN issuances i ON i.id=d.issuance_id WHERE d.category_id=?{emp_cond('d.employee_id')[0]}", [cat["id"]]+emp_cond('d.employee_id')[1]).fetchone()[0]
            in_cq=c.execute(f"SELECT COALESCE(SUM(d.qty),0) FROM damages d JOIN issuances i ON i.id=d.issuance_id WHERE d.category_id=? AND i.cycle_days>0 AND d.report_date<=i.expiry_date{emp_cond('d.employee_id')[0]}", [cat["id"]]+emp_cond('d.employee_id')[1]).fetchone()[0]
            out_cq=dmg_q-in_cq
            rate_c=round(dmg_q/iss_q*100, 1) if iss_q else 0.0
            cat_rows.append((cat, iss_q, dmg_q, rate_c, in_cq, out_cq))
        c.close()
        ptr="".join(f"<tr><td>{esc(r['label'])}</td><td class='num'>{r['iss']}</td><td class='num'>{r['ret']}</td><td class='num'>{r['dmg']}</td><td class='num'>{r['rate']}%</td><td class='num'>¥{r['p_amt']:.2f}</td><td class='num'>{r['c_qty']}</td><td class='num'>¥{r['c_amt']:.2f}</td><td class='num'>{r['net']}</td></tr>" for r in prow)
        ctr="".join(f"<tr><td>{esc(cat['name'])}</td><td class='num'>{cat['cycle_days']}天</td><td class='num'>{iq}</td><td class='num'>{dq}</td><td class='num'>{rc}%</td><td class='num'>{icq}</td><td class='num'>{ocq}</td></tr>" for cat, iq, dq, rc, icq, ocq in cat_rows)
        labels_p=[r["label"] for r in prow]; vals_p=[r["iss"] for r in prow]
        chart1=f"""<canvas id="ch1" width="900" height="260" style="border:1px solid #e5e7eb;border-radius:8px"></canvas><script>
        var labels={json.dumps(labels_p,ensure_ascii=False)}, vals={json.dumps(vals_p)};
        var cv=document.getElementById('ch1'); var dpr=window.devicePixelRatio||1; cv.width=900*dpr; cv.height=260*dpr; cv.style.width='900px'; cv.style.height='260px'; var ctx=cv.getContext('2d'); ctx.scale(dpr,dpr); var mx=Math.max.apply(null,vals.concat([1]));
        labels.forEach(function(l,i){{var h=vals[i]/mx*180; ctx.fillStyle='#4f46e5'; ctx.fillRect(20+i*85,220-h,55,h); ctx.fillStyle='#374151'; ctx.font='12px sans-serif'; ctx.fillText(vals[i],20+i*85,215-h); ctx.fillText(l.slice(0,8),20+i*85,240);}});</script>"""
        chart2=f"""<canvas id="ch2" width="500" height="260" style="border:1px solid #e5e7eb;border-radius:8px"></canvas><script>
        var vals2=[{in_q},{out_q}]; var cv2=document.getElementById('ch2'); var dpr2=window.devicePixelRatio||1; cv2.width=500*dpr2; cv2.height=260*dpr2; cv2.style.width='500px'; cv2.style.height='260px'; var ctx2=cv2.getContext('2d'); ctx2.scale(dpr2,dpr2); var mx2=Math.max.apply(null,vals2.concat([1]));
        ['周期内','周期外'].forEach(function(l,i){{var h=vals2[i]/mx2*180; ctx2.fillStyle=i==0?'#4f46e5':'#f59e0b'; ctx2.fillRect(40+i*150,220-h,80,h); ctx2.fillStyle='#374151'; ctx2.font='12px sans-serif'; ctx2.fillText(vals2[i],40+i*150,215-h); ctx2.fillText(l,40+i*150,240);}});</script>"""
        selects=self._org_selects(sess, sel_dept, sel_center, sel_team)
        gran_opts="".join(f'<option value="{g}"{" selected" if gran==g else ""}>{n}</option>' for g,n in [("week","按周"),("month","按月"),("quarter","按季度"),("year","按年")])
        filt_note=f"当前筛选：范围 {esc(view_label)} · 时间 {start.isoformat()} 至 {end.isoformat()} · 粒度 {dict(week='按周',month='按月',quarter='按季度',year='按年')[gran]} · 种类 {'全部' if not f_cat else esc(org_name(f_cat) or f_cat)}"
        # category name for note: look up properly
        if f_cat:
            cc2=db(); rr=cc2.execute("SELECT name FROM categories WHERE id=?", (f_cat,)).fetchone(); cc2.close()
            filt_note=f"当前筛选：范围 {esc(view_label)} · 时间 {start.isoformat()} 至 {end.isoformat()} · 粒度 {dict(week='按周',month='按月',quarter='按季度',year='按年')[gran]} · 种类 {esc(rr[0]) if rr else f_cat}"
        body=f"""{f'<div class="card warn">{esc(forced)}</div>' if forced else ''}
        <div class="filterbar"><form method="get">{selects} 开始 <input name="start" type="date" value="{start.isoformat()}"> 结束 <input name="end" type="date" value="{end.isoformat()}"> 粒度 <select name="gran">{gran_opts}</select> 种类 <select name="cat"><option value="">全部</option>{cat_options(f_cat)}</select> <button>统计</button> <a class="btn btn-ghost" href="/analytics?export=1&start={start.isoformat()}&end={end.isoformat()}&gran={gran}&cat={esc(f_cat or '')}">导出周期CSV</a></form></div>
        <div class="card"><p>{filt_note}。周期表按事件发生日期归属统计（领用按领用日、归还按归还日、报损按报损日）；周期到期分布为当前在用快照（仅周期天数&gt;0 的周转品）。</p>
        <b>按周期统计</b><table><tr><th>周期</th><th class="num">领用数量</th><th class="num">归还数量</th><th class="num">报损数量</th><th class="num">报损率</th><th class="num">个人补充金额</th><th class="num">公司补充数量</th><th class="num">公司补充金额</th><th class="num">在用净增</th></tr>{ptr or '<tr><td colspan=9>暂无</td></tr>'}</table></div>
        <div class="card"><b>领用量柱状图</b>{chart1}</div>
        <div class="card"><b>周期分析（报损日期在筛选时间内，组织/种类范围同上）</b>
        <ul><li>周期内损坏：{in_n} 条 / {in_q} 件 / ¥{in_amt:.2f}（占比 {round(in_n/tot_dmg*100,1) if tot_dmg else 0}% 条数）</li>
        <li>周期外损坏：{out_n} 条 / {out_q} 件 / ¥{out_amt:.2f}（占比 {round(out_n/tot_dmg*100,1) if tot_dmg else 0}% 条数）</li>
        <li>平均损坏距领用天数：{avg_days} 天（共 {day_n} 条报损）</li>
        <li>周期到期分布（在用，周期&gt;0）：已过期仍在用 {exp_old} 条 · 30天内到期 {exp_30} 条 · 30天外 {exp_far} 条</li></ul>
        <b>周期内 vs 周期外损坏数量</b>{chart2}
        <table><tr><th>种类</th><th class="num">周期天数</th><th class="num">领用数</th><th class="num">报损数</th><th class="num">报损率</th><th class="num">周期内损坏</th><th class="num">周期外损坏</th></tr>{ctr or '<tr><td colspan=7>暂无</td></tr>'}</table></div>"""
        send(self,200,page(sess,"周期统计",body))
    def suggestion(self):
        c=db(); cats=c.execute("SELECT * FROM categories WHERE active=1").fetchall(); t=today_s(); d30=(date.today()+timedelta(days=30)).isoformat()
        out=[]
        for cat in cats:
            short=max(0,cat["low_threshold"]-cat["stock"])
            expiring=c.execute("SELECT COALESCE(SUM(qty-returned_qty-damaged_qty),0) FROM issuances WHERE category_id=? AND status='在用' AND expiry_date BETWEEN ? AND ?",(cat["id"],t,d30)).fetchone()[0]
            dmg=c.execute("SELECT COALESCE(SUM(qty),0) FROM damages WHERE category_id=? AND judge='公司补充' AND report_date>=?",(cat["id"],(date.today()-timedelta(days=30)).isoformat())).fetchone()[0]
            months=[]
            for k in range(3):
                s=(date.today().replace(day=1)-timedelta(days=32*k)).replace(day=1) if False else None
                months.append(0)
            # avg monthly consumption last 3 months: issuance qty in last 90d /3
            cons=c.execute("SELECT COALESCE(SUM(qty),0) FROM issuances WHERE category_id=? AND issue_date>=?",(cat["id"],(date.today()-timedelta(days=90)).isoformat())).fetchone()[0]
            avg=round(cons/3,1)
            sug=max(0, round(short+expiring+dmg+avg-cat["stock"]))
            out.append((cat,short,expiring,dmg,avg,sug))
        c.close(); return out
    # ---- procurement ----
    def procurement(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            try:
                if f.get("act")=="supplier": c.execute("INSERT INTO suppliers(name,contact,phone) VALUES(?,?,?)",(f["name"],f.get("contact",""),f.get("phone",""))); msg="供应商已新增"
                elif f.get("act")=="create_order":
                    num=f"CG-{today_s().replace('-','')}-{secrets.token_hex(2).upper()}"
                    status="待审批" if setting("approval_procurement")=="1" else "已审批"
                    cur2=c.execute("INSERT INTO proc_orders(number,status,created_at,note) VALUES(?,?,?,?)",(num,status,datetime.now().isoformat(),f.get("note","")))
                    oid=cur2.lastrowid
                    for i in range(1,6):
                        if f.get(f"cat{i}") and f.get(f"qty{i}"):
                            c.execute("INSERT INTO proc_items(order_id,category_id,qty,price,basis) VALUES(?,?,?,?,?)",(oid,int(f[f"cat{i}"]),int(f[f"qty{i}"]),float(f.get(f"price{i}") or 0),f.get(f"basis{i}","手动")))
                    msg=f"采购单 {num} 已创建（{status}）"
                elif f.get("act")=="approve": c.execute("UPDATE proc_orders SET status='已审批',approved_by=? WHERE id=?",(sess["username"],f["id"])); msg="采购单已审批"
                elif f.get("act")=="receive":
                    oid=int(f["id"]); items=c.execute("SELECT * FROM proc_items WHERE order_id=?",(oid,)).fetchall()
                    for it in items:
                        recv=int(f.get(f"recv_{it['id']}") or 0)
                        if recv>0:
                            c.execute("UPDATE proc_items SET received_qty=received_qty+? WHERE id=?",(recv,it["id"])); c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(recv,it["category_id"])); c.execute("INSERT INTO stock_records(category_id,type,qty,price,supplier,date,note) VALUES(?,?,?,?, '',?,?)",(it["category_id"],"采购入库",recv,it["price"],today_s(),f"采购单 {oid}"))
                    tot=c.execute("SELECT COALESCE(SUM(qty),0),COALESCE(SUM(received_qty),0) FROM proc_items WHERE order_id=?",(oid,)).fetchone()
                    c.execute("UPDATE proc_orders SET status=? WHERE id=?",("已入库" if tot[1]>=tot[0] else "部分入库",oid)); msg="收货已登记（支持部分入库，库存已更新）"
                audit(sess["user_id"],sess["username"],"采购管理",msg,c)
            except Exception as e: msg=f"失败：{e}"
            c.commit(); c.close()
        if q.get("export")==["1"]:
            c=db(); rows=c.execute("SELECT o.number,o.status,cat.name,pi.qty,pi.received_qty,pi.price FROM proc_orders o JOIN proc_items pi ON pi.order_id=o.id JOIN categories cat ON cat.id=pi.category_id ORDER BY o.id").fetchall(); c.close()
            return csv_response(self,"procurement.csv",[["采购单号","状态","种类","订购数","已收数","单价"]]+[list(r) for r in rows])
        sug=self.suggestion()
        sug_html="".join(f"<tr><td>{esc(cat['name'])}</td><td>{cat['stock']}</td><td>{short}</td><td>{exp}</td><td>{dmg}</td><td>{avg}</td><td><b>{s}</b></td><td>公式：max(0, 缺口{short}+30天到期{exp}+公司补充{dmg}+月均消耗{avg}−库存{cat['stock']})</td></tr>" for cat,short,exp,dmg,avg,s in sug)
        c=db(); orders=c.execute("SELECT * FROM proc_orders ORDER BY id DESC").fetchall(); sups=c.execute("SELECT * FROM suppliers").fetchall(); c.close()
        ord_html=""
        for o in orders:
            c=db(); items=c.execute("SELECT pi.*,cat.name cname FROM proc_items pi JOIN categories cat ON cat.id=pi.category_id WHERE pi.order_id=?",(o["id"],)).fetchall(); c.close()
            itxt=", ".join(f"{esc(i['cname'])}×{i['qty']}（已收{i['received_qty']}）" for i in items)
            recv_inputs="".join(f"{esc(i['cname'])} <input name='recv_{i['id']}' type='number' value='0' style='width:70px'> " for i in items)
            ord_html+=f"<tr><td>{esc(o['number'])}</td><td>{esc(o['status'])}</td><td>{itxt}</td><td><form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='approve'><input type='hidden' name='id' value='{o['id']}'><button>审批</button></form> <form method='post' style='display:inline'>{csrf_input(sess)}<input type='hidden' name='act' value='receive'><input type='hidden' name='id' value='{o['id']}'>{recv_inputs}<button>收货</button></form></td></tr>"
        sup_html="".join(f"<li>{esc(s['name'])} {esc(s['contact'] or '')} {esc(s['phone'] or '')}</li>" for s in sups)
        lines="".join(f"<div>种类 <select name='cat{i}'><option value=''>—</option>{cat_options()}</select> 数量 <input name='qty{i}' type='number'> 单价 <input name='price{i}' type='number' step='0.01'> 依据 <input name='basis{i}' placeholder='如：低库存+到期'></div>" for i in range(1,6))
        body=f"""{flash(msg)}<div class="card"><b>采购建议（自动计算，公式输入全部展示）</b><table><tr><th>种类</th><th>库存</th><th>低库存缺口</th><th>30天到期</th><th>公司补充(30天)</th><th>月均消耗(近3月)</th><th>建议采购</th><th>公式</th></tr>{sug_html}</table></div>
        <div class="card"><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="create_order">备注 <input name="note">{lines}<button>创建采购单（可改数量）</button></form></div>
        <div class="card"><a class="btn" href="/procurement?export=1">导出采购CSV</a><table><tr><th>单号</th><th>状态</th><th>明细</th><th>操作</th></tr>{ord_html or "<tr><td colspan=4>暂无采购单</td></tr>"}</table></div>
        <div class="card"><b>供应商</b><ul>{sup_html}</ul><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="supplier">名称 <input name="name" required> 联系人 <input name="contact"> 电话 <input name="phone"> <button>新增供应商</button></form></div>
        <div class="card"><b>采购依据报告：</b>每单明细的“依据”字段 + 上表建议公式共同构成采购依据；按期间统计见报表页（按领用日期筛选的消耗汇总即采购需求依据）。</div>"""
        send(self,200,page(sess,"采购管理",body))
    # ---- reports ----
    def reports(self,q,sess):
        # ---- filters (defaults: dim=org, gran=month, last 90 days) ----
        DIMS = [("org","按组织"),("category","按种类"),("employee","按人员"),("mgmt","按物资类型"),("judge","按报损判定"),("supplier","按供应商")]
        GRANS = [("day","按日"),("week","按周"),("month","按月"),("quarter","按季度"),("year","按年")]
        dim = q.get("dim",["org"])[0]
        if dim not in [d[0] for d in DIMS]: dim = "org"
        gran = q.get("gran",["month"])[0]
        if gran not in [g[0] for g in GRANS]: gran = "month"
        today = date.today()
        try: f_start = q.get("start",[""])[0] or (today - timedelta(days=90)).isoformat()
        except Exception: f_start = (today - timedelta(days=90)).isoformat()
        try: f_end = q.get("end",[""])[0] or today.isoformat()
        except Exception: f_end = today.isoformat()
        try:
            sd = date.fromisoformat(f_start); ed = date.fromisoformat(f_end)
            if ed < sd: sd, ed = ed, sd
            f_start, f_end = sd.isoformat(), ed.isoformat()
        except Exception:
            sd, ed = today - timedelta(days=90), today; f_start, f_end = sd.isoformat(), ed.isoformat()
        f_cat = q.get("cat",[""])[0]; f_emp = q.get("emp",[""])[0]; f_org = q.get("org",[""])[0]
        # ---- scope: same rule as before (org filter forced back if out of scope) ----
        _vis = visible_employee_ids(sess); _ao = visible_org_ids(sess); _forced = ""
        _eff_emp = list(_vis) if _vis is not None else None
        if f_org:
            try:
                _oid = int(f_org)
                if _ao is not None and _oid not in _ao: _forced = "注意：你请求的组织范围超出了你的权限范围，已回到你的权限范围。"; f_org = ""
                else:
                    _sub = org_subtree_ids(_oid)
                    c0 = db(); _oe = [r[0] for r in c0.execute("SELECT id FROM employees WHERE org_id IN (%s)" % ",".join("?"*len(_sub)), _sub).fetchall()]; c0.close()
                    _eff_emp = _oe if _eff_emp is None else [i for i in _oe if i in _eff_emp]
            except Exception: f_org = ""
        def bucket(dstr):
            try: d = date.fromisoformat(dstr)
            except Exception: return None
            if gran == "day": return d.isoformat()
            if gran == "week":
                iso = d.isocalendar(); return f"{iso[0]}-W{iso[1]:02d}"
            if gran == "quarter": return f"{d.year}-Q{(d.month-1)//3+1}"
            if gran == "year": return str(d.year)
            return f"{d.year}-{d.month:02d}"
        c = db()
        org_rows = c.execute("SELECT id,name,parent_id FROM orgs").fetchall()
        org_map = {r[0]: (r[1], r[2]) for r in org_rows}
        def org_path_cached(oid):
            parts = []; seen = set()
            while oid and oid in org_map and oid not in seen:
                seen.add(oid); parts.append(org_map[oid][0]); oid = org_map[oid][1]
            return "/".join(reversed(parts)) or "未分配"
        emp_map = {r[0]: r for r in c.execute("SELECT id,name,code,org_id FROM employees").fetchall()}
        cat_map = {r[0]: r for r in c.execute("SELECT id,name,mgmt_type,ref_price FROM categories").fetchall()}
        # ---- fetch events in range (scope-filtered; supplier is company-wide) ----
        def emp_filter(alias, args):
            if _eff_emp is None: return "", args
            if not _eff_emp: return " AND 1=0", args
            return f" AND {alias}.employee_id IN (%s)" % ",".join("?"*len(_eff_emp)), args + _eff_emp
        iss_args = [f_start, f_end]; iss_cond = ""
        if f_cat: iss_cond += " AND i.category_id=?"; iss_args.append(f_cat)
        if f_emp: iss_cond += " AND i.employee_id=?"; iss_args.append(f_emp)
        ef, iss_args = emp_filter("i", iss_args)
        iss_cond += ef
        issuances = c.execute(f"SELECT i.employee_id,i.category_id,i.qty,i.issue_date FROM issuances i WHERE i.issue_date BETWEEN ? AND ?{iss_cond}", iss_args).fetchall()
        dmg_args = [f_start, f_end]; dmg_cond = ""
        if f_cat: dmg_cond += " AND d.category_id=?"; dmg_args.append(f_cat)
        if f_emp: dmg_cond += " AND d.employee_id=?"; dmg_args.append(f_emp)
        ef, dmg_args = emp_filter("d", dmg_args)
        dmg_cond += ef
        damages = c.execute(f"SELECT d.employee_id,d.category_id,d.qty,d.report_date,d.judge,d.amount,d.pay_status FROM damages d WHERE d.report_date BETWEEN ? AND ?{dmg_cond}", dmg_args).fetchall()
        stocks = []
        if dim == "supplier":
            stk_args = [f_start, f_end]; stk_cond = ""
            if f_cat: stk_cond += " AND category_id=?"; stk_args.append(f_cat)
            stocks = c.execute(f"SELECT supplier,qty,price,date FROM stock_records WHERE date BETWEEN ? AND ?{stk_cond}", stk_args).fetchall()
        c.close()
        def group_iss(row):
            emp = emp_map.get(row[0]); cat = cat_map.get(row[1])
            if dim == "org": return org_path_cached(emp[3]) if emp else "未分配"
            if dim == "category": return cat[0] if cat else "未知种类"
            if dim == "employee": return f"{emp[1]} ({emp[2]})" if emp else "未知人员"
            if dim == "mgmt": return cat[1] if cat else "未知类型"
            return "—"
        def group_dmg(row):
            emp = emp_map.get(row[0]); cat = cat_map.get(row[1])
            if dim == "org": return org_path_cached(emp[3]) if emp else "未分配"
            if dim == "category": return cat[0] if cat else "未知种类"
            if dim == "employee": return f"{emp[1]} ({emp[2]})" if emp else "未知人员"
            if dim == "mgmt": return cat[1] if cat else "未知类型"
            if dim == "judge": return row[4] or "未判定"
            return "—"
        agg = {}
        def cell(b, g):
            return agg.setdefault((b, g), {"iss_n": 0, "iss_q": 0, "iss_amt": 0.0, "dmg_n": 0, "dmg_q": 0, "p_amt": 0.0, "c_amt": 0.0, "unpaid": 0.0, "in_n": 0, "in_q": 0, "in_amt": 0.0, "amt": 0.0})
        if dim == "judge":
            for d in damages:
                b = bucket(d[3])
                if not b: continue
                g = group_dmg(d); v = cell(b, g)
                v["dmg_n"] += 1; v["dmg_q"] += d[2] or 0; v["amt"] += d[5] or 0
                if d[6] == "未赔": v["unpaid"] += d[5] or 0
        elif dim == "supplier":
            for s in stocks:
                b = bucket(s[3])
                if not b: continue
                g = (s[0] or "").strip() or "未填写"; v = cell(b, g)
                v["in_n"] += 1; v["in_q"] += s[1] or 0; v["in_amt"] += (s[1] or 0) * (s[2] or 0)
        else:
            for i in issuances:
                b = bucket(i[3])
                if not b: continue
                g = group_iss(i); v = cell(b, g); cat = cat_map.get(i[1])
                v["iss_n"] += 1; v["iss_q"] += i[2] or 0; v["iss_amt"] += (i[2] or 0) * (cat[3] if cat else 0)
            for d in damages:
                b = bucket(d[3])
                if not b: continue
                g = group_dmg(d); v = cell(b, g)
                v["dmg_n"] += 1; v["dmg_q"] += d[2] or 0
                if d[4] == "个人补充":
                    v["p_amt"] += d[5] or 0
                    if d[6] == "未赔": v["unpaid"] += d[5] or 0
                elif d[4] == "公司补充": v["c_amt"] += d[5] or 0
        # ---- build rows: (bucket, group) sorted, with period-over-period on main metric ----
        if dim == "judge": headers = ["周期", "判定", "报损条数", "报损数量", "金额", "未赔金额", "报损数量环比"]; main_key = "dmg_q"
        elif dim == "supplier": headers = ["周期", "供应商", "入库次数", "入库数量", "入库金额", "入库数量环比"]; main_key = "in_q"
        else: headers = ["周期", "分组", "领用单数", "领用数量", "领用参考金额", "报损数量", "报损率", "个人补充金额", "公司补充金额", "未赔金额（个人）", "领用数量环比"]; main_key = "iss_q"
        keys = sorted(agg.keys())
        prev_by_group = {}
        rows = []
        for (b, g) in keys:
            v = agg[(b, g)]
            prev = prev_by_group.get(g)
            cur_main = v[main_key]
            if prev is None or prev == 0: mom = "—"
            else:
                mom = f"{(cur_main - prev) / prev * 100:+.1f}%"
            prev_by_group[g] = cur_main
            if dim == "judge": rows.append([b, g, v["dmg_n"], v["dmg_q"], round(v["amt"], 2), round(v["unpaid"], 2), mom])
            elif dim == "supplier": rows.append([b, g, v["in_n"], v["in_q"], round(v["in_amt"], 2), mom])
            else:
                rate = f"{v['dmg_q'] / v['iss_q'] * 100:.1f}%" if v["iss_q"] else "—"
                rows.append([b, g, v["iss_n"], v["iss_q"], round(v["iss_amt"], 2), v["dmg_q"], rate, round(v["p_amt"], 2), round(v["c_amt"], 2), round(v["unpaid"], 2), mom])
        # ---- totals ----
        tot = {"iss_n": 0, "iss_q": 0, "iss_amt": 0.0, "dmg_n": 0, "dmg_q": 0, "p_amt": 0.0, "c_amt": 0.0, "unpaid": 0.0, "in_n": 0, "in_q": 0, "in_amt": 0.0, "amt": 0.0}
        for v in agg.values():
            for k in tot: tot[k] += v[k]
        if dim == "judge": total_row = ["合计", "全部", tot["dmg_n"], tot["dmg_q"], round(tot["amt"], 2), round(tot["unpaid"], 2), "—"]
        elif dim == "supplier": total_row = ["合计", "全部", tot["in_n"], tot["in_q"], round(tot["in_amt"], 2), "—"]
        else:
            trate = f"{tot['dmg_q'] / tot['iss_q'] * 100:.1f}%" if tot["iss_q"] else "—"
            total_row = ["合计", "全部", tot["iss_n"], tot["iss_q"], round(tot["iss_amt"], 2), tot["dmg_q"], trate, round(tot["p_amt"], 2), round(tot["c_amt"], 2), round(tot["unpaid"], 2), "—"]
        if q.get("export") == ["1"]:
            return csv_response(self, f"report_{dim}_{gran}.csv", [headers] + rows + [total_row])
        # ---- chart: main metric by group (whole range, top 10) ----
        by_group = {}
        for (b, g), v in agg.items(): by_group[g] = by_group.get(g, 0) + v[main_key]
        chart_items = sorted(by_group.items(), key=lambda kv: -kv[1])[:10]
        if chart_items:
            labels = [k for k, _ in chart_items]; vals = [v for _, v in chart_items]
            chart = f"""<canvas id="ch" width="900" height="260" style="border:1px solid #e2e8f0;border-radius:12px"></canvas><script>
            var labels={json.dumps(labels, ensure_ascii=False)}, vals={json.dumps(vals)};
            var cv=document.getElementById('ch'); var dpr=window.devicePixelRatio||1; cv.width=900*dpr; cv.height=260*dpr; cv.style.width='900px'; cv.style.height='260px'; var ctx=cv.getContext('2d'); ctx.scale(dpr,dpr); var mx=Math.max.apply(null,vals.concat([1]));
            labels.forEach(function(l,i){{var h=vals[i]/mx*180; ctx.fillStyle='#4f46e5'; ctx.fillRect(20+i*85,220-h,55,h); ctx.fillStyle='#334155'; ctx.font='12px sans-serif'; ctx.fillText(vals[i],20+i*85,215-h); ctx.fillText(l.slice(0,6),20+i*85,240);}});</script>"""
        else: chart = "<p>暂无数据。</p>"
        dim_opts = "".join(f'<option value="{d}"{" selected" if dim == d else ""}>{n}</option>' for d, n in DIMS)
        gran_opts = "".join(f'<option value="{g}"{" selected" if gran == g else ""}>{n}</option>' for g, n in GRANS)
        dim_name = dict(DIMS)[dim]; gran_name = dict(GRANS)[gran]
        shown = rows[:500]; trunc_note = f"<p>仅展示前 500 行，共 {len(rows)} 行，请缩小范围或导出 CSV 查看全部。</p>" if len(rows) > 500 else ""
        tr = "".join("<tr>" + "".join(f"<td{' class=\"num\"' if isinstance(c, (int, float)) else ''}>{esc(c)}</td>" for c in r) + "</tr>" for r in shown)
        tr += "<tr>" + "".join(f"<td{' class=\"num\"' if isinstance(c, (int, float)) else ''}><b>{esc(c)}</b></td>" for c in total_row) + "</tr>"
        if dim == "judge": kpi = f"""<div class="grid"><div class="card"><div class="kpi-label">报损总数量</div><div class="stat">{tot['dmg_q']}</div></div><div class="card"><div class="kpi-label">报损总金额</div><div class="stat">¥{tot['amt']:.2f}</div></div><div class="card"><div class="kpi-label">未赔金额</div><div class="stat">¥{tot['unpaid']:.2f}</div></div></div>"""
        elif dim == "supplier": kpi = f"""<div class="grid"><div class="card"><div class="kpi-label">入库总数量</div><div class="stat">{tot['in_q']}</div></div><div class="card"><div class="kpi-label">入库总金额</div><div class="stat">¥{tot['in_amt']:.2f}</div></div><div class="card"><div class="kpi-label">入库次数</div><div class="stat">{tot['in_n']}</div></div></div>"""
        else: kpi = f"""<div class="grid"><div class="card"><div class="kpi-label">领用总数量</div><div class="stat">{tot['iss_q']}</div></div><div class="card"><div class="kpi-label">报损总数量</div><div class="stat">{tot['dmg_q']}</div></div><div class="card"><div class="kpi-label">个人补充金额</div><div class="stat">¥{tot['p_amt']:.2f}</div></div><div class="card"><div class="kpi-label">公司补充金额</div><div class="stat">¥{tot['c_amt']:.2f}</div></div></div>"""
        export_url = f"/reports?export=1&dim={dim}&gran={gran}&start={esc(f_start)}&end={esc(f_end)}&org={esc(f_org)}&cat={esc(f_cat)}&emp={esc(f_emp)}"
        body = f"""{f'<div class="card warn">{esc(_forced)}</div>' if _forced else ''}<div class="card"><form method="get">统计维度 <select name="dim">{dim_opts}</select> 时间粒度 <select name="gran">{gran_opts}</select> 开始 <input name="start" type="date" value="{esc(f_start)}"> 结束 <input name="end" type="date" value="{esc(f_end)}"> 组织 <select name="org"><option value="">全部（权限范围内）</option>{org_options_scoped(sess, f_org)}</select> 种类 <select name="cat"><option value="">全部</option>{cat_options(f_cat)}</select> 员工 <select name="emp"><option value="">全部</option>{emp_options_scoped(sess, f_emp)}</select> <button>统计</button> <a class="btn btn-ghost" href="{export_url}">导出CSV</a></form><p>当前：{dim_name} × {gran_name} · {f_start} 至 {f_end} · 范围：{esc(scope_label(sess))}。领用按领用日、报损按报损日、入库按入库日归属到周期；环比为同分组上一周期对比，首周期显示“—”。供应商维度为全公司入库，不受组织范围限制；其他维度仅统计权限范围内的员工。</p></div>
        {kpi}
        <div class="card"><b>分组合计柱状图（全区间，主指标前 10 组）</b>{chart}</div>
        <div class="card"><table><tr>{"".join(f"<th>{h}</th>" for h in headers)}</tr>{tr or '<tr><td colspan=11>暂无</td></tr>'}</table>{trunc_note}</div>"""
        send(self, 200, page(sess, "报表", body))
    # ---- import/export ----
    def imp_exp(self,q,sess):
        msg=""
        if self.command=="POST":
            f,files=parse_body(self)
            # multipart: parse_body returns (fields,files) via parse_multipart? Actually returns tuple (fields,files)?? handle both
            # parse_body returns (dict, None) for urlencoded, (fields,files) for multipart
            if isinstance(f,tuple): fields,files=f
            else: fields,files=f,{}
            if not check_csrf(self,sess,fields): return deny(self,sess,"CSRF校验失败")
            act=fields.get("act","")
            if act=="clear_demo":
                c=db()
                for t in ["damages","return_records","issuances","proc_items","proc_orders","stock_records","access_log","audit_log"]:
                    c.execute(f"DELETE FROM {t}")
                c.execute("DELETE FROM employees"); c.execute("DELETE FROM users WHERE username!='admin'"); c.execute("DELETE FROM categories"); c.execute("DELETE FROM orgs"); c.execute("DELETE FROM suppliers")
                c.commit(); c.close(); msg="演示数据已清空（保留admin账号与角色权限结构）"
            elif act=="backup":
                c=db(); data={}
                for t in ["roles","role_perms","users","orgs","categories","employees","issuances","return_records","damages","suppliers","proc_orders","proc_items","stock_records","settings"]:
                    cols=[r[1] for r in c.execute(f"PRAGMA table_info({t})").fetchall()]
                    data[t]=[dict(zip(cols,r)) for r in c.execute(f"SELECT * FROM {t}").fetchall()]
                c.close()
                return send(self,200,json.dumps(data,ensure_ascii=False,indent=2),"application/json",[("Content-Disposition","attachment; filename=lowvalue-backup.json")])
            elif act in ("import_org","import_emp","import_cat","import_stock"):
                if "file" not in files: msg="请上传CSV文件"
                else:
                    txt=files["file"][1].decode("utf-8-sig",errors="ignore"); rows=list(csv.reader(io.StringIO(txt)))
                    ok=0; errs=[]
                    c=db()
                    for i,row in enumerate(rows[1:],start=2):
                        try:
                            if act=="import_org":
                                if len(row)<3: raise ValueError("列不足：名称,级别(1/2/3),上级名称")
                                par=None
                                if row[2].strip():
                                    pr=c.execute("SELECT id FROM orgs WHERE name=?",(row[2].strip(),)).fetchone()
                                    if not pr: raise ValueError(f"上级不存在：{row[2]}")
                                    par=pr[0]
                                c.execute("INSERT INTO orgs(name,level,parent_id,code) VALUES(?,?,?,?)",(row[0].strip(),int(row[1]),par,row[3] if len(row)>3 else ""))
                            elif act=="import_emp":
                                if len(row)<3: raise ValueError("列不足：姓名,工号,组织名称")
                                o=c.execute("SELECT id FROM orgs WHERE name=?",(row[2].strip(),)).fetchone()
                                if not o: raise ValueError(f"组织不存在：{row[2]}")
                                c.execute("INSERT INTO employees(name,code,org_id,phone,position) VALUES(?,?,?,?,?)",(row[0].strip(),row[1].strip(),o[0],row[3] if len(row)>3 else "",row[4] if len(row)>4 else ""))
                            elif act=="import_cat":
                                if len(row)<4: raise ValueError("列不足：名称,编码,单位,参考价")
                                c.execute("INSERT INTO categories(name,code,unit,ref_price,cycle_days,low_threshold,mgmt_type,remark,stock) VALUES(?,?,?,?,?,?,?,?,'')",(row[0].strip(),row[1].strip(),row[2].strip(),float(row[3]),int(row[4]) if len(row)>4 and row[4] else 365,int(row[5]) if len(row)>5 and row[5] else 5,row[6] if len(row)>6 and row[6] else "消耗品",row[7] if len(row)>7 else "",0))
                                # fix: above has 9 placeholders mismatch; handled by except -> retry simpler
                            elif act=="import_stock":
                                if len(row)<2: raise ValueError("列不足：种类编码,数量")
                                cc=c.execute("SELECT id FROM categories WHERE code=?",(row[1-1] if False else row[0].strip(),)).fetchone()
                                if not cc: raise ValueError(f"种类编码不存在：{row[0]}")
                                qty=int(row[1]); c.execute("UPDATE categories SET stock=stock+? WHERE id=?",(qty,cc[0])); c.execute("INSERT INTO stock_records(category_id,type,qty,price,supplier,date,note) VALUES(?, '导入入库',?,0,'',?, 'CSV导入')",(cc[0],qty,today_s()))
                            ok+=1
                        except Exception as e:
                            # retry category insert with correct columns on first failure shape
                            if act=="import_cat":
                                try:
                                    c.execute("INSERT INTO categories(name,code,unit,ref_price,cycle_days,low_threshold,mgmt_type,remark,stock) VALUES(?,?,?,?,?,?,?,?,0)",(row[0].strip(),row[1].strip(),row[2].strip(),float(row[3]),int(row[4]) if len(row)>4 and row[4] else 365,int(row[5]) if len(row)>5 and row[5] else 5,row[6] if len(row)>6 and row[6] else "消耗品",row[7] if len(row)>7 else "")); ok+=1; continue
                                except Exception as e2: errs.append(f"第{i}行：{e2}")
                            else: errs.append(f"第{i}行：{e}")
                    c.commit(); c.close(); msg=f"导入完成：成功 {ok} 行，失败 {len(errs)} 行。"+("<br>".join(errs[:20]) if errs else "（仅导入有效行，无静默部分失败）")
                    audit(sess["user_id"],sess["username"],"导入",msg[:500])
            elif act=="restore":
                if "file" not in files: msg="请上传JSON备份"
                else:
                    try:
                        data=json.loads(files["file"][1].decode()); c=db()
                        for t,rows_ in data.items():
                            if t in ("users",): continue
                            c.execute(f"DELETE FROM {t}")
                            for r in rows_:
                                cols=list(r.keys()); c.execute(f"INSERT INTO {t}({','.join(cols)}) VALUES({','.join('?'*len(cols))})",[r[k] for k in cols])
                        c.commit(); c.close(); msg="JSON备份已恢复（users表除外，保留当前登录账号）"
                    except Exception as e: msg=f"恢复失败：{e}"
        if q.get("tpl"):
            t=q["tpl"][0]
            tpl={"org":[["名称","级别","上级名称","编码"],["示例中心七","2","示例部门一","DEMO3"]],
                 "emp":[["姓名","工号","组织名称","电话","岗位"],["示例员工","E999","示例中心一一班组","13800000000","员工"]],
                 "cat":[["名称","编码","单位","参考价","周期天数","低库存阈值","类型","备注"],["测试手套","TEST001","双","10","180","5","周转品",""]],
                 "stock":[["种类编码","数量"],["AQM001","10"]]}.get(t,[["模板"]])
            return csv_response(self,f"template_{t}.csv",tpl)
        body=f"""{flash(msg)}<div class="card"><b>CSV模板下载</b> <a class="btn" href="/import-export?tpl=org">组织模板</a> <a class="btn" href="/import-export?tpl=emp">人员模板</a> <a class="btn" href="/import-export?tpl=cat">种类模板</a> <a class="btn" href="/import-export?tpl=stock">库存模板</a></div>
        <div class="card"><form method="post" enctype="multipart/form-data">{csrf_input(sess)}<select name="act"><option value="import_org">导入组织</option><option value="import_emp">导入人员</option><option value="import_cat">导入种类</option><option value="import_stock">导入库存</option></select> <input type="file" name="file" required> <button>上传导入（逐行校验，错误行号+原因展示，仅有效行入库）</button></form></div>
        <div class="card"><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="backup"><button>下载完整JSON备份</button></form>
        <form method="post" enctype="multipart/form-data">{csrf_input(sess)}<input type="hidden" name="act" value="restore"><input type="file" name="file" required> <button>恢复JSON备份（仅管理员）</button></form></div>
        <div class="card"><form method="post" onsubmit="return confirm('确认清空全部演示数据？此操作不可撤销（admin账号保留）')">{csrf_input(sess)}<input type="hidden" name="act" value="clear_demo"><button>一键清空演示数据</button></form></div>"""
        send(self,200,page(sess,"导入导出",body))
    # ---- my ----
    def my_page(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            # delegate to damages logic but only own issuance
            c=db(); iid=int(f.get("issuance_id") or 0); r=c.execute("SELECT * FROM issuances WHERE id=? AND employee_id=?",(iid,sess.get("employee_id"))).fetchone()
            if not r: msg="只能对自己的领用记录报损"
            else:
                qty=int(f.get("qty") or 1); rpt=f.get("report_date") or today_s(); cat=c.execute("SELECT * FROM categories WHERE id=?",(r["category_id"],)).fetchone()
                avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]
                if qty>avail: msg=f"数量无效，可报损 {avail}"
                else:
                    judge="个人补充" if (r["cycle_days"] and r["expiry_date"] and rpt<=r["expiry_date"]) else "公司补充"; amt=qty*cat["ref_price"] if judge=="个人补充" else 0
                    c.execute("INSERT INTO damages(issuance_id,employee_id,category_id,qty,report_date,reason,judge,amount,pay_status,created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",(iid,r["employee_id"],r["category_id"],qty,rpt,f.get("reason",""),judge,amt,"未赔" if judge=="个人补充" else "已赔",sess["username"]))
                    c.execute("UPDATE issuances SET damaged_qty=damaged_qty+? WHERE id=?",(qty,iid)); msg=f"报损已提交，判定：{judge}"
                    audit(sess["user_id"],sess["username"],"个人报损",msg,c)
            c.commit(); c.close()
        eid=sess.get("employee_id")
        if not eid:
            return send(self,200,page(sess,"个人查询","<div class='card'>当前账号未绑定员工档案，请联系管理员绑定后再使用个人查询。</div>"))
        c=db(); rows=c.execute("SELECT i.*,cat.name cname,cat.unit FROM issuances i JOIN categories cat ON cat.id=i.category_id WHERE i.employee_id=? ORDER BY i.id DESC",(eid,)).fetchall()
        dmgs=c.execute("SELECT d.*,cat.name cname FROM damages d JOIN categories cat ON cat.id=d.category_id WHERE d.employee_id=? ORDER BY d.id DESC",(eid,)).fetchall(); c.close()
        tr=""; opts=""
        for r in rows:
            avail=r["qty"]-r["returned_qty"]-r["damaged_qty"]; days=""
            if r["expiry_date"]:
                dd=(date.fromisoformat(r["expiry_date"])-date.today()).days; days=f"剩余{dd}天" if dd>=0 else f"已过期{-dd}天"
            tr+=f"<tr><td>{esc(r['number'])}</td><td>{esc(r['cname'])}</td><td>{r['qty']}</td><td>{avail}</td><td>{r['issue_date']}</td><td>{r['expiry_date']}</td><td>{days}</td><td>{esc(r['status'])}</td></tr>"
            if r["status"]=="在用": opts+=f"<option value='{r['id']}'>{esc(r['number'])} {esc(r['cname'])} 在用{avail} 到期{r['expiry_date']}</option>"
        dtr="".join(f"<tr><td>{r['report_date']}</td><td>{esc(r['cname'])}</td><td>{r['qty']}</td><td>{esc(r['judge'])}</td><td>{r['amount']:.2f}</td><td>{esc(r['pay_status'])}</td></tr>" for r in dmgs)
        body=f"""{flash(msg)}<div class="card"><b>我的在用物品（含周期到期倒计时）</b><table><tr><th>单号</th><th>种类</th><th>领用数</th><th>在用</th><th>领用日</th><th>到期日</th><th>倒计时</th><th>状态</th></tr>{tr or "<tr><td colspan=8>暂无</td></tr>"}</table></div>
        <div class="card"><b>我的报损/待赔</b><table><tr><th>日期</th><th>种类</th><th>数量</th><th>判定</th><th>金额</th><th>赔付状态</th></tr>{dtr or "<tr><td colspan=6>暂无</td></tr>"}</table></div>
        <div class="card"><form method="post">{csrf_input(sess)}领用记录 <select name="issuance_id">{opts}</select> 数量 <input name="qty" type="number" value="1"> 日期 <input name="report_date" type="date" value="{today_s()}"> 原因 <input name="reason" required> <button>提交报损</button></form><p>归还请联系班组管理员在领用页办理，或在此提交报损后由管理员处理。</p></div>"""
        send(self,200,page(sess,"个人查询",body))
    def api_my(self,q,sess):
        eid=sess.get("employee_id")
        if not eid: return send(self,200,json.dumps({"items":[]}),"application/json")
        c=db(); rows=c.execute("SELECT i.id,i.number,cat.name cname,i.qty,i.issue_date,i.expiry_date FROM issuances i JOIN categories cat ON cat.id=i.category_id WHERE i.employee_id=?",(eid,)).fetchall(); c.close()
        send(self,200,json.dumps({"items":[dict(r) for r in rows]},ensure_ascii=False),"application/json")
    # ---- settings / roles / users ----
    def settings_page(self,q,sess):
        msg=""
        if self.command=="POST":
            f,_=parse_body(self)
            if not check_csrf(self,sess,f): return deny(self,sess,"CSRF校验失败")
            c=db()
            try:
                if f.get("act")=="role":
                    rid=c.execute("INSERT INTO roles(name) VALUES(?)",(f["name"],)).lastrowid
                    for p in PERMS:
                        if f.get("perm_"+p): c.execute("INSERT INTO role_perms VALUES(?,?)",(rid,p))
                    msg="角色已创建"
                elif f.get("act")=="user":
                    _lvl=f.get("scope_level","self"); _org=f.get("scope_org") or ""
                    _eid=int(f["employee_id"]) if f.get("employee_id") else None
                    if _lvl in ("dept","center","team"):
                        if not _org and _eid:
                            _er=c.execute("SELECT org_id FROM employees WHERE id=?", (_eid,)).fetchone()
                            if _er: _org=str(_er[0])
                        if not _org: raise ValueError("部门/中心/班组范围必须选择组织")
                        _need={"dept":1,"center":2,"team":3}[_lvl]
                        _lr=c.execute("SELECT level FROM orgs WHERE id=?", (_org,)).fetchone()
                        if not _lr or _lr[0]!=_need: raise ValueError("所选组织级别与范围不匹配")
                        _org_id=int(_org)
                    else:
                        _org_id=None
                    _pw=f.get("password") or "Demo@2026"
                    if _pw != "Demo@2026":
                        _err=pw_strength_error(_pw, f["username"])
                        if _err: raise ValueError(f"初始密码不符合强度要求：{_err}（留空则为 Demo@2026，首次登录强制改密）")
                    salt=secrets.token_hex(16); c.execute("INSERT INTO users(username,pw_hash,salt,role_id,employee_id,scope_level,scope_org_id,must_change_pw,created_at) VALUES(?,?,?,?,?,?,?,1,?)",(f["username"],hash_pw(_pw,salt),salt,int(f["role_id"]),_eid,_lvl,_org_id,datetime.now().isoformat())); msg="账号已创建（首次登录强制改密）"
                elif f.get("act")=="scope":
                    _uid=int(f["user_id"]); _lvl=f.get("scope_level","self"); _org=f.get("scope_org") or ""
                    if _lvl in ("dept","center","team"):
                        if not _org: raise ValueError("部门/中心/班组范围必须选择组织")
                        _need={"dept":1,"center":2,"team":3}[_lvl]
                        _lr=c.execute("SELECT level FROM orgs WHERE id=?", (_org,)).fetchone()
                        if not _lr or _lr[0]!=_need: raise ValueError("所选组织级别与范围不匹配")
                        c.execute("UPDATE users SET scope_level=?,scope_org_id=? WHERE id=?", (_lvl,int(_org),_uid))
                    else:
                        c.execute("UPDATE users SET scope_level=?,scope_org_id=NULL WHERE id=?", (_lvl,_uid))
                    msg="账号范围已更新（超级管理员始终按全局处理，不受此范围限制）"
                elif f.get("act")=="setting":
                    for k in ["approval_issuance","approval_damage","approval_procurement"]:
                        c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",(k,"1" if f.get(k) else "0"))
                    msg="审批开关已保存（领用默认关，采购默认开）"
                audit(sess["user_id"],sess["username"],"账号权限",msg,c)
            except Exception as e: msg=f"失败：{e}"
            c.commit(); c.close()
        c=db(); roles=c.execute("SELECT * FROM roles").fetchall(); users=c.execute("SELECT u.*,r.name rname,r.is_superadmin,e.name ename FROM users u LEFT JOIN roles r ON r.id=u.role_id LEFT JOIN employees e ON e.id=u.employee_id ORDER BY u.id").fetchall(); c.close()
        perm_boxes="".join(f"<label><input type='checkbox' name='perm_{p}'> {p}</label> " for p in PERMS)
        rtr="".join(f"<tr><td>{esc(r['name'])}</td><td>{'超级管理员' if r['is_superadmin'] else ''}</td></tr>" for r in roles)
        utr="".join(f"<tr><td>{esc(r['username'])}</td><td>{esc(r['rname'] or '')}</td><td>{esc(r['ename'] or '未绑定')}</td><td>{esc(scope_text_for_account(r))}</td><td>{'启用' if r['active'] else '锁定'}</td></tr>" for r in users)
        user_opts="".join(f"<option value='{r['id']}'>{esc(r['username'])}</option>" for r in users)
        scope_opts="".join(f'<option value="{v}">{n}</option>' for v,n in [("global","全局"),("dept","部门"),("center","中心"),("team","班组"),("self","仅本人")])
        role_opts="".join(f"<option value='{r['id']}'>{esc(r['name'])}</option>" for r in roles)
        body=f"""{flash(msg)}<div class="card"><b>审批开关</b><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="setting"><label><input type="checkbox" name="approval_issuance" {'checked' if setting('approval_issuance')=='1' else ''}> 领用审批</label> <label><input type="checkbox" name="approval_damage" {'checked' if setting('approval_damage')=='1' else ''}> 报损审批</label> <label><input type="checkbox" name="approval_procurement" {'checked' if setting('approval_procurement')=='1' else ''}> 采购审批</label> <button>保存</button></form></div>
        <div class="card"><b>新建角色（权限矩阵）</b><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="role">名称 <input name="name" required><br>{perm_boxes}<button>创建角色</button></form><table><tr><th>角色</th><th>备注</th></tr>{rtr}</table></div>
        <div class="card"><b>新建账号（范围：全局/部门/中心/班组/仅本人；部门/中心/班组须选对应级别的组织）</b><form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="user">用户名 <input name="username" required> 初始密码 <input name="password" placeholder="留空则为 Demo@2026"> 角色 <select name="role_id">{role_opts}</select> 绑定员工 <select name="employee_id"><option value="">不绑定</option>{emp_options()}</select> 范围 <select name="scope_level"><option value="team">班组</option><option value="dept">部门</option><option value="center">中心</option><option value="global">全局</option><option value="self">仅本人</option></select> 范围组织 <select name="scope_org"><option value="">—（全局/仅本人不用选；班组账号绑定员工时可留空自动取员工所在班组）</option>{org_options()}</select> <button>创建账号</button><p style="color:#6b7280;font-size:13px">自行填写的初始密码须符合强度要求：{PW_HINT}留空则为 Demo@2026，首次登录均强制改密。</p></form>
        <form method="post">{csrf_input(sess)}<input type="hidden" name="act" value="scope">修改账号范围：账号 <select name="user_id">{user_opts}</select> 范围 <select name="scope_level">{scope_opts}</select> 范围组织 <select name="scope_org"><option value="">—</option>{org_options()}</select> <button>更新范围</button></form>
        <table><tr><th>用户名</th><th>角色</th><th>绑定员工</th><th>范围</th><th>状态</th></tr>{utr}</table></div>"""
        send(self,200,page(sess,"账号权限管理",body))
    def audit_page(self,q,sess):
        c=db(); rows=c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall(); c.close()
        tr="".join(f"<tr><td>{r['ts']}</td><td>{esc(r['username'] or '')}</td><td>{esc(r['action'])}</td><td>{esc(r['detail'] or '')}</td></tr>" for r in rows)
        send(self,200,page(sess,"审计日志",f"<div class='card'><table><tr><th>时间</th><th>用户</th><th>动作</th><th>详情</th></tr>{tr}</table></div>"))


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--host",default="127.0.0.1"); ap.add_argument("--port",type=int,default=8090); ap.add_argument("--tls",action="store_true"); ap.add_argument("--cert"); ap.add_argument("--key")
    a=ap.parse_args(); init_db()
    srv=ThreadingHTTPServer((a.host,a.port),H)
    if a.tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if a.cert and a.key: ctx.load_cert_chain(a.cert,a.key)
        else:
            cert=os.path.join(DATA_DIR,"cert.pem"); key=os.path.join(DATA_DIR,"key.pem")
            if not (os.path.exists(cert) and os.path.exists(key)):
                print("TLS requested but no cert/key and no --cert/--key given; generate with: openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj '/CN=example.com'",file=sys.stderr); sys.exit(2)
            ctx.load_cert_chain(cert,key)
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    print(f"Listening on {'https' if a.tls else 'http'}://{a.host}:{a.port}  data={DATA_DIR}",flush=True)
    srv.serve_forever()
if __name__=="__main__": main()
