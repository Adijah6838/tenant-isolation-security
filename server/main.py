import time, secrets, hashlib
import psycopg
from psycopg_pool import ConnectionPool
import jwt
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

app = FastAPI(title="Tenant Isolation")
SECRET = "dev-secret-change-in-prod-tenant-04"
DSN = "postgresql://tenantuser:tenantpass@127.0.0.1:5435/tenantdb"
pool = ConnectionPool(DSN, min_size=2, max_size=20)
security = HTTPBearer()

def conn_with_tenant(org_id):
    # CRITICAL: SET app.org_id per transaction + LOCAL so it auto-resets on pool reuse
    c = psycopg.connect(DSN)
    cur = c.cursor()
    cur.execute("SELECT set_config('app.org_id', %s, TRUE)", (str(org_id),))
    return c, cur

def hash_pw(pw: str): return hashlib.sha256(pw.encode()).hexdigest()
def make_token(user_id: int): return jwt.encode({"sub": user_id, "exp": int(time.time())+86400}, SECRET, algorithm="HS256")
def get_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    try: payload = jwt.decode(creds.credentials, SECRET, algorithms=["HS256"])
    except Exception: raise HTTPException(401, "Invalid token")
    return payload["sub"]

def require_membership(user_id: int, org_id: int, allowed_roles: list | None = None):
    # NEVER trust org_id from browser alone â€” verify membership in DB
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("SELECT role FROM organization_memberships WHERE org_id=%s AND user_id=%s AND revoked=FALSE", (org_id, user_id))
            row = cur.fetchone()
            if not row: raise HTTPException(403, "Not a member of this organization")
            if allowed_roles and row[0] not in allowed_roles:
                raise HTTPException(403, f"Role {row[0]} cannot do this. Needs {allowed_roles}")
            return row[0]

def audit(org_id, user_id, action, rtype=None, rid=None, details=None):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("INSERT INTO audit_logs (org_id, user_id, action, resource_type, resource_id, details) VALUES (%s,%s,%s,%s,%s,%s)",
                        (org_id, user_id, action, rtype, rid, details or "{}"))
            c.commit()

class Register(BaseModel): email: str; password: str; name: str
class Login(BaseModel): email: str; password: str
class OrgCreate(BaseModel): name: str
class ProjectCreate(BaseModel): title: str; description: str = ""
class ProjectPatch(BaseModel): title: str | None = None; description: str | None = None
class InviteCreate(BaseModel): email: str; role: str = "viewer"

@app.post("/api/auth/register")
def register(b: Register):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("INSERT INTO users (email, password_hash, name) VALUES (%s,%s,%s) RETURNING id", (b.email, hash_pw(b.password), b.name))
            uid = cur.fetchone()[0]; c.commit()
            return {"id": uid, "token": make_token(uid)}

@app.post("/api/auth/login")
def login(b: Login):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("SELECT id, password_hash FROM users WHERE email=%s", (b.email,))
            row = cur.fetchone()
            if not row or row[1] != hash_pw(b.password): raise HTTPException(401, "Invalid credentials")
            return {"id": row[0], "token": make_token(row[0])}

@app.get("/api/organizations")
def list_orgs(user_id: int = Depends(get_user)):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("SELECT o.id, o.name, m.role FROM organizations o JOIN organization_memberships m ON m.org_id=o.id WHERE m.user_id=%s AND m.revoked=FALSE", (user_id,))
            return [{"id": x[0], "name": x[1], "role": x[2]} for x in cur.fetchall()]

@app.post("/api/organizations")
def create_org(b: OrgCreate, user_id: int = Depends(get_user)):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("INSERT INTO organizations (name) VALUES (%s) RETURNING id", (b.name,))
            oid = cur.fetchone()[0]
            cur.execute("INSERT INTO organization_memberships (org_id, user_id, role) VALUES (%s,%s,'owner')", (oid, user_id))
            c.commit(); audit(oid, user_id, "org.create", "organization", oid)
            return {"id": oid, "name": b.name, "role": "owner"}

@app.get("/api/organizations/{oid}/projects")
def list_projects(oid: int, user_id: int = Depends(get_user)):
    require_membership(user_id, oid)  # any role can view
    c, cur = conn_with_tenant(oid)
    try:
        cur.execute("SELECT id, title, description, created_by FROM projects ORDER BY id")
        items = [{"id": x[0], "title": x[1], "description": x[2], "created_by": x[3]} for x in cur.fetchall()]
        c.commit(); return {"items": items}
    finally: c.close()

@app.post("/api/organizations/{oid}/projects")
def create_project(oid: int, b: ProjectCreate, user_id: int = Depends(get_user)):
    require_membership(user_id, oid, ["owner","admin","editor"])  # viewer blocked
    c, cur = conn_with_tenant(oid)
    try:
        cur.execute("INSERT INTO projects (org_id, title, description, created_by) VALUES (%s,%s,%s,%s) RETURNING id", (oid, b.title, b.description, user_id))
        pid = cur.fetchone()[0]; c.commit()
        audit(oid, user_id, "project.create", "project", pid)
        return {"id": pid, "title": b.title}
    finally: c.close()

@app.patch("/api/projects/{pid}")
def patch_project(pid: int, b: ProjectPatch, x_org_id: int = Header(..., alias="X-Org-Id"), user_id: int = Depends(get_user)):
    # IDOR protection: project must belong to X-Org-Id AND user must be member of that org
    require_membership(user_id, x_org_id, ["owner","admin","editor"])
    c, cur = conn_with_tenant(x_org_id)
    try:
        cur.execute("SELECT id FROM projects WHERE id=%s AND org_id=%s", (pid, x_org_id))  # RLS already filters to org
        if not cur.fetchone(): raise HTTPException(404, "Project not found in this org")
        cur.execute("UPDATE projects SET title=COALESCE(%s,title), description=COALESCE(%s,description) WHERE id=%s RETURNING id, title", (b.title, b.description, pid))
        row = cur.fetchone(); c.commit()
        audit(x_org_id, user_id, "project.update", "project", pid)
        return {"id": row[0], "title": row[1]}
    finally: c.close()

@app.delete("/api/projects/{pid}")
def delete_project(pid: int, x_org_id: int = Header(..., alias="X-Org-Id"), user_id: int = Depends(get_user)):
    require_membership(user_id, x_org_id, ["owner","admin"])  # editor/viewer blocked
    c, cur = conn_with_tenant(x_org_id)
    try:
        cur.execute("SELECT id FROM projects WHERE id=%s AND org_id=%s", (pid, x_org_id))
        if not cur.fetchone(): raise HTTPException(404, "Project not found in this org")
        cur.execute("DELETE FROM projects WHERE id=%s", (pid,)); c.commit()
        audit(x_org_id, user_id, "project.delete", "project", pid)
        return {"deleted": pid}
    finally: c.close()

@app.post("/api/organizations/{oid}/invitations")
def invite(oid: int, b: InviteCreate, user_id: int = Depends(get_user)):
    role = require_membership(user_id, oid, ["owner","admin"])
    if role == "admin" and b.role == "admin": raise HTTPException(403, "Admin cannot invite another admin (limited admin)")
    token = secrets.token_urlsafe(24)
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("INSERT INTO invitations (org_id, email, role, token, expires_at, created_by) VALUES (%s,%s,%s,%s, NOW() + INTERVAL '7 days', %s) RETURNING id",
                        (oid, b.email, b.role, token, user_id)); c.commit()
            return {"token": token, "email": b.email, "role": b.role}

@app.post("/api/invitations/{token}/accept")
def accept_invite(token: str, user_id: int = Depends(get_user)):
    with pool.connection() as c:
        with c.cursor() as cur:
            cur.execute("SELECT org_id, email, role, expires_at, accepted FROM invitations WHERE token=%s", (token,))
            row = cur.fetchone()
            if not row: raise HTTPException(404, "Invalid invitation")
            if row[4]: raise HTTPException(400, "Already accepted")
            if row[3] < __import__("datetime").datetime.now(__import__("datetime").timezone.utc): raise HTTPException(400, "Invitation expired")
            cur.execute("SELECT email FROM users WHERE id=%s", (user_id,))
            if cur.fetchone()[0] != row[1]: raise HTTPException(403, "Invitation is for a different email")
            cur.execute("INSERT INTO organization_memberships (org_id, user_id, role) VALUES (%s,%s,%s) ON CONFLICT (org_id, user_id) DO UPDATE SET role=EXCLUDED.role, revoked=FALSE", (row[0], user_id, row[2]))
            cur.execute("UPDATE invitations SET accepted=TRUE WHERE token=%s", (token,))
            c.commit(); audit(row[0], user_id, "invitation.accept", "invitation", None)
            return {"org_id": row[0], "role": row[2]}

@app.get("/api/organizations/{oid}/audit-logs")
def audit_logs(oid: int, user_id: int = Depends(get_user)):
    require_membership(user_id, oid, ["owner","admin"])  # editor/viewer blocked
    c, cur = conn_with_tenant(oid)
    try:
        cur.execute("SELECT id, user_id, action, resource_type, resource_id, created_at FROM audit_logs ORDER BY id DESC LIMIT 50")
        return [{"id": x[0], "user_id": x[1], "action": x[2], "resource_type": x[3], "resource_id": x[4], "created_at": str(x[5])} for x in cur.fetchall()]
    finally: c.close()

@app.get("/api/health")
def health(): return {"ok": True}
