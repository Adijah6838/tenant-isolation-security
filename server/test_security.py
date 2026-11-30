import urllib.request, urllib.error, json
BASE="http://127.0.0.1:3004"
def req(method, path, token=None, body=None, headers=None):
    h={"Content-Type":"application/json"}
    if token: h["Authorization"]=f"Bearer {token}"
    if headers: h.update(headers)
    r=urllib.request.Request(BASE+path, data=json.dumps(body).encode() if body else None, headers=h, method=method)
    try:
        with urllib.request.urlopen(r) as resp: return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except: return e.code, {}
passed=0; failed=0
def test(name, cond):
    global passed, failed
    print(("PASS " if cond else "FAIL ")+name)
    if cond: passed+=1
    else: failed+=1

# Setup: 2 orgs, 3 users
_, u1 = req("POST","/api/auth/register", body={"email":"alice@test074154.com","password":"pw123456","name":"Alice"})
_, u2 = req("POST","/api/auth/register", body={"email":"bob@test074154.com","password":"pw123456","name":"Bob"})
_, u3 = req("POST","/api/auth/register", body={"email":"carol@test074154.com","password":"pw123456","name":"Carol"})
t1, t2, t3 = u1["token"], u2["token"], u3["token"]
_, orgA = req("POST","/api/organizations", token=t1, body={"name":"OrgA"})
_, orgB = req("POST","/api/organizations", token=t2, body={"name":"OrgB"})
oidA, oidB = orgA["id"], orgB["id"]
_, pA = req("POST", f"/api/organizations/{oidA}/projects", token=t1, body={"title":"Secret A"})
_, pB = req("POST", f"/api/organizations/{oidB}/projects", token=t2, body={"title":"Secret B"})
pidA, pidB = pA["id"], pB["id"]

test("1.register works", bool(t1 and t2))
s,_ = req("POST","/api/auth/login", body={"email":"alice@test074154.com","password":"pw123456"}); test("2.login works", s==200)
s,_ = req("POST","/api/auth/login", body={"email":"alice@test074154.com","password":"wrong"}); test("3.wrong password 401", s==401)
s,_ = req("GET","/api/organizations"); test("4.no token 401/403", s in (401,403))
s, orgs = req("GET","/api/organizations", token=t1); test("5.alice sees only her org", len(orgs)==1 and orgs[0]["id"]==oidA)
# Cross-tenant
s, d = req("GET", f"/api/organizations/{oidB}/projects", token=t1); test("6.cross-tenant list blocked 403", s==403)
s, d = req("POST", f"/api/organizations/{oidB}/projects", token=t1, body={"title":"Hack"}); test("7.cross-tenant create blocked 403", s==403)
# IDOR: Bob tries to PATCH Alice's project by claiming OrgB
s,_ = req("PATCH", f"/api/projects/{pidA}", token=t2, body={"title":"Hacked"}, headers={"X-Org-Id": str(oidB)}); test("8.IDOR patch other org project 404/403", s in (404,403))
# Verify Alice's project NOT hacked
s, d = req("GET", f"/api/organizations/{oidA}/projects", token=t1); test("9.project not hacked", any(x["title"]=="Secret A" for x in d["items"]))
# Viewer role
_, inv = req("POST", f"/api/organizations/{oidA}/invitations", token=t1, body={"email":"carol@test074154.com","role":"viewer"})
s,_ = req("POST", f"/api/invitations/{inv['token']}/accept", token=t3); test("10.invitation accept works", s==200)
s,_ = req("POST", f"/api/organizations/{oidA}/projects", token=t3, body={"title":"Viewer create"}); test("11.viewer cannot create 403", s==403)
s,_ = req("PATCH", f"/api/projects/{pidA}", token=t3, body={"title":"Viewer edit"}, headers={"X-Org-Id": str(oidA)}); test("12.viewer cannot edit 403", s==403)
s,_ = req("DELETE", f"/api/projects/{pidA}", token=t3, headers={"X-Org-Id": str(oidA)}); test("13.viewer cannot delete 403", s==403)
s,_ = req("GET", f"/api/organizations/{oidA}/audit-logs", token=t3); test("14.viewer cannot view audit 403", s==403)
s, d = req("GET", f"/api/organizations/{oidA}/projects", token=t3); test("15.viewer CAN view projects", s==200)
# Editor role — invite Bob as editor to OrgA
_, inv2 = req("POST", f"/api/organizations/{oidA}/invitations", token=t1, body={"email":"bob@test074154.com","role":"editor"})
# Bob already has different email check — use new user Dave for editor test
_, u4 = req("POST","/api/auth/register", body={"email":"dave@test074154.com","password":"pw123456","name":"Dave"})
_, inv3 = req("POST", f"/api/organizations/{oidA}/invitations", token=t1, body={"email":"dave@test074154.com","role":"editor"})
s,_ = req("POST", f"/api/invitations/{inv3['token']}/accept", token=u4["token"]); test("16.editor invitation accept", s==200)
s,_ = req("POST", f"/api/organizations/{oidA}/projects", token=u4["token"], body={"title":"Editor project"}); test("17.editor CAN create", s==200)
s,_ = req("DELETE", f"/api/projects/{pidA}", token=u4["token"], headers={"X-Org-Id": str(oidA)}); test("18.editor CANNOT delete 403", s==403)
# Admin limited
_, u5 = req("POST","/api/auth/register", body={"email":"erin@test074154.com","password":"pw123456","name":"Erin"})
_, inv4 = req("POST", f"/api/organizations/{oidA}/invitations", token=t1, body={"email":"erin@test074154.com","role":"admin"})
s,_ = req("POST", f"/api/invitations/{inv4['token']}/accept", token=u5["token"]); test("19.admin invitation accept", s==200)
s,_ = req("POST", f"/api/organizations/{oidA}/invitations", token=u5["token"], body={"email":"x@test074154.com","role":"admin"}); test("20.admin cannot invite admin 403", s==403)
s,_ = req("POST", f"/api/organizations/{oidA}/invitations", token=u5["token"], body={"email":"x@test074154.com","role":"viewer"}); test("21.admin CAN invite viewer", s==200)
s,_ = req("GET", f"/api/organizations/{oidA}/audit-logs", token=u5["token"]); test("22.admin CAN view audit", s==200)
# Invitation attacks
s,_ = req("POST", "/api/invitations/bad-token-123/accept", token=t3); test("23.invalid invitation 404", s==404)
s,_ = req("POST", f"/api/invitations/{inv['token']}/accept", token=t3); test("24.double accept blocked", s in (400,403))
# Cross-org with different roles: Dave is editor in A, outsider in B
s,_ = req("GET", f"/api/organizations/{oidB}/projects", token=u4["token"]); test("25.same user, different org blocked", s==403)
# Owner can delete
s,_ = req("DELETE", f"/api/projects/{pidA}", token=t1, headers={"X-Org-Id": str(oidA)}); test("26.owner CAN delete", s==200)
# Audit exists
s, d = req("GET", f"/api/organizations/{oidA}/audit-logs", token=t1); test("27.audit logs exist", s==200 and len(d)>0)
# Role escalation: viewer tries to change role via PATCH (no role field, should not work)
s, d = req("PATCH", f"/api/projects/{pidB}", token=t2, body={"title":"Still owner"}, headers={"X-Org-Id": str(oidB)}); test("28.owner PATCH works", s==200)
# Missing org header
s,_ = req("PATCH", f"/api/projects/{pidB}", token=t2, body={"title":"No header"}); test("29.missing X-Org-Id blocked", s in (400,422,403))
# Health
s,_ = req("GET","/api/health"); test("30.health ok", s==200)
print(f"\n{passed} passed, {failed} failed")
