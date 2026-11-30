# Multi-Tenant Isolation + Authorization

A user from one org must not read or modify another org's data, even if they manipulate request params or bypass frontend.

## Threat Model

- Attacker changes org_id -> blocked by membership check (never trust browser org_id)
- Attacker guesses another org's project ID (IDOR) -> blocked by org_id check + RLS
- Viewer tries edit/delete -> 403 by RBAC
- Viewer tries role escalation -> no role field in API, role from DB only
- Revoked member -> revoked=FALSE check
- Background job without tenant context -> set_config per transaction
- Connection reused across tenants -> set_config LOCAL per transaction
- Invitation for different email -> email match + expiry + single-use

## Authorization Matrix

- View projects: Owner/Admin/Editor/Viewer = Yes
- Create projects: Owner/Admin/Editor = Yes, Viewer = No
- Edit projects: Owner/Admin/Editor = Yes, Viewer = No
- Delete projects: Owner/Admin = Yes, Editor/Viewer = No
- Manage members: Owner = Yes, Admin = Limited (cannot invite another admin)
- View audit logs: Owner/Admin = Yes, Editor/Viewer = No

## Architecture

- JWT auth
- Membership check on every org endpoint
- Tenant context: SELECT set_config('app.org_id', org_id, TRUE) per transaction
- RLS policies using current_setting('app.org_id')
- Defense in depth: explicit AND org_id=%s in PATCH/DELETE (table owner bypasses RLS)
- Audit log on org.create, project.create/update/delete, invitation.accept

## API

- POST /api/auth/register, POST /api/auth/login
- GET /api/organizations, POST /api/organizations
- GET /api/organizations/{id}/projects, POST /api/organizations/{id}/projects
- PATCH /api/projects/{id} (Header X-Org-Id), DELETE /api/projects/{id}
- POST /api/organizations/{id}/invitations, POST /api/invitations/{token}/accept
- GET /api/organizations/{id}/audit-logs

## Tests

30 security tests -> 30 passed, 0 failed
Run: python test_security.py

## Quick Start

docker compose up -d
Get-Content .\db\schema.sql -Raw | docker exec -i tenant-postgres psql -U tenantuser -d tenantdb
cd server; python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt; uvicorn main:app --reload --port 3004

## Author

Adijah - https://github.com/Adijah6838