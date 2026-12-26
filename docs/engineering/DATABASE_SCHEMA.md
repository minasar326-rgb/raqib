# DATABASE_SCHEMA — تصميم v2 (PostgreSQL)

> v1 stateless (مفيش DB). ده التصميم المعتمد لما نضيف الحسابات والتاريخ.

```sql
-- Tenancy
CREATE TABLE organizations (id uuid PRIMARY KEY, name text, plan text, created_at timestamptz);
CREATE TABLE users (id uuid PRIMARY KEY, email text UNIQUE, password_hash text, mfa_enabled bool);
CREATE TABLE organization_members (organization_id uuid REFERENCES organizations, user_id uuid REFERENCES users,
                                   role text CHECK (role IN ('owner','admin','analyst','developer','viewer')),
                                   PRIMARY KEY (organization_id, user_id));

-- Assets & authorization
CREATE TABLE assets (id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organizations,
                     asset_type text, value text, criticality text, exposure text, created_at timestamptz);
CREATE TABLE asset_verifications (id uuid PRIMARY KEY, asset_id uuid REFERENCES assets, method text,
                                  verified_at timestamptz, expires_at timestamptz);

-- Scans & findings
CREATE TABLE scans (id uuid PRIMARY KEY, organization_id uuid NOT NULL, asset_id uuid REFERENCES assets,
                    status text, scan_type text, engine_version text, rule_version text,
                    started_at timestamptz, finished_at timestamptz);
CREATE TABLE findings (id uuid PRIMARY KEY, scan_id uuid REFERENCES scans, asset_id uuid REFERENCES assets,
                       check_id text, title text, severity text, confidence text, status text,
                       risk_score numeric, risk_factors jsonb, cve text, cvss numeric, epss numeric, in_kev bool);
CREATE TABLE evidence (id uuid PRIMARY KEY, finding_id uuid REFERENCES findings, request text,
                       response_excerpt text, content_hash text, detected_at timestamptz, storage_key text);
CREATE TABLE remediations (id uuid PRIMARY KEY, finding_id uuid REFERENCES findings, recommendation text,
                           status text, verified_at timestamptz, owner_id uuid);

-- Intelligence
CREATE TABLE vulnerabilities (cve_id text PRIMARY KEY, cvss numeric, cvss_version text, epss numeric,
                              epss_updated_at timestamptz, kev bool, summary text, updated_at timestamptz);
CREATE TABLE exceptions (id uuid PRIMARY KEY, finding_id uuid REFERENCES findings, reason text,
                         owner_id uuid, expires_at timestamptz);
CREATE TABLE audit_logs (id bigserial PRIMARY KEY, organization_id uuid, actor_id uuid, action text,
                         meta jsonb, at timestamptz DEFAULT now());
```

## قواعد إلزامية
- كل جدول تابع لعميل فيه `organization_id` أو يرتبط بسجل يملكه.
- PostgreSQL RLS مفعّل على كل الجداول متعددة المستأجرين.
- `organization_id` القادم من المستخدم مش دليل صلاحية — بيتحدد من الجلسة.
- مفاتيح التكامل في secret manager، مش أعمدة نصية.
- `audit_logs` append-only (revoke UPDATE/DELETE من دور التطبيق).
- استثناءات (`exceptions`) بتاريخ انتهاء إجباري عشان المشاكل ما تتدفنش.
