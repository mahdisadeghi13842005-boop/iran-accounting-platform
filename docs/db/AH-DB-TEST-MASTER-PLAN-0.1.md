# سند مرجع آزمون پایگاه داده (`AH-DB-TEST-MASTER-PLAN-0.1`)

- **نسخه سند:** `0.1`
- **وضعیت سند:** `DRAFT — ACTIVE EXECUTION PLAN` *(هیچ سندی به‌صورت دستی `LOCKED` یا `READY FOR LOCK` اعلام نشده است.)*
- **مخزن هدف:** `https://github.com/mahdisadeghi13842005-boop/iran-accounting-platform.git`
- **مبنای قفل‌شده و مراجع:**
  - `db/local_core/migrations/V0001..V0010` و `db/cloud_edge/migrations/E0001..E0004` (تغییرناپذیر؛ `git diff` باید کاملاً خالی بماند)
  - `docs/db/AH-DB-MAP-0.4.3-section-6.md` (موجود در مخزن — جایگزین دقیق فایل untracked قبلی `AH-DB-MAP-0.4.3-section-6-r1.3.md` با Hash یکسان)
  - اسناد بالادستی ارجاع‌شده در مأموریت (`AH-ARCH-LDM-SPEC-0.4`، بخش‌های ۱ تا ۵ `AH-DB-MAP-0.4.3`، `AH-DB-DRIFT-REGISTER-0.1`، `AH-DB-SECURITY-DECISIONS-0.1`، `AH-DB-MIGRATION-REMEDIATION-PLAN-0.1`) — *نکته شفافیت: فایل‌های `AH-DB-DRIFT-REGISTER-0.1.md`، `AH-DB-SECURITY-DECISIONS-0.1.md` و `AH-DB-MIGRATION-REMEDIATION-PLAN-0.1.md` هنوز توسط مالک سند در `docs/db/` قرار داده نشده‌اند.*
- **قرارداد محیط آزمون:** `PostgreSQL 17.12` + `.NET 10` (`TreatWarningsAsErrors=true`) + `pgBackRest 2.60.2` روی GitHub Actions CI.
- **قانون مطلق تغییرناپذیری SQL:** صفر دستور کنترل تراکنش سطح بالا (`BEGIN` / `COMMIT` / `ROLLBACK` / `START TRANSACTION`) در فایل‌های `.sql`.
- **وضعیت مستقل گیت‌های بخش ۴ (`EG-S4-01..03`):**
  - `EG-S4-01`: `OPEN` (مستقل از هم‌ترازی مستنداتی)
  - `EG-S4-02`: `OPEN` (مستقل از هم‌ترازی مستنداتی)
  - `EG-S4-03`: `OPEN / EXIT-GATE-8` (`GRANT UPDATE (id)` + Policy `p_srctx_acc_for_share` با `WITH CHECK (false)` روی `core.accounts` برای قفل سطری `FOR SHARE` تحت `FORCE RLS`)

---

## دسته A — آزمون‌های قبلاً انجام‌شده (Baseline / Prior Verified Evidence)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `BASE-WP41-BUILD` | مشترک / Solution | دقیقاً ۱۴ پروژه `.csproj` در `AccountantHub.slnx` + `global.json` قفل‌شده | `dotnet build --configuration Release` با `TreatWarningsAsErrors=true` و `0 Warning / 0 Error` | Catalog | `PASS` (Run `51550623323` و `51673496733`) |
| `BASE-WP41-ARCH` | مشترک / Solution | نگهبان‌های `ARCH-01..11` | `27/27 Passed` + `3/3` آزمون منفی واقعی در `guard-self-verification-gate` | Catalog | `PASS` (Run `51550623323` و `51673496733`) |
| `BASE-EDGE-PITR-B04` | `cloud_edge_db` | `PostgreSQL 17.12` + `pgBackRest 2.60.2` + `edge_backup_db` | `stanza-create`/`check`/`full backup` موفق، `14/14` خطای `42501`، بازیابی ایزوله ۱۴ جدول و ۱۳ `FORCE RLS`، `Pre-PITR=1` و `Post-PITR=0` | PITR | `PASS / SANDBOX-VERIFIED` (Run `51673496733` — منحصراً برای `cloud_edge_db`؛ غیرقابل تعمیم به `local_core_db`) |
| `BASE-CANON-EMAIL-V2` | `cloud_edge_db` / `.NET 10` | سیاست `AH-CANON-EMAIL-V2` (`ASCII-only lowercase + C collation + NFC + 17-plane rejection`) | `136/136 Passed` برابری بایت‌به‌بایت بین `.NET 10` و `PG 17.12` | Catalog | `PASS` (Run `51673496733`) |
| `BASE-SQL-STATIC-EXTRACT` | مشترک | بررسی فقط-خواندنی `V0001..V0010` و `E0001..E0004` | استخراج ساختار واقعی، جدول‌ها، Policyها، Triggerها و Grantها (غیر از CI) | Catalog | `COMPLETE` (غیر از CI) |

---

## دسته B — آزمون‌های آماده پیاده‌سازی و اجرا در این چرخه (موج‌های ۱ تا ۷)

### موج ۱ — Runner و Migration Safety

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `MIG-SAFE-01` | مشترک | `SqlFirstMigrationRunner.cs` فعال روی هر دو DB | بررسی مستقل `session_user` و `current_user` پیش از تک‌تک فایل‌ها (`schema_migrator` / `edge_schema_migrator`) | ACL | `PLANNED` |
| `MIG-SAFE-02` | مشترک | تلاش اتصال واقعی با `postgres` یا اجرای `SET ROLE` به Migrator | توقف فوری Runner پیش از اجرای هر DDL (عدم ثبت ردیف در تاریخچه و عدم تغییر schema) | ACL | `PLANNED` |
| `MIG-SAFE-03` | مشترک | شبیه‌سازی خطای مرحله Hardening پس از Migration | توقف قطعی Pipeline / پرتاب استثنا و عدم علامت‌گذاری موفقیت | Catalog | `PLANNED` |

### موج ۲ — ممیزی جامع کاتالوگ، ACL، نقش‌ها، `search_path` و مالکیت اشیا

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `CAT-TBL-RLS-104` | مشترک | اعمال `V0011` و `E0005` | ۱۰۴ جدول فیزیکی (`90 LocalCore + 14 Edge`) و دقیقاً ۱۰۲ جدول با `relrowsecurity = true AND relforcerowsecurity = true` (استثنا صرفاً ۲ جدول تاریخچه Migration) | Catalog / RLS | `PLANNED` |
| `CAT-ROLES-14` | مشترک | اجرای Bootstrap و Hardening | ۱۴ نقش پروژه (`8 LocalCore + 6 Edge`)، تطابق دقیق `rolcanlogin`، `rolsuper = false`، `rolbypassrls = false`، `rolreplication = false` برای ۷+۵ نقش غیرBackup و `true` صرفاً برای `backup_db`/`edge_backup_db`، و صفر عضویت دوطرفه (`roleid` و `member`) در `pg_auth_members` برای نقش‌های Definer | Catalog / ACL | `PLANNED` |
| `CAT-POL-NO-ALL` | مشترک | اعمال `V0011` و `E0005` | صفر Policy با `polcmd = '*'` (`cmd = 'ALL'`) خارج از `p_migration_maintenance` | RLS / Catalog | `PLANNED` |
| `CAT-POL-TRUE-AUDIT` | مشترک | اعمال `V0011` و `E0005` | تشخیص ساختاری نرمال‌شده `USING (true)` / `WITH CHECK (true)` با Allowlist صریح ممیزی‌شده (Schema، جدول، Policy، نقش، Command، علت استثنا، مالک تصمیم) | RLS / Catalog | `PLANNED` |
| `RLS-CAT-03a..e` | مشترک | اعمال `03_post_v0011_hardening.sql` و `03_edge_post_e0005_hardening.sql` | ممیزی ۵محوری `PUBLIC` (`pg_default_acl`، `acldefault`، مالکیت، `has_function_privilege`، `has_sequence_privilege`) ← صفر مجوز مؤثر `PUBLIC` + تفکیک صریح `sslinfo` از `pgcrypto` در `extensions` | ACL / Catalog | `PLANNED` |
| `CAT-SECDEF-SP` | مشترک | اعمال Hardening هر دو DB | استخراج واقعی `proconfig` همه توابع `SECURITY DEFINER`: شروع با `pg_catalog`، ثابت و صریح، بدون Schema قابل‌نوشتن توسط Runtime، `pg_temp` در انتها (جلوگیری از Shadowing) + آزمون Runtime | Catalog / ACL | `PLANNED` |
| `OWN-LOCAL-01` / `OWN-EDGE-01` | مشترک | اعمال Hardening هر دو DB | جداول/اسکیماها متعلق به Migrator، توابع `SECURITY DEFINER` متعلق به Definer متناظر، صفر مالکیت ناخواسته `postgres` یا نقش‌های LOGIN روی جداول، اسکیماها، Sequenceها، Viewها و توابع | Catalog / ACL | `PLANNED` |

### موج ۳ — اصلاح افزایشی و آزمون‌های امنیتی LocalCore (`V0011` + `03_post_v0011_hardening.sql`)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `SQL-DRIFT-02C` | `local_core_db` | `V0011` اعمال‌شده | ارسال `SYSTEM_JOB` با MAC نامعتبر روی Workspace معلق ← شکست یکسان احراز هویت پیش از دسترسی به `core.workspaces`/`core.companies` (بدون Pre-HMAC Oracle) و صفر درج Nonce | ACL / Trigger | `PLANNED` |
| `SQL-DRIFT-03A2/03B1/03B2` | `local_core_db` | `V0011` اعمال‌شده | رد صدور زمینه `EXTERNAL_AUDIT`؛ رد نوشتن در تمامی ۹ Gateway فعلی P0.5 برای `is_auditor = TRUE` یا `NULL` (Fail-Closed)؛ رد دستکاری هر GUC هویتی/مجوزی پس از مهر (`clock_timestamp()` و `secure_bytea_equals`) | RLS / ACL | `PLANNED` |
| `SQL-DRIFT-05A` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | مهر HMAC مستقل و دامنه‌بندی‌شده `SYNC_AGENT`، انقضای TTL، احراز مبدأ Sync، اثبات تداوم قفل اشتراکی `4301` پس از صدور زمینه تا `COMMIT`، سلب `EXECUTE` روی `current_virtualxid()` از `sync_agent_db` و بررسی ACL برای `workspace_lock_key()` | ACL / RLS | `PLANNED` |
| `SQL-DRIFT-05B` (و `01E`) | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | سلب `INSERT` مستقیم `sync_agent_db` روی Outbox؛ Allowlist ستونی روی `UPDATE` در Outbox/Inbox؛ خطای `42501` ACL روی ستون‌های محافظت‌شده (`payload_json`/`primary_epoch`/`origin_node_id`/`source_event_id`/`node_id`) جدا از منع RLS بازگشت `DISPATCHED`/`APPLIED` | ACL / RLS | `PLANNED` |
| `SQL-DRIFT-04D1` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | سلب مطلق `DELETE` در ACL و حذف کلیه Policyهای مؤثر `DELETE` روی دقیقاً ۴۰ جدول یکتای ثبت‌شده ← `40/40` خطای `42501` برای `app_runtime` *(جدا از ۹ جدول `04D2`)* | ACL / RLS | `PLANNED` |
| `SQL-DRIFT-04B` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | سلب `DELETE` روی `core.workspace_memberships`؛ تفکیک `INSERT` (چک ACL سپس `WITH CHECK` ← `42501`) از `UPDATE` حسابرس (فیلتر `USING` ← `0 rows` و نقض `WITH CHECK` ← `42501`) | ACL / RLS | `PLANNED` |
| `SQL-DRIFT-04C` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | اثبات Function-Only روی `core.user_sessions` (`42501` روی `SELECT`/`INSERT`/`UPDATE`/`DELETE` مستقیم `app_runtime`) | ACL | `PLANNED` |
| `SQL-DRIFT-04E1` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | آزمون منفی Cross-Workspace روی `core.role_permissions` (`0 rows`) و گیت مجوز `pii.view_raw` روی `core.party_pii_profiles` | RLS / ACL | `PLANNED` |
| `SQL-DRIFT-02D` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | سخت‌سازی ۳ تابع Governance (`register_sync_node`, `promote_primary_node`, `retire_sync_node`): هویت، نشست، MFA، مهر، Fencing نود `RETIRED`، ابطال راز، قفل مرتب `4301`، درج اتمیک P0 + آزمون منفی غیرمجاز؛ انتقال `EXECUTE` به `app_runtime` صرفاً در صورت عبور ۱۰۰٪ آزمون‌ها | ACL / Trigger | `PLANNED` |
| `SQL-DRIFT-07A` | `local_core_db` | `V0011` + اصلاح Fixture تست‌ها | حذف استثنای `postgres` از `core.guard_source_tx_lock_seal()`، اثبات SQLSTATE واقعی مسیر منفی/مثبت (`4303` شناسه قفل است نه SQLSTATE) + اسکن استاتیک نبود استثنای `postgres` در توابع/تریگرهای جدید | Trigger / Catalog | `PLANNED` |
| `SQL-DRIFT-07B1` (و `04A`) | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | تغییرناپذیری `core.audit_logs` (#74) و `core.external_audit_anchors` (#76) با ۴ آزمون تفکیک‌شده (ACL، RLS، `TRUNCATE`، مسیر واقعی رسیدن به ردیف در Trigger) — بدون ایجاد مسیر `INSERT` حدسی برای `#74` | ACL / RLS / Trigger | `PLANNED` |
| `SQL-DRIFT-07B2` | `local_core_db` | `V0011` + `03_post_v0011_hardening.sql` | منع مطلق `UPDATE`/`TRUNCATE` روی `core.resource_access_logs` (#75) + مسیر واحد `DELETE` Definer پس از انقضای `retention_years` با آزمون مجزای Trigger (مسیر واقعی رسیدن به ردیف، جدا از `0 rows` ناشی از RLS) | ACL / RLS / Trigger | `PLANNED` |
| `SQL-DRIFT-06C1` | `local_core_db` | پس از `05A` | حذف دقیق ۴ Grant از نوع `USAGE` در ۳ نقش (`sync_governance_definer` روی `core`؛ `app_security_definer` روی `sync_ops` و `backup_ops`؛ `sync_agent_db` روی `app_security`) | ACL / Catalog | `PLANNED` |

### موج ۴ و ۵ — اصلاح افزایشی، Fencing و هم‌زمانی Cloud Edge (`E0005` + `03_edge_post_e0005_hardening.sql`)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `EDGE-DRIFT-01A..E` | `cloud_edge_db` | `E0005` + `03_edge_post_e0005_hardening.sql` | خطای `42501` روی دسترسی مستقیم `edge_portal_runtime` به E1، E3، E4، E5؛ سلب `UPDATE`/`DELETE` از E7؛ سلب `USAGE ON SCHEMA edge_identity` از `edge_portal_runtime` پس از اثبات عدم وابستگی | ACL / RLS | `PLANNED` |
| `EDGE-DRIFT-02A` | `cloud_edge_db` | `E0005` + `03_edge_post_e0005_hardening.sql` | صفر Grant و صفر Policy برای `edge_sync_definer` روی E2 (`42501`)؛ مسیر جایگزین محدود Sync در `edge_security_definer` | ACL / RLS | `PLANNED` |
| `EDGE-DRIFT-02B` | `cloud_edge_db` | `E0005` | آزمون منفی IDOR بین User A و User B در `portal_update_user_credential` ← `42501` و اثبات صفر تغییر رکورد/نشست User B | ACL / RLS | `PLANNED` |
| `EDGE-DRIFT-03C` | `cloud_edge_db` | `E0005` | ماتریس صریح `session_user` (بدون پیشوند `pg_catalog.`) برای Policyهای E2، E3 و E4 + آزمون Runtime مثبت/منفی ترکیب `PERMISSIVE OR` + قید یک‌طرفه ابطال و تریگر E3 | RLS / Trigger | `PLANNED` |
| `EDGE-DRIFT-03D1` | `cloud_edge_db` | `E0005` + `03_edge_post_e0005_hardening.sql` | جایگزینی GUC خام `AUTH_ATTEMPT` با مهر HMAC و پاک‌سازی در `EXCEPTION`؛ سلب `current_virtualxid()` از دو نقش LOGIN؛ آزمون منفی جعل GUC خام | ACL / RLS | `PLANNED` |
| `EDGE-DRIFT-04C` | `cloud_edge_db` | `E0005` | اعتبارسنجی زنده E1..E5 و `E1 ∩ E4` و مالکیت توکن متصل به E3 پیش از صدور مهر پورتال (`company_id`، `actor_scope`، `SUSPENDED` جدا از `LOCKED`، نشست منقضی/ابطال‌شده، توکن کاربر دیگر) | RLS / ACL | `PLANNED` |
| `EDGE-DRIFT-04B` (Fencing) | `cloud_edge_db` | `E0005` | کنترل زنده `active_primary_node_id`، وضعیت `ACTIVE` نود، `Workspace ACTIVE` و مهار Race Condition هنگام Promotion در درگاه‌ها و Policyهای E6/E7/E8 + تریگر `BEFORE UPDATE` روی E8؛ اجرای ۶ سناریوی منفی با اثبات صفر تغییر داده *(تصمیم HMAC/Nonce `_internal_edge_node_secrets` باز می‌ماند)* | RLS / Trigger | `PLANNED` |
| `EDGE-DRIFT-06A` (E4) | `cloud_edge_db` | `E0005` | `CHECK` آرایه `allowed_fiscal_year_ids` (مجازبودن آرایه خالی، یک‌بعدی غیرخالی، بدون `NULL`)، هم‌خوانی `is_active`/`revoked_at`، منع UUID تکراری و تغییر ۴ ستون هویتی در Trigger؛ ۸ سناریو + موفقیت `cascade_revoke_active_sessions()` | Trigger / Catalog | `PLANNED` |
| `EDGE-DRIFT-06B` (E6 — گزینه ۱) | `cloud_edge_db` | `E0005` | افزودن `is_active` و `superseded_at`، جایگزینی `uq_e6_source_report_run` با Partial Unique Index روی `WHERE is_active = true`، تغییرناپذیری کل ستون‌های محتوایی/هویتی، الگوی اتمیک `قفل و Fencing -> Supersede-Old -> Insert-New -> Commit`؛ ۱۰ سناریو شامل ۴ آزمون صریح (Supersede مجاز، مستقیم از Runtime رد، فعال‌سازی مجدد رد، هم‌زمانی دوتراکنشی) | Trigger / Catalog / RLS | `PLANNED` |

### موج ۶ — Hardening Idempotency و Regression

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `HARDEN-IDEM-01` | مشترک | اجرای اول `03_post_v0011_hardening.sql` و `03_edge_post_e0005_hardening.sql` | اجرای مرتبه دوم (Re-run) موفق و خروجی کاتالوگی `RLS-CAT-03` و ACLها بین اجرای اول و دوم ۱۰۰٪ یکسان | ACL / Catalog | `PLANNED` |
| `REGR-FULL-SUITE` | مشترک | اتمام موج‌های ۱ تا ۵ | ۲۷/۲۷ نگهبان معماری، ۷۰ آزمون قبلی LocalCore، تست‌های بخش ۵، ۱۳۶/۱۳۶ Canonical Email و تمام تست‌های جدید سبز | Catalog / ACL / RLS / Trigger | `PLANNED` |

### موج ۷ — PITR مستقل LocalCore (`SQL-DRIFT-06E2`)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `SQL-DRIFT-06E2` | `local_core_db` | Job مستقل CI با `PG 17.12` + `pgBackRest 2.60.2` پس از `V0011` و `03_post_v0011_hardening.sql` *(بدون هیچ GRANT دستی در Sandbox)* | اثبات `90/90` خطای `42501` برای `backup_db`؛ اجرای واقعی `stanza-create`، `check`، Full Base Backup، Pre-PITR data، Restore Point، Post-PITR Canary، `pg_switch_wal()`، بازیابی ایزوله، ۱۰۰٪ حضور Pre-PITR، `0` ردیف Canary، سلامت ۹۰ جدول و `89` `FORCE RLS` و ثبت `rto_seconds` همراه با ۳ دسترسی رسمی `backup_db` (`pg_read_all_settings`, `pg_current_wal_lsn()`, `pg_control_checkpoint()`) | PITR / ACL | `IN PROGRESS (RE-VERIFICATION)` |

---

## دسته C — آزمون‌های مسدود / وابسته به گیت (GATED)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `EDGE-DRIFT-04D` | `cloud_edge_db` | اثبات کامل `EDGE-DRIFT-04B` شامل تصمیم مصوب ADR درباره `_internal_edge_node_secrets` (HMAC/Nonce) | فعال‌سازی و آزمون کامل ۱۱ سناریوی E7/E8 با تفکیک RLS (`0 rows`) از Trigger (`42501`) | ACL / RLS / Trigger | `GATED / BLOCKED ON 04B` *(ADR فعال‌سازی `_internal_edge_node_secrets` در مخزن وجود ندارد)* |
| `EDGE-DRIFT-06C` | `cloud_edge_db` | اثبات کامل `EDGE-DRIFT-04B` شامل تصمیم مصوب ADR درباره `_internal_edge_node_secrets` (HMAC/Nonce) | قید `ck_e8_delivery_shape` + `purge_after >= confirmed_at` و واگذاری عملیاتی `mark_audit_outbox_purge_eligible` / `GRANT DELETE` | Trigger / ACL / RLS | `GATED / BLOCKED ON 04B` *(ADR فعال‌سازی `_internal_edge_node_secrets` در مخزن وجود ندارد)* |

---

## دسته D — آزمون‌های متوقف روی تصمیم طراحی (`BLOCKED / DESIGN PENDING`)

> هیچ‌یک از موارد زیر در این چرخه وارد SQL یا تست اجرایی نشده‌اند و صرفاً منتظر تصمیم طراحی مصوب هستند.

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `SQL-DRIFT-01C/02B` & `01D` | `local_core_db` | تصویب سیاست Retention و Purge جداول Nonce | اجرای Purge محدودشده پس از انقضای TTL بدون امکان حذف Nonce معتبر | ACL / Trigger | `BLOCKED / DESIGN PENDING` |
| `EDGE-DRIFT-03A2/03B3` | `cloud_edge_db` | تصویب سیاست Retention و Purge جداول Nonce پورتال | اجرای Purge محدودشده روی `_internal_edge_used_nonces` | ACL / Trigger | `BLOCKED / DESIGN PENDING` |
| `DEC-LOCAL-TXCTX-01` | `local_core_db` | تصویب بازنگری امضای `app_security.set_tx_context` | اعتبارسنجی امضای مصوب جدید بدون شکست مصرف‌کنندگان | ACL / RLS | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-04D2` | `local_core_db` | تصویب فهرست دقیق و سیاست `DELETE` روی ۹ جدول عملیاتی سبک | عدم ایجاد Allowlist عمومی `DELETE`؛ فهرست دقیق و قطعی مطابق `AH-DB-DRIFT-REGISTER-0.1`: `core.engagement_projects`, `core.practice_tasks`, `core.task_comments`, `core.statutory_deadlines`, `core.document_folders`, `core.documents`, `core.document_links`, `core.staging_items`, `core.voucher_template_lines` | ACL / RLS | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-04E2` | `local_core_db` | تصویب مسیر رسمی `INSERT` در `core.audit_logs` (#74) | ثبت ممیزی‌شده بدون ایجاد مسیر حدسی یا Grant مستقیم نامحدود | ACL / Trigger | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-01F` / `04E3` | `local_core_db` | تصویب ماتریس نقش‌ها و عملیات `backup_ops` | تفکیک حداقلی ACL/RLS برای `backup_policies`, `backup_jobs`, `backup_chain_manifests`, `backup_restore_tests` | ACL / RLS | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-05C` | `local_core_db` | تصویب ستون‌ها و مسیر Heartbeat در `sync_ops.sync_nodes` | عدم اعطای `UPDATE` عمومی به `sync_agent_db` | ACL / Trigger | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-05D` | `local_core_db` | تصویب فازبندی `ingest_*` در لایه Sync | تعریف و آزمون توابع مصوب در فاز بعدی | ACL / Trigger | `BLOCKED / DESIGN PENDING` |
| `SQL-DRIFT-06E1` | `local_core_db` | تصویب طراحی برای ۵ جدول پیاده‌نشده P0.5 (`fx_revaluation_runs`, `fx_revaluation_lines`, `tax_transactions`, `moadian_invoices`, `bank_reconciliations`) | پیاده‌سازی و آزمون Gatewayهای مصوب با `verified_is_auditor() IS FALSE` و `verify_source_tx_lock_seal()` | ACL / RLS / Trigger | `BLOCKED / DESIGN PENDING` |
| `EDGE-DRIFT-04B-HMAC-ADR` | `cloud_edge_db` | ثبت ADR رسمی فعال‌سازی `_internal_edge_node_secrets` و پروتکل HMAC/Nonce | تصمیم‌گیری قطعی پیش از گشودن گیت `EDGE-DRIFT-04D` و `EDGE-DRIFT-06C` | ACL / RLS | `BLOCKED / DESIGN PENDING` |

---

## دسته E — موارد خارج از SQL نیازمند شواهد عملیاتی (`PENDING EVIDENCE`)

| شناسه | پایگاه داده | پیش‌شرط | معیار قبولی دقیق | لایه آزمون | وضعیت فعلی |
| --- | --- | --- | --- | --- | --- |
| `SQL-DRIFT-06C2` (`DOC-GAP-MIGRATOR-ACCESS`) | `local_core_db` | استقرار در محیط هدف | ارائه شواهد واقعی `pg_hba.conf`، جداسازی Secret، جداسازی شبکه و چرخه پنجره موقت ورود `schema_migrator` (JIT `LOGIN` -> `NOLOGIN`) | Catalog / Operational | `PENDING EVIDENCE` |
| `EDGE-DRIFT-05C2` | `cloud_edge_db` | استقرار در محیط هدف | ارائه شواهد واقعی `pg_hba.conf`، جداسازی Secret، جداسازی شبکه و چرخه پنجره موقت ورود `edge_schema_migrator` (JIT `LOGIN` -> `NOLOGIN`) | Catalog / Operational | `PENDING EVIDENCE` |
