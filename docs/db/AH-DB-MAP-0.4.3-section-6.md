# سند `AH-DB-MAP-0.4.3` — بخش ۶: مالکیت اشیا، کنترل دسترسی (ACL)، ماتریس اسکیما، Gatewayها و شواهد پشتیبان‌گیری

- **نسخه بخش ۶:** `R1.3`
- **وضعیت رسمی:** **`DOCUMENTATION ALIGNED — IMPLEMENTATION OPEN`**
  > این سند صرفاً هم‌ترازی مستنداتی بخش ۶ برای یافته‌های `SQL-DRIFT-06` است. وضعیت این بخش **`LOCKED` نیست** و **`CI-VERIFIED` نیست**.
- **محدوده این ویرایش:** منحصراً بخش ۶ (`SQL-DRIFT-06A` تا `SQL-DRIFT-06E2`)؛ بخش‌های ۱ تا ۵ سند `AH-DB-MAP-0.4.3` بازگشایی یا ویرایش نشده‌اند.
- **محدودیت تغییر کد/SQL:** هیچ فایلی در مسیر `db/` (شامل `V0001..V0010`، `E0001..E0004`، bootstrap و hardening) تغییر داده نشده و هیچ Migration جدیدی (`V0011` یا `E0005`) ساخته نشده است.
- **مبنای استخراج واقعیت‌های SQL:** بررسی مستقیم و فقط-خواندنی فایل‌های فعلی مخزن:
  - `db/local_core/bootstrap/00_roles_and_schemas.sql`
  - `db/local_core/bootstrap/02_post_migration_hardening.sql`
  - `db/local_core/migrations/V0001__extensions_and_internal_tables.sql` تا `V0010__security_functions_rls_policies_and_triggers.sql`
  - `db/cloud_edge/bootstrap/00_edge_roles_and_schemas.sql` و `02_edge_post_migration_hardening.sql`
  - `.github/workflows/ci-main.yml` و `tests/AccountantHub.Tests.Integration/Security/*`

> **قرارداد تفکیک سه‌گانه:** در هر یک از ۶ بند زیر، سه لایه به‌صراحت از یکدیگر تفکیک شده‌اند:
> 1. **واقعیت استخراج‌شده از SQL** (آنچه همین اکنون در فایل‌های SQL و تست/CI مخزن وجود دارد)
> 2. **تصمیم معماری تأییدشده** (قرارداد هدف مصوب که باید در Runner، Pipeline، Migrationهای افزایشی یا بازبینی طراحی اعمال شود)
> 3. **وضعیت باز CI و شواهد عملیاتی** (مواردی که هنوز در CI اثبات نشده یا نیازمند شواهد عملیاتی/تصمیم طراحی است)

---

## ۶.۱. بند مالکیت اشیا و هویت اجرای Migration (`SQL-DRIFT-06A`)

### ۱) واقعیت استخراج‌شده از SQL
- فایل `db/local_core/bootstrap/00_roles_and_schemas.sql` (خطوط ۲ تا ۳ و ۸۱ تا ۸۶) توسط superuser خوشه (`postgres`) اجرا می‌شود و مالکیت ۵ اسکیمای `meta`، `app_security`، `core`، `sync_ops` و `backup_ops` را به `schema_migrator` منتقل می‌کند (`ALTER SCHEMA ... OWNER TO schema_migrator`).
- در `.github/workflows/ci-main.yml` (خطوط ۴۹۹ تا ۵۲۰)، Bootstrap و Hardening با نقش `postgres` اجرا می‌شوند و Migrationهای `V0001..V0010` با `schema_migrator` و `set_config('app.migration_mode', 'ON', true)` اجرا می‌گردند.
- فایل‌های `V0001..V0010` گارد داخلی برای رد اجرا با نقشی غیر از `schema_migrator` (مانند `postgres`) ندارند. در `V0010`، شرط `session_user = 'schema_migrator'` صرفاً برای بایپس کنترل‌های عملیاتی در چند تریگر استفاده شده و مانع اجرای DDL با `postgres` نمی‌شود.
- فایل `db/local_core/bootstrap/02_post_migration_hardening.sql` (خطوط ۵ تا ۴۲) مالکیت توابع `SECURITY DEFINER` فهرست‌شده را به ۴ نقش Definer بدون امکان ورود (`NOLOGIN`) منتقل می‌کند:
  - `app_security_definer` (شامل ۱۰ تابع در `app_security` و `core.propagate_workspace_membership_deactivation()`)
  - `core_source_tx_definer` (شامل ۹ تابع `core.gateway_*`)
  - `sync_ingress_definer` (شامل ۹ تابع در `sync_ops`)
  - `sync_governance_definer` (شامل ۳ تابع حاکمیتی در `sync_ops`)
- در `tests/AccountantHub.Tests.Integration/Security/SqlFirstMigrationRunner.cs`، بررسی کنترل تراکنش سطح بالا و عدم انحراف SHA-256 وجود دارد، اما الزام هویت `session_user = 'schema_migrator'` داخل Runner و آزمون CI جامع مالکیت اشیا پیاده‌سازی نشده است.
- در مجموعه `StructuralAuditTests.cs` فعلاً آزمون جامعی که مالکیت تمام جداول، اسکیماها، Sequenceها، Viewها، توابع و سایر اشیای پروژه‌ای و نیز مالکیت تمام توابع `SECURITY DEFINER` توسط ۴ نقش Definer مصوب را اثبات کند، موجود نیست.

### ۲) تصمیم معماری تأییدشده
- **Bootstrap** با نقش دارای اختیار لازم خوشه (در محیط فعلی `postgres`) اجرا می‌شود.
- **اجرای کل Migrationها منحصراً با نقش `schema_migrator`** انجام می‌گیرد؛ اجرای Migration با `postgres` یا هر نقش دیگر ممنوع است.
- **اجرای Hardening پس از Migration** در Pipeline اجباری است و نباید به‌عنوان گام اختیاری یا دستی باقی بماند.
- **کنترل مالکیت در سطح کل پروژه** باید همه‌ی رده‌های اشیا را پوشش دهد: جداول (`pg_class` نوع `r`/`p`)، اسکیماها (`pg_namespace`)، Sequenceها (`S`)، Viewها و Materialized Viewها (`v`/`m`)، توابع و رویه‌ها (`pg_proc`) و سایر اشیای پروژه‌ای در ۵ اسکیمای مصوب.
- **اثبات مالکیت ۴ نقش Definer مصوب** (`app_security_definer`، `sync_ingress_definer`، `sync_governance_definer`، `core_source_tx_definer`) روی تمام توابع `SECURITY DEFINER` الزامی است.
- **قفل‌بودن تاریخچه Migrationها:** فایل‌های `V0001..V0010` قفل‌شده‌اند و گارد داخلی هویت اجرا ندارند؛ بنابراین این کنترل باید در **قرارداد Runner** و **Migrationهای افزایشی آتی** (نه با بازنویسی `V0001..V0010`) اعمال شود.

### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** `OPEN` (پیاده‌سازی‌نشده / راستی‌آزمایی‌نشده در CI).
- **موارد باز:**
  - افزودن گارد صریح بررسی `session_user = 'schema_migrator'` (و رد `postgres`/سایر نقش‌ها) به قرارداد Migration Runner.
  - افزودن Gate اجباری CI جهت بررسی مالکیت تمام اشیای پروژه‌ای (اسکیما، جدول، Sequence، View، تابع و سایر اشیا) و تطابق مالکیت تمام توابع `SECURITY DEFINER` با ۴ نقش Definer مصوب.
  - اثبات اجرای اجباری `02_post_migration_hardening.sql` در Pipeline انتشار/استقرار واقعی (نه فقط در Job تست CI).

---

## ۶.۲. تکمیل سیاست ACL و Default Privileges (`SQL-DRIFT-06B`)

### ۱) واقعیت استخراج‌شده از SQL
- در `db/local_core/bootstrap/00_roles_and_schemas.sql` (خطوط ۸۸ و ۹۹ تا ۱۰۴):
  - `REVOKE ALL ON SCHEMA extensions, meta, app_security, core, sync_ops, backup_ops FROM PUBLIC;` وجود دارد.
  - `ALTER DEFAULT PRIVILEGES FOR ROLE schema_migrator` برای `TABLES`، `FUNCTIONS` و `SEQUENCES` صرفاً `FROM PUBLIC` تنظیم شده است (به‌صورت کلی و روی ۵ اسکیمای `meta, app_security, core, sync_ops, backup_ops`).
- در `db/local_core/bootstrap/02_post_migration_hardening.sql`:
  - خطوط ۴۵ تا ۴۸: `REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ... FROM PUBLIC;` صرفاً روی ۴ اسکیمای `app_security`، `core`، `sync_ops` و `backup_ops` اجرا می‌شود و اسکیمای **`meta` در این فهرست نیست** (در بررسی فایل‌های `V0001..V0010` نیز تا این لحظه هیچ تابعی با پیشوند `meta.` تعریف نشده است).
  - خطوط ۱۱۴ تا ۱۱۵: `REVOKE ALL ON ALL TABLES / SEQUENCES IN SCHEMA meta, core, sync_ops, backup_ops FROM PUBLIC, app_runtime, sync_agent_db, backup_db, core_source_tx_definer;` اجرا می‌شود. بنابراین در این `REVOKE` پایه:
    - نقش‌های `app_security_definer`، `sync_ingress_definer` و `sync_governance_definer` (به‌عنوان نقش‌های غیرمالک) حضور ندارند.
    - اسکیمای `app_security` در فهرست `TABLES`/`SEQUENCES` نیامده است (در تست `AUDIT_05` فعلاً به‌عنوان اسکیمای فقط-تابع راستی‌آزمایی می‌شود).
  - خطوط ۲۶۰ تا ۲۶۱: تنها تابع سلب‌شده و بازاعطاشده در `extensions`، تابع `extensions.ssl_client_dn_field(text)` است (`REVOKE ALL ... FROM PUBLIC` و `GRANT EXECUTE ... TO sync_ingress_definer`). سایر توابع `sslinfo` و توابع `pgcrypto` در `02_post_migration_hardening.sql` از `PUBLIC` سلب نشده‌اند.
- مصرف واقعی `extensions` در SQL فعلی LocalCore:
  - **`sslinfo`:** فراخوانی‌های `extensions.ssl_is_used()`، `extensions.ssl_version()` و `extensions.ssl_client_dn_field('commonName')` در `sync_ops.mtls_verified_cn()` (`V0010`، خطوط ۱۵۸۰ تا ۱۵۸۷).
  - **`pgcrypto`:** فراخوانی‌های `extensions.gen_random_bytes(32)` و `extensions.hmac(..., 'sha256')` در توابع `app_security.*` و `sync_ops.*` (`V0010`، خطوط ۲۵۰ تا ۲۵۲، ۴۱۹، ۵۱۳، ۷۳۵، ۷۵۳، ۸۳۳، ۹۴۶، ۱۰۰۵، ۱۰۶۶، ۱۶۷۵، ۱۷۶۴ و ۱۸۰۲).
  - **`btree_gist`:** استفاده از operator classهای `extensions.gist_uuid_ops` و `extensions.gist_text_ops` در قیود `EXCLUDE USING gist` در `V0004`، `V0005` و `V0007`.

### ۲) تصمیم معماری تأییدشده
- `REVOKE ALL` پایه روی ۵ اسکیمای `meta`، `app_security`، `core`، `sync_ops` و `backup_ops` باید **تمام نقش‌های غیرمالک** (نه فقط بخشی از آن‌ها) و نیز **`PUBLIC`** را پوشش دهد.
- توابع اسکیمای `meta` باید بررسی شده و در صورت تعریف یا وجود هر تابع، سلب دسترسی `PUBLIC` به‌صراحت روی آن‌ها اعمال شود.
- پس از `REVOKE` پایه، **صرفاً مجوزهای مصوب** (حداقل دسترسی) مجدداً اعطا (`GRANT`) می‌شوند.
- توابع **`sslinfo`** و **`pgcrypto`** در اسکیمای `extensions` باید **جداگانه مستندسازی و مدیریت ACL** شوند (تفکیک از `btree_gist` و پرهیز از ادعای کلی و نادرست مبنی بر سلب تمام توابع `extensions` از همه نقش‌ها).
- سلب `USAGE ON SCHEMA extensions` از هر نقش منوط به **بررسی وابستگی واقعی** (شامل فراخوانی مستقیم/غیرمستقیم و operator classهای `btree_gist`) و **آزمون عملی روی PostgreSQL 17** است.

### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** `OPEN` (هم‌ترازی Hardening/تست هنوز انجام نشده است).
- **موارد باز:**
  - تکمیل ممیزی `aclexplode` در CI برای پوشش ۵ اسکیمای `meta`, `app_security`, `core`, `sync_ops`, `backup_ops` در برابر `PUBLIC` و تمام نقش‌های غیرمالک (به‌جای فهرست جزئی فعلی).
  - تکمیل فهرست ACL مستقل برای توابع `sslinfo` و `pgcrypto` در `extensions`.
  - اجرای آزمون وابستگی واقعی روی PG 17 پیش از هرگونه سلب `USAGE ON SCHEMA extensions` از نقش‌هایی که ممکن است نیازی به آن نداشته باشند.

---

## ۶.۳. ماتریس USAGE اسکیماها و بند مستقل `schema_migrator` (`SQL-DRIFT-06C1` و `SQL-DRIFT-06C2`)

### الف) ماتریس `USAGE` اسکیماها و ویژگی `NOREPLICATION` (`SQL-DRIFT-06C1`)

#### ۱) واقعیت استخراج‌شده از SQL
در `db/local_core/bootstrap/00_roles_and_schemas.sql` (خطوط ۹۰ تا ۹۶) اعطای `USAGE` فعلی چنین است:

| نقش | `extensions` | `meta` | `app_security` | `core` | `sync_ops` | `backup_ops` | وضعیت فعلی نسبت به هدف |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| `schema_migrator` | `USAGE` | `USAGE, CREATE` | `USAGE, CREATE` | `USAGE, CREATE` | `USAGE, CREATE` | `USAGE, CREATE` | مالک اسکیماها |
| `app_security_definer` | `USAGE` | — | `USAGE` | `USAGE` | **`USAGE` (بلااستفاده)** | **`USAGE` (بلااستفاده)** | انحراف: باید حذف شود |
| `sync_ingress_definer` | `USAGE` | — | `USAGE` | `USAGE` | `USAGE` | — | نیازمند بررسی مستقل وابستگی در مراحل بعد |
| `sync_governance_definer` | `USAGE` | — | `USAGE` | **`USAGE` (بلااستفاده)** | `USAGE` | — | انحراف: `core` باید حذف شود |
| `core_source_tx_definer` | `USAGE` | — | `USAGE` | `USAGE` | — | — | مطابق نیاز فعلی Gatewayها |
| `app_runtime` | `USAGE` | — | `USAGE` | `USAGE` | `USAGE` | `USAGE` | نیازمند `SYSTEM_JOB` روی `sync_ops`/`backup_ops` |
| `sync_agent_db` | `USAGE` | — | **`USAGE` (هدف حذف پس از `05A`)** | — | `USAGE` | — | وابسته به اجرای `SQL-DRIFT-05A` |
| `backup_db` | — | — | — | — | — | — | بدون `USAGE` روی اسکیماهای برنامه |

- نکته `REPLICATION` / `NOREPLICATION` در `00_roles_and_schemas.sql` (خطوط ۳۲ تا ۴۹):
  - برای `backup_db` ویژگی `REPLICATION` صریحاً فعال شده است (`ALTER ROLE backup_db WITH LOGIN REPLICATION NOINHERIT ...`).
  - برای ۷ نقش غیرBackup (`schema_migrator`، `app_security_definer`، `sync_ingress_definer`، `sync_governance_definer`، `core_source_tx_definer`، `app_runtime`، `sync_agent_db`) کلیدواژه صریح `NOREPLICATION` در `CREATE ROLE`/`ALTER ROLE` درج نشده است (تکیه ضمنی بر پیش‌فرض PostgreSQL).
  - در `StructuralAuditTests.cs` (`AUDIT_01`) شرط بررسی فقط `rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole` است و **`rolreplication` کنترل نمی‌شود**.

#### ۲) تصمیم معماری تأییدشده
- حذف `USAGE` بلااستفاده اسکیمای `core` از `sync_governance_definer`.
- حذف `USAGE` بلااستفاده اسکیماهای `sync_ops` و `backup_ops` از `app_security_definer`.
- حذف `USAGE` اسکیمای `app_security` از `sync_agent_db` **منحصراً پس از پیاده‌سازی و تأیید `SQL-DRIFT-05A`** (تا وابستگی توابع `sync_ops` به `app_security` شکسته نشود).
- تصریح **`NOREPLICATION`** برای ۷ نقش غیرBackup (`schema_migrator`، `app_security_definer`، `sync_ingress_definer`، `sync_governance_definer`، `core_source_tx_definer`، `app_runtime`، `sync_agent_db`) همراه با کنترل خودکار CI روی `pg_roles.rolreplication = false`.

#### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** `OPEN`.
- **موارد باز:**
  - اعمال حذف‌های `USAGE` در نسخه بعدی اسکریپت‌های Bootstrap/Hardening (پس از `SQL-DRIFT-05A` برای `sync_agent_db`).
  - افزودن کنترل `rolreplication = false` برای ۷ نقش غیرBackup (و `true` صرفاً برای `backup_db`) به `AUDIT_01` در CI.

---

### ب) بند مستقل `schema_migrator` (`SQL-DRIFT-06C2`)

- **شناسه شکاف مستنداتی/شواهدی:** **`DOC-GAP-MIGRATOR-ACCESS`**
- **وضعیت شکاف:** **`PENDING EVIDENCE — OPEN`**

#### ۱) واقعیت استخراج‌شده از SQL
- در `db/local_core/bootstrap/00_roles_and_schemas.sql` (خط ۴۲)، نقش `schema_migrator` با **`LOGIN`** و گذرواژه تعریف می‌شود (`ALTER ROLE schema_migrator WITH LOGIN PASSWORD :'pw_schema_migrator';`).
- در هیچ‌یک از فایل‌های SQL فعلی (`00_roles_and_schemas.sql`، `02_post_migration_hardening.sql` و `V0001..V0010`) مکانیزمی برای محدودسازی پنجره زمانی ورود `schema_migrator` (مانند `VALID UNTIL`، `NOLOGIN` پس از Migration یا `CONNECTION LIMIT`) پیاده‌سازی و اثبات نشده است.
- در `V0010`، `schema_migrator` دارای سیاست `p_migration_maintenance` روی جداول (مشروط به `app.migration_mode = 'ON'`) و مالکیت اسکیماها و اشیا است؛ بنابراین ورود فعال دائمی آن سطح حمله با ریسک بالا محسوب می‌شود.

#### ۲) تصمیم معماری تأییدشده
- تا زمان ارائه شواهد عملیاتی کامل، دسترسی `schema_migrator` نباید «محدودشده و اثبات‌شده» تلقی شود.
- باید **شواهد عملیاتی مستقل** برای موارد زیر ارائه و در این سند ثبت گردد:
  1. **جداسازی Secret:** نگهداری اعتبارنامه `schema_migrator` مجزا از سرویس‌های `app_runtime`، `sync_agent_db` و `backup_db` (بدون حضور در تنظیمات Runtime).
  2. **جداسازی شبکه:** محدودبودن مسیر اتصال به میزبان/زون مجاز اجرای Migration.
  3. **سیاست `pg_hba.conf`:** محدودکردن صریح ورود `schema_migrator` به مبدأ/روش احراز هویت مصوب (عدم دسترسی عمومی یا شبکه کلاینت/سرویس‌های عادی).
  4. **فعال‌سازی موقت (JIT / پنجره ورود):** رویه اجرایی بازکردن موقت `LOGIN` در پنجره Migration و بازگرداندن به `NOLOGIN` (یا کنترل هم‌ارز تأییدشده) پس از اتمام اجرا.

#### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** **`DOC-GAP-MIGRATOR-ACCESS` — `PENDING EVIDENCE — OPEN`**.
- **شواهد مورد نیاز برای بستن شکاف:** فایل/پیکربندی واقعی `pg_hba.conf` محیط هدف، سند/شاهد جداسازی Secret، قاعده جداسازی شبکه و گزارش اجرای واقعی چرخه فعال‌سازی موقت `schema_migrator`.

---

## ۶.۴. اصلاح توضیح مجوز `core.accounts` (`SQL-DRIFT-06D`)

### ۱) واقعیت استخراج‌شده از SQL
- در `db/local_core/bootstrap/02_post_migration_hardening.sql` (خط ۱۴۴):
  ```sql
  GRANT UPDATE (id) ON core.accounts TO core_source_tx_definer;
  ```
- **تعارض توضیح در کامنت فایل Hardening:** کامنت خط ۱۴۳ فایل `02_post_migration_hardening.sql` به‌اشتباه بیان می‌کند که «`FORCE RLS` هیچ Policy از نوع `UPDATE` روی `core.accounts` برای `core_source_tx_definer` ندارد» (`FORCE RLS has NO UPDATE policy on core.accounts for core_source_tx_definer`).
- در مقابل، در واقعیت `db/local_core/migrations/V0010__security_functions_rls_policies_and_triggers.sql` (خطوط ۳۱۶۵ تا ۳۱۶۷) Policy زیر **به‌صورت واقعی وجود دارد**:
  ```sql
  CREATE POLICY p_srctx_acc_for_share ON core.accounts
      FOR UPDATE TO core_source_tx_definer
      USING (workspace_id = app_security.verify_user_seal_workspace() AND company_id = app_security.verified_company_id())
      WITH CHECK (false);
  ```
- هدف این Policy و `GRANT UPDATE (id)` در PostgreSQL 17، امکان‌دادن به اخذ قفل سطری `FOR SHARE` تحت `FORCE RLS` (در تریگرهای `guard_journal_lines_leaf_and_dims()` و `assert_journal_entry_balance_and_leaf_deferred()`) همراه با مسدودسازی `UPDATE` واقعی به‌وسیله `WITH CHECK (false)` است.

### ۲) تصمیم معماری تأییدشده
- مستندات رسمی بخش ۶ به‌جای نقل کامنت قدیمی و نادقیق `02_post_migration_hardening.sql`، واقعیت دقیق SQL را ثبت می‌کند:
  - وجود **`GRANT UPDATE (id)`** برای `core_source_tx_definer` روی `core.accounts`،
  - وجود **Policy `p_srctx_acc_for_share`** از نوع **`FOR UPDATE`** با شرط **`WITH CHECK (false)`** جهت پشتیبانی از `FOR SHARE` در PostgreSQL 17.
- وضعیت کنترل/دروازه **`EG-S4-03`** برابر **`OPEN / EXIT-GATE-8`** حفظ می‌شود و این هم‌ترازی مستنداتی موجب بسته‌شدن آن نمی‌گردد.

### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** **`EG-S4-03` = `OPEN / EXIT-GATE-8`**.
- **موارد باز:**
  - اصلاح کامنت نادقیق خط ۱۴۳ در بازنگری مجاز آتی اسکریپت Hardening (بدون تغییر `db/` در این مرحله).
  - حفظ/تأیید آزمون منفی PG 17 مبنی بر موفقیت `FOR SHARE` و رد `42501` هرگونه `UPDATE` واقعی (شامل `UPDATE id`) توسط `core_source_tx_definer` روی `core.accounts` تا زمان ارزیابی `EXIT-GATE-8`.

---

## ۶.۵. تکمیل پوشش Gatewayهای P0.5 (`SQL-DRIFT-06E1`)

### ۱) واقعیت استخراج‌شده از SQL
- از میان **۱۲ جدول P0.5** که در `V0010` و `02_post_migration_hardening.sql` برای `app_runtime` فقط-خواندنی (`SELECT`-only) شده‌اند و نوشتن در آن‌ها منحصراً باید از طریق Gatewayهای `core_source_tx_definer` انجام شود:
  - **۷ جدول دارای Gateway پیاده‌سازی‌شده** (۹ تابع `core.gateway_*` در `V0010`، خطوط ۱۱۶۳ تا ۱۵۱۲):
    1. `core.source_transaction_accounting_versions` (`gateway_upsert_source_tx_version`)
    2. `core.journal_entries` (`gateway_insert_journal_entry`, `gateway_update_journal_entry_status`)
    3. `core.journal_lines` (`gateway_insert_journal_line`)
    4. `core.cashflow_events` (`gateway_insert_cashflow_event`)
    5. `core.cashflow_event_allocations` (`gateway_insert_cashflow_allocation`)
    6. `core.closing_runs` (`gateway_insert_closing_run`, `gateway_update_closing_run_status`)
    7. `core.closing_snapshot_lines` (`gateway_insert_closing_snapshot_line`)
  - **۵ جدول فاقد Gateway پیاده‌سازی‌شده** (با وجود اعطای `SELECT, INSERT, UPDATE` به `core_source_tx_definer` و Policyهای `p_srctx_*`):
    1. `core.fx_revaluation_runs` — **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`**
    2. `core.fx_revaluation_lines` — **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`**
    3. `core.tax_transactions` — **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`**
    4. `core.moadian_invoices` — **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`**
    5. `core.bank_reconciliations` — **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`**
- **وضعیت بررسی‌های داخل ۹ Gateway فعلی:**
  - همه‌ی ۹ تابع، `app_security.verify_user_seal_workspace()`، `app_security.verified_company_id()` و `app_security.verify_source_tx_lock_seal(v_keys[1], v_keys[2])` را بررسی می‌کنند.
  - **هیچ‌یک** از ۹ Gateway فعلی بررسی `verified_is_auditor() IS FALSE` را ندارند و تابع `app_security.verified_is_auditor()` هنوز در `V0010` تعریف نشده است. (در `V0010` خطوط ۳۱۰۲، ۳۱۰۶ و ۳۱۱۰ برای جداول غیرP0.5 از عبارت `current_setting('app.is_auditor', true) IS DISTINCT FROM 'true'` استفاده شده که مقدار `NULL` را رد نمی‌کند.)
- **وضعیت دو جدول مرتبط با `SQL-DRIFT-04D1`:**
  - دو جدول `core.moadian_invoice_items` و `core.closing_run_steps` جزء ۱۲ جدول P0.5 فعلی نیستند و در `02_post_migration_hardening.sql` (خطوط ۲۰۸ و ۲۱۰) و `V0010` (خطوط ۳۰۸۸ و ۳۰۹۱) دارای دسترسی مستقیم `SELECT, INSERT, UPDATE, DELETE` و Policyهای `p_runtime_write`/`update`/`delete` برای `app_runtime` هستند.

### ۲) تصمیم معماری تأییدشده
- ۵ جدول `core.fx_revaluation_runs`، `core.fx_revaluation_lines`، `core.tax_transactions`، `core.moadian_invoices` و `core.bank_reconciliations` رسماً با وضعیت **`GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED`** علامت‌گذاری می‌شوند.
- **تمام Gatewayهای P0.5** (فعلی و آتی) ملزم به بررسی صریح هر دو شرط زیر هستند:
  1. `app_security.verify_source_tx_lock_seal(...)` (معتبر بودن مهر قفل تراکنش مبدأ)
  2. **`verified_is_auditor() IS FALSE`** (منطق سه-ارزشی سخت‌گیرانه؛ رد صریح هم مقدار **`TRUE`** و هم مقدار **`NULL`**).
- مدل دسترسی و مالکیت نوشتن روی دو جدول `core.moadian_invoice_items` و `core.closing_run_steps` باید با تصمیم و اصلاح **`SQL-DRIFT-04D1`** هم‌راستا شود.

### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** `OPEN` (نیازمند تصمیم طراحی و پیاده‌سازی در فاز بعدی).
- **موارد باز:**
  - اخذ تصمیم طراحی و طراحی/پیاده‌سازی Gateway (یا تغییر دامنه مصوب) برای ۵ جدول فاقد Gateway.
  - تعریف/اعمال بررسی `verified_is_auditor() IS FALSE` در تمام Gatewayها و افزودن آزمون منفی برای حالات `TRUE` و `NULL`.
  - هم‌راستاسازی اجرایی `core.moadian_invoice_items` و `core.closing_run_steps` با خروجی `SQL-DRIFT-04D1`.

---

## ۶.۶. ثبت شکاف شواهد Backup (`SQL-DRIFT-06E2`)

### ۱) واقعیت استخراج‌شده از SQL و CI
- در `.github/workflows/ci-main.yml` (خطوط ۵۹۳ تا ۸۴۸)، Job آزمایشی **`postgres17-pitr-sandbox-b04` (`B-04`)** منحصراً روی **`cloud_edge_db`** و نقش **`edge_backup_db`** اجرا می‌شود (`stanza=cloud_edge`، بازگردانی ۱۴ جدول CloudEdge) و **هیچ آزمون PITR با pgBackRest برای `local_core_db` وجود ندارد**.
- مقایسه مجوزهای Backup فعلی میان دو پایگاه داده:
  - **`cloud_edge_db` (`00_edge_roles_and_schemas.sql`، خطوط ۴۷ تا ۵۹):** علاوه بر `pg_read_all_stats` و ۴ تابع پایه، دارای `pg_read_all_settings`، `pg_catalog.pg_current_wal_lsn()` و `pg_catalog.pg_control_checkpoint()` است (بر مبنای تجربه میدانی `B-04` روی `pgBackRest 2.60.2` + `PostgreSQL 17.12`).
  - **`local_core_db` (`00_roles_and_schemas.sql`، خطوط ۵۱ تا ۵۸):** صرفاً دارای `pg_read_all_stats` و ۴ تابع `pg_backup_start(text, boolean)`، `pg_backup_stop(boolean)`، `pg_switch_wal()` و `pg_create_restore_point(text)` است.
- شمارش واقعی جداول LocalCore در فایل‌های `V0001..V0009` برابر با **۹۰ جدول** است:
  - `meta`: **۱** جدول (`meta.__schema_migrations`)
  - `core`: **۷۹** جدول (۷۶ جدول دامنه + ۳ جدول `_internal_*`)
  - `sync_ops`: **۶** جدول (۳ جدول عملیاتی + ۳ جدول `_internal_*`)
  - `backup_ops`: **۴** جدول
- در `tests/AccountantHub.Tests.Integration/Security/BackupTests.cs` (`B_03`، خطوط ۲۵ تا ۳۵)، آزمون رد `42501` برای `backup_db` فعلاً فقط روی **۴ جدول نمونه** (`core.accounts`, `core._internal_tx_seal_keys`, `sync_ops.sync_nodes`, `backup_ops.backup_jobs`) اجرا می‌شود و **هر ۹۰ جدول LocalCore را به‌صورت کامل پوشش نمی‌دهد**.

### ۲) تصمیم معماری تأییدشده
- به‌صراحت ثبت می‌شود که شواهد **`B-04`** منحصراً متعلق به **`cloud_edge_db`** است و به **`local_core_db`** تعمیم داده نمی‌شود.
- اجرای **آزمون مستقل PITR برای `local_core_db`** روی **PostgreSQL `17.12`** و **pgBackRest `2.60.2`** الزامی است.
- اعطای مجوزهای اضافی به `backup_db` — شامل `pg_read_all_settings`، `pg_catalog.pg_current_wal_lsn()` و `pg_catalog.pg_control_checkpoint()` — **کاملاً مشروط** است و صرفاً در صورتی اعطا می‌شود که آزمون واقعی PITR روی `local_core_db` نیاز عملیاتی آن‌ها را اثبات کند.
- اثبات رد دسترسی (`42501`) برای `backup_db` روی **تمام ۹۰ جدول LocalCore** (نه صرفاً ۴ جدول نمونه) در آزمون‌های امنیتی الزامی است.

### ۳) وضعیت باز CI و شواهد عملیاتی
- **وضعیت:** `OPEN` (شکاف شواهد فعال).
- **موارد باز:**
  - افزودن و اجرای Job مستقل PITR Sandbox برای `local_core_db` با `PostgreSQL 17.12` و `pgBackRest 2.60.2`.
  - ثبت تصمیم نهایی درباره اعطا یا عدم اعطای مشروط `pg_read_all_settings`، `pg_current_wal_lsn()` و `pg_control_checkpoint()` بر مبنای لاگ واقعی همان آزمون.
  - گسترش `B_03` (یا آزمون جدید CI) برای پیمایش پویا و اثبات خطای `42501` روی هر ۹۰ جدول `local_core_db` (تفکیک‌شده به `meta`: ۱، `core`: ۷۹، `sync_ops`: ۶، `backup_ops`: ۴).

---

## ۶.۷. جدول خلاصه وضعیت بندهای `SQL-DRIFT-06`

| شناسه | موضوع | وضعیت سند R1.3 | وضعیت پیاده‌سازی / CI | شناسه پیگیری باز |
| --- | --- | --- | --- | --- |
| `SQL-DRIFT-06A` | مالکیت اشیا و هویت انحصاری `schema_migrator` | `DOCUMENTATION ALIGNED` | `OPEN` | گارد Runner + ممیزی مالکیت CI |
| `SQL-DRIFT-06B` | تکمیل ACL، `REVOKE ALL` پایه، `meta` و تفکیک `sslinfo`/`pgcrypto` | `DOCUMENTATION ALIGNED` | `OPEN` | ممیزی کامل `aclexplode` + بررسی وابستگی `extensions` در PG 17 |
| `SQL-DRIFT-06C1` | اصلاح ماتریس `USAGE` اسکیماها و `NOREPLICATION` برای ۷ نقش | `DOCUMENTATION ALIGNED` | `OPEN` | وابسته به `SQL-DRIFT-05A` (برای `sync_agent_db`) + کنترل CI `rolreplication` |
| `SQL-DRIFT-06C2` | بند مستقل `LOGIN` و پنجره ورود `schema_migrator` | `DOCUMENTATION ALIGNED` | `PENDING EVIDENCE — OPEN` | `DOC-GAP-MIGRATOR-ACCESS` |
| `SQL-DRIFT-06D` | توضیح دقیق `GRANT UPDATE (id)` و `p_srctx_acc_for_share` روی `core.accounts` | `DOCUMENTATION ALIGNED` | `OPEN / EXIT-GATE-8` | `EG-S4-03` |
| `SQL-DRIFT-06E1` | پوشش ۵ Gateway غایب P0.5 و الزام `verified_is_auditor() IS FALSE` | `DOCUMENTATION ALIGNED` | `GATEWAY NOT IMPLEMENTED — DESIGN DECISION REQUIRED` | تصمیم طراحی + هم‌راستایی `SQL-DRIFT-04D1` |
| `SQL-DRIFT-06E2` | شکاف شواهد PITR مستقل `local_core_db` و رد دسترسی روی ۹۰ جدول | `DOCUMENTATION ALIGNED` | `OPEN` | آزمون PITR `local_core_db` (PG 17.12 / pgBackRest 2.60.2) + ممیزی ۹۰ جدول |
