# خط مبنای ساختار Solution — نسخه ۰.۴.۱ (`v0.4.1-arch-baseline`)

- **شناسه نقشه مرجع قفل‌شده:** `AH-SOL-MAP-0.4.1-R1`
- **مبنای معماری بالادستی:** `AH-ARCH-LDM-SPEC-0.4` (بدون تغییر)
- **وضعیت دروازه خروج ۴.۱:** `LOCKED` *(تأیید و قفل رسمی در تاریخ `2026-12-24` بر مبنای اجرای واقعی CI)*
- **برچسب ساختار (Git Tag):** `v0.4.1-arch-baseline`

---

## ۱. جدول تطبیق شمارش پروژه‌ها (Baseline Reconciliation)

| رده شمارش | تعداد | فهرست دقیق |
| --- | --- | --- |
| **گروه‌های منطقی سند ۰.۴** | **۱۲ گروه** | گروه‌های ۱ تا ۱۲ مطابق `AH-ARCH-LDM-SPEC-0.4` |
| **پروژه‌های فیزیکی `.csproj` در `AccountantHub.slnx`** | **۱۴ پروژه** | `Contracts` (۱) + `Domain`, `Reporting`, `Application`, `Infrastructure`, `LocalCore.Api`, `Desktop`, `SyncAgent`, `Backup` (۸) + `Portal.Api` (۱) + `Tests.Architecture`, `Tests.Unit`, `Tests.Integration`, `Tests.E2E` (۴) |
| **پروژه وب مستقل (خارج از `.slnx`)** | **۱ پروژه SPA** | `src/CloudEdge/AccountantHub.Portal.Web` (React + TypeScript + Vite) |
| **پروژه‌های ایزوله PoC (خارج از `.slnx` و Release)** | **۲ پروژه** | `poc/AccountantHub.PoC.WpfGrid`, `poc/AccountantHub.PoC.PdfEngines` در `poc/AccountantHub.PoCs.slnx` |
| **جمع کل پروژه‌های فیزیکی مخزن** | **۱۷ پروژه** | ۱۴ `.csproj` اصلی + ۱ Web SPA + ۲ `.csproj` ایزوله PoC |

---

## ۲. گراف نهایی `ProjectReference`ها و ارث‌بری MSBuild

- فایل‌های `src/LocalCore/Directory.Build.props` و `src/CloudEdge/Directory.Build.props` به‌صراحت `Directory.Build.props` ریشه را با `GetPathOfFileAbove` ایمپورت می‌کنند.
- `AccountantHub.Contracts`: **۰ ارجاع**
- `AccountantHub.Domain`: **۰ ارجاع**
- `AccountantHub.Reporting`: `Domain`, `Contracts`
- `AccountantHub.Application`: `Domain`, `Reporting` *(منحصراً `Reporting.Abstractions`)*, `Contracts`
- `AccountantHub.Infrastructure`: `Application`, `Reporting`, `Contracts`
- `AccountantHub.LocalCore.Api`: `Application`, `Infrastructure`, `Reporting`, `Contracts`
- `AccountantHub.Desktop`: `Contracts`
- `AccountantHub.SyncAgent`: `Contracts`
- `AccountantHub.Backup`: `Contracts`
- `AccountantHub.Portal.Api`: `Contracts`

---

## ۳. شواهد اجرای Build و آزمون‌های معماری (`ARCH-01` تا `ARCH-11`)

> این بخش بر مبنای اجرای واقعی GitHub Actions (`ci-main.yml`) تکمیل و در وضعیت `LOCKED` قفل شده است.

- **Commit SHA راستی‌آزمایی‌شده:** `e5334b7b09ed8c975a0bc7de3799233fc3cb101d`
- **شناسه و لینک اجرای GitHub Actions:** Run ID `51550623323` (`https://github.com/mahdisadeghi13842005-boop/iran-accounting-platform/actions/runs/51550623323`) — نتیجه کلی: **`success` (`4/4` Jobs `PASS`)**
- **نسخه دقیق `.NET` در CI:** `.NET Core SDK 10.0.405` / `.NET Core Runtime 10.0.16`
- **نتیجه `scripts-integrity-check`:** **`PASS`** (`8s` — `bash -n`، `py_compile` و PowerShell AST با `0` خطا)
- **نتیجه `dotnet build AccountantHub.slnx --configuration Release --no-restore` (`TreatWarningsAsErrors=true`):** **`Build succeeded`** — `0 Warning(s)`, `0 Error(s)`
- **نتیجه `architecture-guards.trx` (`ARCH-01..11`):** **`PASS`** — `Total=27`, `Executed=27`, `Passed=27`, `Failed=0`, `Error=0`, `Skipped=0`
- **نتیجه `unit-tests.trx`:** **`PASS`** — `Total=1`, `Executed=1`, `Passed=1`, `Failed=0`, `Error=0`, `Skipped=0`
- **نتیجه `guard-self-verification-gate`:** **`PASS`** (`1m 46s` — `baseline-clean`: `27/27`، `neg-arch09`: `26/27` با `1` شکست انحصاری، `neg-arch02`: `25/27` با `2` شکست انحصاری، `neg-arch07`: `25/27` با `2` شکست انحصاری، `post-revert-clean`: `27/27`)
- **نتیجه `cloud-edge-portal-web-check` (`Node 22` + `package-lock.json` قفل‌شده):** **`PASS`** (`10s` — `npm ci`، `npm run typecheck` و `npm run build` موفق)

---

## ۴. جدول شواهد آزمون منفی واقعی (Real-File Guard Self-Verification)

اجرا از طریق `scripts/run-wp4-1-verification.ps1` در Job اجباری `guard-self-verification-gate` (آرتیفکت `wp4-1-guard-self-verification-evidence` در اجرای `51550623323`).
شرط قبولی هر سطر: **(۱) `dotnet build` باید با ExitCode=0 موفق شود (منع قبولی کاذب بر اثر خطای کامپایل)**، **(۲) `dotnet test` با ExitCode غیرصفر شکست بخورد**، **(۳) فایل `.trx` اثبات کند دقیقاً Guard مورد انتظار با توکن `[ARCH-xx]` شکست خورده و صفر تست نامرتبط شکست خورده است**، و **(۴) فایل تغییریافته با تأیید SHA-256 بازگردانی شده و کل سوئیت مجدداً سبز شود.**

| شناسه قانون معماری | نوع نقض آزمایشی (تغییر واقعی فایل) | شواهد شکست Build یا CI | وضعیت تأیید نگهبان | تأیید حذف تغییر آزمایشی |
| --- | --- | --- | --- | --- |
| **`ARCH-09`** | تزریق متد دارای متغیر محلی و ثابت double (ldc.r8) در LedgerAndPostingDomainModule.cs | Build=0 (بدون خطای کامپایل)؛ Test ExitCode=`1`؛ `neg-arch09.trx`: `26/27 Passed`, `1 Failed` (`0` تست نامرتبط شکست‌خورده)؛ آزمون شکست‌خورده: `AccountantHub.Tests.Architecture.Guards.Arch09_NoFloatingPointInFinancialAssembliesTests.ARCH_09_Controlled_financial_assembly_must_contain_zero_float_or_double_usage(assemblyName: "AccountantHub.Domain")`؛ پیام: `[ARCH-09] Forbidden float/double usage in AccountantHub.Domain:` | **`PASS`** | تأیید SHA-256 برابر با نسخه اصلی + عبور سبز کل سوئیت پس از بازگردانی (`post-revert-clean.trx`: `27/27`) و `git status` تمیز |
| **`ARCH-02`** | تزریق ProjectReference به Domain در Portal.Api.csproj و ارجاع نوعی در Portal.Api/Program.cs | Build=0 (بدون خطای کامپایل)؛ Test ExitCode=`1`؛ `neg-arch02.trx`: `25/27 Passed`, `2 Failed` (`0` تست نامرتبط شکست‌خورده)؛ آزمون شکست‌خورده: `AccountantHub.Tests.Architecture.Guards.Arch02_PortalApiIsolationTests.ARCH_02_PortalApi_manifest_must_reference_only_Contracts`<br>`AccountantHub.Tests.Architecture.Guards.Arch02_PortalApiIsolationTests.ARCH_02_PortalApi_assembly_must_have_zero_direct_or_transitive_LocalCore_references`؛ پیام: `[ARCH-02] Portal.Api must never reference LocalCore projects. Found: AccountantHub.Domain / [ARCH-02] Portal.Api compiled assembly reference` | **`PASS`** | تأیید SHA-256 برابر با نسخه اصلی + عبور سبز کل سوئیت پس از بازگردانی (`post-revert-clean.trx`: `27/27`) و `git status` تمیز |
| **`ARCH-07a / ARCH-07b`** | تزریق ارجاع دوطرفه واقعی (typeof) میان LedgerAndPostingDomainModule و FiscalCalendarDomainModule (چرخه + یال غیرمجاز) | Build=0 (بدون خطای کامپایل)؛ Test ExitCode=`1`؛ `neg-arch07.trx`: `25/27 Passed`, `2 Failed` (`0` تست نامرتبط شکست‌خورده)؛ آزمون شکست‌خورده: `AccountantHub.Tests.Architecture.Guards.Arch07_08_ModuleDependencyGraphTests.ARCH_07b_Actual_module_edges_must_strictly_conform_to_machine_readable_allowlist`<br>`AccountantHub.Tests.Architecture.Guards.Arch07_08_ModuleDependencyGraphTests.ARCH_07a_Declared_and_actual_11_module_graphs_must_have_zero_cycles`؛ پیام: `[ARCH-07b] Unauthorized module dependency edge(s) outside module-dependencies.json: / [ARCH-07a] Actual Domain module graph contains cycle(s` | **`PASS`** | تأیید SHA-256 برابر با نسخه اصلی + عبور سبز کل سوئیت پس از بازگردانی (`post-revert-clean.trx`: `27/27`) و `git status` تمیز |
