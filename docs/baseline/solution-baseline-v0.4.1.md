# خط مبنای ساختار Solution — نسخه ۰.۴.۱ (`v0.4.1-arch-baseline`)

- **شناسه نقشه مرجع قفل‌شده:** `AH-SOL-MAP-0.4.1-R1`
- **مبنای معماری بالادستی:** `AH-ARCH-LDM-SPEC-0.4` (بدون تغییر)
- **وضعیت دروازه خروج ۴.۱:** `PENDING_EXECUTION` *(تا زمان اجرای واقعی روی `.NET 10 LTS` یا CI، عبور `dotnet build`، آزمون‌های `ARCH-01..11`، عبور Job خودآزمایی منفی `guard-self-verification-gate` و ثبت شواهد واقعی زیر)*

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

> این بخش صرفاً پس از اجرای واقعی روی `.NET 10 LTS` یا GitHub Actions (`ci-main.yml`) تکمیل و امضا می‌شود.

- **Commit SHA:** `<TO_BE_RECORDED>`
- **خروجی `dotnet --version`:** `<TO_BE_RECORDED>`
- **نتیجه `dotnet build AccountantHub.slnx -c Release`:** `<PENDING>`
- **نتیجه `dotnet test tests/AccountantHub.Tests.Architecture -c Release --no-build`:** `<PENDING>`
- **نتیجه `guard-self-verification-gate` در `ci-main.yml`:** `<PENDING>`
- **نتیجه `Portal.Web` (`npm run typecheck && npm run build`):** `<PENDING>`

---

## ۴. جدول شواهد آزمون منفی واقعی (Real-File Guard Self-Verification)

اجرا از طریق `scripts/run-wp4-1-verification.ps1` (و Job اجباری `guard-self-verification-gate` در `ci-main.yml`) یا `scripts/run-wp4-1-verification.sh`.
شرط قبولی هر سطر: **(۱) `dotnet build` باید با ExitCode=0 موفق شود (منع قبولی کاذب بر اثر خطای کامپایل)**، **(۲) `dotnet test` با ExitCode غیرصفر شکست بخورد**، **(۳) فایل `.trx` اثبات کند دقیقاً Guard مورد انتظار با توکن `[ARCH-xx]` شکست خورده و صفر تست نامرتبط شکست خورده است**، و **(۴) فایل تغییریافته با تأیید SHA-256 بازگردانی شده و کل سوئیت مجدداً سبز شود.**

| شناسه قانون معماری | نوع نقض آزمایشی (تغییر واقعی فایل) | شواهد شکست Build یا CI | وضعیت تأیید نگهبان | تأیید حذف تغییر آزمایشی |
| --- | --- | --- | --- | --- |
| **`ARCH-09`** | تزریق متد دارای متغیر محلی و ثابت `double` (`ldc.r8`) در `LedgerAndPostingDomainModule.cs` | `<PENDING_EXECUTION>` | `PENDING` | `<PENDING>` |
| **`ARCH-02`** | تزریق `ProjectReference` به `Domain` در `Portal.Api.csproj` و ارجاع نوعی در `Portal.Api/Program.cs` | `<PENDING_EXECUTION>` | `PENDING` | `<PENDING>` |
| **`ARCH-07a / ARCH-07b`** | تزریق ارجاع دوطرفه واقعی (`typeof`) میان `LedgerAndPostingDomainModule` و `FiscalCalendarDomainModule` (چرخه + یال غیرمجاز) | `<PENDING_EXECUTION>` | `PENDING` | `<PENDING>` |
