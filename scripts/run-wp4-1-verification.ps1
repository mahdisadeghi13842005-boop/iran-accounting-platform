<#
.SYNOPSIS
  Executes Work Package 4.1 Exit Gate verification with strict guard attribution:
  1. Clean Release build + Architecture Guard suite (ARCH-01..11)
  2. Real-file Guard Self-Verification (3 temporary mutations on actual project files):
     - Enforces Build ExitCode == 0 (prevents compile-error false positives)
     - Enforces Architecture Test ExitCode != 0
     - Parses TRX XML to prove the EXACT expected Guard test(s) & [ARCH-xx] error tokens failed, with ZERO unrelated failures
     - Restores exact file bytes and verifies SHA-256 match
  3. Post-revert clean Build + Architecture + Unit test verification + clean working tree check
  4. Emits TestResults/wp4-1-negative-verification-report.md (5-column Exit Gate table)
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

$resultsDir = Join-Path $repoRoot "TestResults/wp4-1-negative"
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -Path $Path -Algorithm SHA256).Hash
}

function Replace-Once([string]$Content, [string]$OldValue, [string]$NewValue, [string]$Label) {
    $idx = $Content.IndexOf($OldValue, [System.StringComparison]::Ordinal)
    if ($idx -lt 0) {
        throw "Mutation snippet not found in ${Label}: $OldValue"
    }
    return $Content.Substring(0, $idx) + $NewValue + $Content.Substring($idx + $OldValue.Length)
}

function Assert-TrxGuardMatch {
    param(
        [string]$RuleId,
        [string]$TrxPath,
        [int]$ExitCode,
        [string[]]$RequiredFailedTests,
        [string[]]$AllowedPrefixes,
        [string[]]$RequiredErrorTokens
    )

    if (-not (Test-Path $TrxPath)) {
        throw "[$RuleId] Expected TRX file missing: $TrxPath"
    }

    [xml]$trx = Get-Content -Raw -Encoding UTF8 $TrxPath
    $ns = New-Object System.Xml.XmlNamespaceManager($trx.NameTable)
    $ns.AddNamespace("t", "http://microsoft.com/schemas/VisualStudio/TeamTest/2010")

    $nodes = $trx.SelectNodes("//t:UnitTestResult", $ns)
    if ($nodes.Count -eq 0) {
        $nodes = $trx.SelectNodes("//UnitTestResult")
    }
    if ($nodes.Count -eq 0) {
        throw "[$RuleId] TRX contains zero UnitTestResult nodes."
    }

    $failed = @()
    foreach ($node in $nodes) {
        if ($node.GetAttribute("outcome") -ieq "Failed") {
            $msgNode = $node.SelectSingleNode(".//t:Message", $ns)
            if ($null -eq $msgNode) { $msgNode = $node.SelectSingleNode(".//Message") }
            $msgText = if ($null -ne $msgNode) { $msgNode.InnerText.Trim() } else { "" }
            $failed += [pscustomobject]@{
                TestName = $node.GetAttribute("testName")
                Message  = $msgText
            }
        }
    }

    if ($failed.Count -eq 0) {
        throw "[$RuleId] TRX contains zero failed tests."
    }

    foreach ($req in $RequiredFailedTests) {
        $matched = $failed | Where-Object { $_.TestName -like "*$req*" }
        if (-not $matched) {
            $actualNames = ($failed | ForEach-Object { $_.TestName }) -join ", "
            throw "[$RuleId] Required guard test '$req' did not fail. Actual failures: $actualNames"
        }
    }

    foreach ($entry in $failed) {
        $isAllowed = $false
        foreach ($pref in $AllowedPrefixes) {
            if ($entry.TestName.StartsWith($pref, [System.StringComparison]::Ordinal)) {
                $isAllowed = $true
                break
            }
        }
        if (-not $isAllowed) {
            throw "[$RuleId] Unexpected unrelated test failed: $($entry.TestName)"
        }
    }

    $combinedMessages = ($failed | ForEach-Object { $_.Message }) -join "`n"
    foreach ($tok in $RequiredErrorTokens) {
        if ($combinedMessages.IndexOf($tok, [System.StringComparison]::Ordinal) -lt 0) {
            throw "[$RuleId] Required guard token '$tok' not found in TRX failure messages.`n$combinedMessages"
        }
    }

    $firstLines = ($failed | ForEach-Object { ($_.Message -split "`r?`n")[0] } | Where-Object { $_ }) -join " / "
    Write-Host "[VERIFIED PASS] $RuleId caught by exact guard(s): $((($failed | ForEach-Object { $_.TestName }) -join ', ')) (ExitCode=$ExitCode)" -ForegroundColor Green

    return [pscustomobject]@{
        RuleId      = $RuleId
        ExitCode    = $ExitCode
        FailedTests = ($failed | ForEach-Object { $_.TestName })
        SummaryMsg  = $firstLines
    }
}

function Invoke-NegativeCase {
    param(
        [string]$CaseId,
        [string]$RuleId,
        [string]$Description,
        [string[]]$TargetFiles,
        [scriptblock]$MutateAction,
        [string[]]$RequiredFailedTests,
        [string[]]$AllowedPrefixes,
        [string[]]$RequiredErrorTokens
    )

    Write-Host "`n=== NEGATIVE TEST: $CaseId ($RuleId) ===" -ForegroundColor Yellow
    $trxName = "neg-$CaseId.trx"
    $trxPath = Join-Path $resultsDir $trxName
    if (Test-Path $trxPath) { Remove-Item -Force $trxPath }

    $backups = @{}
    foreach ($rel in $TargetFiles) {
        $full = Join-Path $repoRoot $rel
        $backups[$full] = [pscustomobject]@{
            Bytes = [System.IO.File]::ReadAllBytes($full)
            Sha   = Get-FileSha256 $full
        }
    }

    try {
        & $MutateAction

        # 1. Build MUST succeed (exit 0) — compile errors must NEVER pass a negative test
        dotnet build AccountantHub.slnx --configuration Release --nologo | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "[$RuleId] Mutated code failed to compile (Build ExitCode=$LASTEXITCODE). Compile errors are NOT valid guard proofs."
        }

        # 2. Architecture test suite MUST fail (non-zero)
        dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj `
            --configuration Release --no-build --nologo --verbosity normal `
            --results-directory $resultsDir --logger "trx;LogFileName=$trxName" | Out-Host
        $testExit = $LASTEXITCODE
        if ($testExit -eq 0) {
            throw "[$RuleId] Architecture test suite unexpectedly PASSED despite injected violation!"
        }
    }
    finally {
        foreach ($full in $backups.Keys) {
            [System.IO.File]::WriteAllBytes($full, $backups[$full].Bytes)
            $restoredSha = Get-FileSha256 $full
            if ($restoredSha -ne $backups[$full].Sha) {
                throw "[$RuleId] SHA-256 mismatch after restoring $full!"
            }
        }
    }

    $result = Assert-TrxGuardMatch `
        -RuleId $RuleId `
        -TrxPath $trxPath `
        -ExitCode $testExit `
        -RequiredFailedTests $RequiredFailedTests `
        -AllowedPrefixes $AllowedPrefixes `
        -RequiredErrorTokens $RequiredErrorTokens

    return [pscustomobject]@{
        RuleId      = $RuleId
        Description = $Description
        ExitCode    = $result.ExitCode
        FailedTests = $result.FailedTests
        SummaryMsg  = $result.SummaryMsg
    }
}

try {
    Write-Host "=== STEP A: Clean Baseline Build & Architecture Tests ===" -ForegroundColor Cyan
    dotnet build AccountantHub.slnx --configuration Release --nologo | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Baseline Release build failed." }

    dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj `
        --configuration Release --no-build --nologo --verbosity normal `
        --results-directory $resultsDir --logger "trx;LogFileName=baseline-clean.trx" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Baseline Architecture tests failed." }

    $evidences = @()

    # Negative Test 1: ARCH-09
    $evidences += Invoke-NegativeCase `
        -CaseId "arch09" `
        -RuleId "ARCH-09" `
        -Description "تزریق متد دارای متغیر محلی و ثابت double (ldc.r8) در LedgerAndPostingDomainModule.cs" `
        -TargetFiles @("src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs") `
        -MutateAction {
            $p = Join-Path $repoRoot "src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs"
            $txt = [System.IO.File]::ReadAllText($p, [System.Text.Encoding]::UTF8)
            $mut = Replace-Once $txt 'public string ModuleName => "LedgerAndPosting";' "public string ModuleName => `"LedgerAndPosting`";`n`n    public static double ForbiddenProbe()`n    {`n        double x = 1.25d;`n        return x * 2.0d;`n    }" $p
            [System.IO.File]::WriteAllText($p, $mut, (New-Object System.Text.UTF8Encoding($false)))
        } `
        -RequiredFailedTests @("ARCH_09_Controlled_financial_assembly_must_contain_zero_float_or_double_usage") `
        -AllowedPrefixes @("AccountantHub.Tests.Architecture.Guards.Arch09_NoFloatingPointInFinancialAssembliesTests.") `
        -RequiredErrorTokens @("[ARCH-09]", "System.Double", "ldc.r8")

    # Negative Test 2: ARCH-02
    $evidences += Invoke-NegativeCase `
        -CaseId "arch02" `
        -RuleId "ARCH-02" `
        -Description "تزریق ProjectReference به Domain در Portal.Api.csproj و ارجاع نوعی در Portal.Api/Program.cs" `
        -TargetFiles @(
            "src/CloudEdge/AccountantHub.Portal.Api/AccountantHub.Portal.Api.csproj",
            "src/CloudEdge/AccountantHub.Portal.Api/Program.cs"
        ) `
        -MutateAction {
            $p1 = Join-Path $repoRoot "src/CloudEdge/AccountantHub.Portal.Api/AccountantHub.Portal.Api.csproj"
            $t1 = [System.IO.File]::ReadAllText($p1, [System.Text.Encoding]::UTF8)
            $m1 = Replace-Once $t1 "  </ItemGroup>" "    <ProjectReference Include=`"..\..\LocalCore\AccountantHub.Domain\AccountantHub.Domain.csproj`" />`n  </ItemGroup>" $p1
            [System.IO.File]::WriteAllText($p1, $m1, (New-Object System.Text.UTF8Encoding($false)))

            $p2 = Join-Path $repoRoot "src/CloudEdge/AccountantHub.Portal.Api/Program.cs"
            $t2 = [System.IO.File]::ReadAllText($p2, [System.Text.Encoding]::UTF8)
            $m2 = Replace-Once $t2 "using AccountantHub.Contracts.CloudEdge;" "using AccountantHub.Contracts.CloudEdge;`nusing AccountantHub.Domain.Common;" $p2
            $m2 = Replace-Once $m2 "WebApplicationBuilder builder = WebApplication.CreateBuilder(args);" "WebApplicationBuilder builder = WebApplication.CreateBuilder(args);`nbuilder.Configuration[`"Arch02Probe`"] = typeof(IDomainModuleMarker).FullName;" $p2
            [System.IO.File]::WriteAllText($p2, $m2, (New-Object System.Text.UTF8Encoding($false)))
        } `
        -RequiredFailedTests @(
            "ARCH_02_PortalApi_manifest_must_reference_only_Contracts",
            "ARCH_02_PortalApi_assembly_must_have_zero_direct_or_transitive_LocalCore_references"
        ) `
        -AllowedPrefixes @("AccountantHub.Tests.Architecture.Guards.Arch02_PortalApiIsolationTests.") `
        -RequiredErrorTokens @("[ARCH-02]")

    # Negative Test 3: ARCH-07a & ARCH-07b
    $evidences += Invoke-NegativeCase `
        -CaseId "arch07" `
        -RuleId "ARCH-07a / ARCH-07b" `
        -Description "تزریق ارجاع دوطرفه واقعی (typeof) میان LedgerAndPostingDomainModule و FiscalCalendarDomainModule (چرخه + یال غیرمجاز)" `
        -TargetFiles @(
            "src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs",
            "src/LocalCore/AccountantHub.Domain/Modules/FiscalCalendar/FiscalCalendarDomainModule.cs"
        ) `
        -MutateAction {
            $p1 = Join-Path $repoRoot "src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs"
            $t1 = [System.IO.File]::ReadAllText($p1, [System.Text.Encoding]::UTF8)
            $m1 = Replace-Once $t1 "using AccountantHub.Domain.Common;" "using AccountantHub.Domain.Common;`nusing AccountantHub.Domain.Modules.FiscalCalendar;" $p1
            $m1 = Replace-Once $m1 'public string ModuleName => "LedgerAndPosting";' "public string ModuleName => `"LedgerAndPosting`";`n`n    public static Type AllowedLinkProbe() => typeof(FiscalCalendarDomainModule);" $p1
            [System.IO.File]::WriteAllText($p1, $m1, (New-Object System.Text.UTF8Encoding($false)))

            $p2 = Join-Path $repoRoot "src/LocalCore/AccountantHub.Domain/Modules/FiscalCalendar/FiscalCalendarDomainModule.cs"
            $t2 = [System.IO.File]::ReadAllText($p2, [System.Text.Encoding]::UTF8)
            $m2 = Replace-Once $t2 "using AccountantHub.Domain.Common;" "using AccountantHub.Domain.Common;`nusing AccountantHub.Domain.Modules.LedgerAndPosting;" $p2
            $m2 = Replace-Once $m2 'public string ModuleName => "FiscalCalendar";' "public string ModuleName => `"FiscalCalendar`";`n`n    public static Type ForbiddenCycleProbe() => typeof(LedgerAndPostingDomainModule);" $p2
            [System.IO.File]::WriteAllText($p2, $m2, (New-Object System.Text.UTF8Encoding($false)))
        } `
        -RequiredFailedTests @(
            "ARCH_07a_Declared_and_actual_11_module_graphs_must_have_zero_cycles",
            "ARCH_07b_Actual_module_edges_must_strictly_conform_to_machine_readable_allowlist"
        ) `
        -AllowedPrefixes @("AccountantHub.Tests.Architecture.Guards.Arch07_08_ModuleDependencyGraphTests.") `
        -RequiredErrorTokens @("[ARCH-07a]", "[ARCH-07b]")

    Write-Host "`n=== STEP B: Post-Revert Clean Build & Full Architecture + Unit Verification ===" -ForegroundColor Cyan
    dotnet build AccountantHub.slnx --configuration Release --nologo | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Post-revert Release build failed." }

    dotnet test tests/AccountantHub.Tests.Architecture/AccountantHub.Tests.Architecture.csproj `
        --configuration Release --no-build --nologo --verbosity normal `
        --results-directory $resultsDir --logger "trx;LogFileName=post-revert-clean.trx" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Post-revert Architecture tests failed." }

    dotnet test tests/AccountantHub.Tests.Unit/AccountantHub.Tests.Unit.csproj `
        --configuration Release --no-build --nologo --verbosity normal | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Post-revert Unit tests failed." }

    if (Test-Path (Join-Path $repoRoot ".git")) {
        $dirty = git status --porcelain -- src/ tests/
        if ($dirty) {
            throw "Working tree under src/ or tests/ is not clean after revert:`n$dirty"
        }
    }

    # Generate 5-column Markdown evidence report
    $reportPath = Join-Path $repoRoot "TestResults/wp4-1-negative-verification-report.md"
    $lines = @(
        "# گزارش شواهد آزمون منفی واقعی نگهبان‌های معماری (WP 4.1 Guard Self-Verification)",
        "",
        "| شناسه قانون معماری | نوع نقض آزمایشی (تغییر واقعی فایل) | شواهد شکست Build یا CI | وضعیت تأیید نگهبان | تأیید حذف تغییر آزمایشی |",
        "| --- | --- | --- | --- | --- |"
    )
    foreach ($ev in $evidences) {
        $testsStr = ($ev.FailedTests | ForEach-Object { '`' + $_ + '`' }) -join "<br>"
        $safeMsg = ($ev.SummaryMsg -replace "\|", "\|")
        if ($safeMsg.Length -gt 140) { $safeMsg = $safeMsg.Substring(0, 140) }
        $evCell = "Build=0 (بدون خطای کامپایل)؛ Test ExitCode=``$($ev.ExitCode)``؛ آزمون شکست‌خورده: $testsStr؛ پیام: ``$safeMsg``"
        $revCell = "تأیید SHA-256 برابر با نسخه اصلی + عبور سبز کل سوئیت پس از بازگردانی"
        $lines += "| **``$($ev.RuleId)``** | $($ev.Description) | $evCell | **``PASS``** | $revCell |"
    }
    [System.IO.File]::WriteAllText($reportPath, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "`nALL WP 4.1 EXIT GATE CHECKS & REAL-FILE NEGATIVE GUARD PROOFS PASSED." -ForegroundColor Green
    Write-Host "Evidence report written to: $reportPath" -ForegroundColor Cyan
}
finally {
    Pop-Location
}
