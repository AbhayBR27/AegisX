param(
    [string]$BuildNumber = $(if ($env:BUILD_NUMBER) { $env:BUILD_NUMBER } else { "local" }),
    [string]$ImageTag    = $(if ($env:DOCKER_IMAGE -and $env:IMAGE_TAG) { "$($env:DOCKER_IMAGE):$($env:IMAGE_TAG)" } else { "abhaybr/aegisx-backend:local" }),
    [string]$Branch      = $(if ($env:GIT_BRANCH) { $env:GIT_BRANCH } else { "main" }),
    [string]$AllureRoot  = "TestResults",
    [string]$OutputPath  = "reports/aegisx-project-report.html"
)

$ErrorActionPreference = "Stop"
$inv = [System.Globalization.CultureInfo]::InvariantCulture
$dot = [string][char]0x00B7

function ConvertTo-HtmlEncoded([object]$Value) {
    if ($null -eq $Value) { return "" }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Read-JsonSafe([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    try {
        $raw = Get-Content -Path $Path -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        return $raw | ConvertFrom-Json
    } catch { return $null }
}

function Format-Duration([double]$Ms) {
    if ([double]::IsNaN($Ms) -or $Ms -lt 0) { $Ms = 0 }
    if ($Ms -lt 1000) { return "$([int][math]::Round($Ms)) ms" }
    if ($Ms -lt 60000) { return ($Ms / 1000).ToString("0.00", $inv) + " s" }
    $m = [math]::Floor($Ms / 60000)
    $s = [math]::Round(($Ms % 60000) / 1000)
    return "${m}m ${s}s"
}

function Format-Bytes([double]$Bytes) {
    if ($Bytes -ge 1GB) { return ($Bytes / 1GB).ToString("0.00", $inv) + " GB" }
    if ($Bytes -ge 1MB) { return ($Bytes / 1MB).ToString("0.0", $inv) + " MB" }
    if ($Bytes -ge 1KB) { return ($Bytes / 1KB).ToString("0.0", $inv) + " KB" }
    return "$([int]$Bytes) B"
}

function Format-TruncatedText([string]$Text, [int]$Max = 96) {
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max - 1) + "..."
}

# 1. Parse Allure *-result.json files
$allureTests = @()
$allureFiles = Get-ChildItem -Path $AllureRoot -Recurse -Filter "*-result.json" -ErrorAction SilentlyContinue
foreach ($af in $allureFiles) {
    $t = Read-JsonSafe $af.FullName
    if ($null -eq $t) { continue }

    $suite = $null; $parentSuite = $null; $testClass = $null
    if ($t.labels) {
        foreach ($lbl in @($t.labels)) {
            if ($lbl.name -eq "suite" -and -not $suite) { $suite = [string]$lbl.value }
            elseif ($lbl.name -eq "parentSuite" -and -not $parentSuite) { $parentSuite = [string]$lbl.value }
            elseif ($lbl.name -eq "testClass" -and -not $testClass) { $testClass = [string]$lbl.value }
        }
    }
    if (-not $suite) { $suite = if ($testClass) { $testClass } elseif ($parentSuite) { $parentSuite } else { "General" } }

    $rawStatus = ([string]$t.status).ToLower()
    $bucket = switch ($rawStatus) {
        "passed"  { "passed" }
        "skipped" { "skipped" }
        "failed"  { "failed" }
        "broken"  { "failed" }
        default   { "skipped" }
    }

    $dur = 0.0
    if ($null -ne $t.start -and $null -ne $t.stop) {
        $dur = [math]::Max(0.0, [double]$t.stop - [double]$t.start)
    }

    $msg = if ($t.statusDetails -and $t.statusDetails.message) { [string]$t.statusDetails.message } else { "" }
    $trace = if ($t.statusDetails -and $t.statusDetails.trace) { [string]$t.statusDetails.trace } else { "" }

    $allureTests += [pscustomobject]@{
        Name     = [string]$t.name
        FullName = [string]$t.fullName
        Suite    = $suite
        Status   = $rawStatus
        Bucket   = $bucket
        DurMs    = $dur
        Message  = $msg
        Trace    = $trace
    }
}

$tTotal  = $allureTests.Count
$tPassed = @($allureTests | Where-Object { $_.Bucket -eq "passed" }).Count
$tFailed = @($allureTests | Where-Object { $_.Bucket -eq "failed" }).Count
$tSkip   = @($allureTests | Where-Object { $_.Bucket -eq "skipped" }).Count
$tDurMs  = ($allureTests | Measure-Object -Property DurMs -Sum).Sum
if ($null -eq $tDurMs) { $tDurMs = 0 }
$passPct = if ($tTotal -gt 0) { [math]::Round(($tPassed / $tTotal) * 100, 1) } else { 0 }

$circ     = 2 * [math]::PI * 38
$passDash = ($circ * ([double]$passPct / 100.0)).ToString("0.00", $inv)
$circStr  = $circ.ToString("0.00", $inv)

$suiteGroups = $allureTests | Group-Object -Property Suite | Sort-Object @{ Expression = { @($_.Group | Where-Object { $_.Bucket -eq "failed" }).Count }; Descending = $true }, Name
$suiteHtmlBlocks = @()
foreach ($sg in $suiteGroups) {
    $items = @($sg.Group | Sort-Object @{ Expression = { if ($_.Bucket -eq "failed") { 0 } elseif ($_.Bucket -eq "skipped") { 1 } else { 2 } } }, Name)
    $sPass = @($items | Where-Object { $_.Bucket -eq "passed" }).Count
    $sFail = @($items | Where-Object { $_.Bucket -eq "failed" }).Count
    $sSkip = @($items | Where-Object { $_.Bucket -eq "skipped" }).Count
    $sDur  = ($items | Measure-Object -Property DurMs -Sum).Sum
    if ($null -eq $sDur) { $sDur = 0 }
    $sTot  = $items.Count
    $sPct  = if ($sTot -gt 0) { [math]::Round(($sPass / $sTot) * 100, 1) } else { 0 }
    $openAttr = if ($sFail -gt 0) { " open" } else { "" }
    $statusTag = if ($sFail -gt 0) { "<span class='pill pill-fail'>$sFail failed</span>" } elseif ($sSkip -gt 0) { "<span class='pill pill-warn'>$sSkip skipped</span>" } else { "<span class='pill pill-pass'>$sPass / $sTot</span>" }

    $rows = @()
    foreach ($it in $items) {
        $pCls = if ($it.Bucket -eq "passed") { "pill-pass" } elseif ($it.Bucket -eq "failed") { "pill-fail" } else { "pill-warn" }
        $detail = ""
        if ($it.Message -or $it.Trace) {
            $detail = "<div class='err-box'><strong>$(ConvertTo-HtmlEncoded $it.Message)</strong>"
            if ($it.Trace) { $detail += "<pre>$(ConvertTo-HtmlEncoded (Format-TruncatedText $it.Trace 1600))</pre>" }
            $detail += "</div>"
        }
        $rows += "<tr class='t-row t-$($it.Bucket)'><td class='col-st'><span class='pill $pCls'>$(ConvertTo-HtmlEncoded $it.Status)</span></td><td class='col-name'>$(ConvertTo-HtmlEncoded $it.Name)$detail</td><td class='col-dur mono'>$(Format-Duration $it.DurMs)</td></tr>"
    }

    $suiteHtmlBlocks += @"
<details class="suite" data-pass="$sPass" data-fail="$sFail" data-skip="$sSkip"$openAttr>
  <summary>
    <div class="suite-title">$(ConvertTo-HtmlEncoded $sg.Name)</div>
    <div class="suite-meta">
      <div class="mini-bar"><span style="width:$($sPct.ToString('0.0', $inv))%"></span></div>
      <span class="mono muted">$(Format-Duration $sDur)</span>
      $statusTag
    </div>
  </summary>
  <table class="inner-table"><tbody>$($rows -join "`n")</tbody></table>
</details>
"@
}

$suitesRendered = if ($suiteHtmlBlocks.Count -gt 0) {
    $suiteHtmlBlocks -join "`n"
} else {
    "<div class='empty-state'>No Allure *-result.json files were found under $(ConvertTo-HtmlEncoded $AllureRoot).</div>"
}

# 2. Parse OpenCover XML
$seqVis = 0; $seqTot = 0; $brVis = 0; $brTot = 0
$covFiles = Get-ChildItem -Path "TestResults" -Recurse -Filter "coverage.opencover.xml" -ErrorAction SilentlyContinue
$covModuleRows = @()
foreach ($cf in $covFiles) {
    try {
        [xml]$cxml = Get-Content -Path $cf.FullName -Raw
        $sum = $cxml.CoverageSession.Summary
        if ($sum) {
            $seqVis += [int]$sum.visitedSequencePoints
            $seqTot += [int]$sum.numSequencePoints
            $brVis  += [int]$sum.visitedBranchPoints
            $brTot  += [int]$sum.numBranchPoints
        }
        foreach ($mod in @($cxml.CoverageSession.Modules.Module)) {
            if (-not $mod -or $mod.skippedDueTo) { continue }
            $ms = $mod.Summary
            if (-not $ms -or [int]$ms.numSequencePoints -eq 0) { continue }
            $mp = [math]::Round(([double]$ms.visitedSequencePoints / [double]$ms.numSequencePoints) * 100, 1)
            $mb = if ([int]$ms.numBranchPoints -gt 0) { [math]::Round(([double]$ms.visitedBranchPoints / [double]$ms.numBranchPoints) * 100, 1) } else { 0 }
            $covModuleRows += [pscustomobject]@{ Name = [string]$mod.ModuleName; LinePct = $mp; BrPct = $mb; Vis = [int]$ms.visitedSequencePoints; Tot = [int]$ms.numSequencePoints }
        }
    } catch { }
}
$linePct   = if ($seqTot -gt 0) { [math]::Round(($seqVis / $seqTot) * 100, 1) } else { 0 }
$branchPct = if ($brTot -gt 0)  { [math]::Round(($brVis / $brTot) * 100, 1) } else { 0 }

$covRowsHtml = if ($covModuleRows.Count -gt 0) {
    ($covModuleRows | Group-Object Name | ForEach-Object {
        $best = $_.Group | Sort-Object LinePct -Descending | Select-Object -First 1
        "<tr><td class='mono'>$(ConvertTo-HtmlEncoded $best.Name)</td><td>$($best.LinePct)%</td><td>$($best.BrPct)%</td><td class='mono muted'>$($best.Vis) / $($best.Tot)</td><td><div class='mini-bar wide'><span style='width:$($best.LinePct.ToString('0.0', $inv))%'></span></div></td></tr>"
    }) -join "`n"
} else {
    "<tr><td colspan='5' class='empty-state'>No OpenCover XML coverage file found in TestResults/.</td></tr>"
}

# 3. Parse GitHub Actions jobs (reports/gh-jobs.json)
$ghRunId   = if (Test-Path "reports/gh_run_id.txt") { (Get-Content "reports/gh_run_id.txt" -Raw).Trim() } else { "-" }
$ghJobsDoc = Read-JsonSafe "reports/gh-jobs.json"
$ghJobRows = @()
if ($ghJobsDoc -and $ghJobsDoc.jobs) {
    foreach ($j in @($ghJobsDoc.jobs)) {
        $conc = if ($j.conclusion) { [string]$j.conclusion } else { [string]$j.status }
        $pCls = if ($conc -eq "success") { "pill-pass" } elseif ($conc -eq "failure" -or $conc -eq "timed_out") { "pill-fail" } else { "pill-warn" }
        $jDur = "-"
        if ($j.started_at -and $j.completed_at) {
            try { $jDur = Format-Duration ([datetime]$j.completed_at - [datetime]$j.started_at).TotalMilliseconds } catch { }
        }
        $stepsText = if ($j.steps) {
            (@($j.steps | Where-Object { $_.conclusion -eq "success" }).Count).ToString() + " / " + @($j.steps).Count + " steps passed"
        } else { "-" }
        $ghJobRows += "<tr><td><strong>$(ConvertTo-HtmlEncoded $j.name)</strong></td><td><span class='pill $pCls'>$(ConvertTo-HtmlEncoded $conc)</span></td><td class='mono muted'>$jDur</td><td class='muted'>$(ConvertTo-HtmlEncoded $stepsText)</td></tr>"
    }
}
$ghJobsHtml = if ($ghJobRows.Count -gt 0) {
    $ghJobRows -join "`n"
} else {
    "<tr><td colspan='4' class='empty-state'>No GitHub Actions job summary (reports/gh-jobs.json) captured for this run.</td></tr>"
}

function Get-GhJobState([string]$Pattern) {
    if (-not ($ghJobsDoc -and $ghJobsDoc.jobs)) { return "neutral" }
    $job = @($ghJobsDoc.jobs) | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
    if (-not $job) { return "neutral" }
    $c = if ($job.conclusion) { ([string]$job.conclusion).ToLower() } else { ([string]$job.status).ToLower() }
    if ($c -eq "success") { return "pass" }
    if ($c -eq "failure" -or $c -eq "timed_out" -or $c -eq "cancelled") { return "fail" }
    return "warn"
}

# 4. Parse SonarQube summary (reports/sonar-summary.json)
$sonarDoc = Read-JsonSafe "reports/sonar-summary.json"
$sonarStatus = "NOT RUN"; $sonarCls = "pill-neutral"; $sonarCondHtml = ""; $sonarMetricsHtml = ""
if ($sonarDoc) {
    $qg = if ($sonarDoc.qualityGate -and $sonarDoc.qualityGate.projectStatus) { $sonarDoc.qualityGate.projectStatus } else { $null }
    if ($qg) {
        $sonarStatus = [string]$qg.status
        $sonarCls = if ($sonarStatus -eq "OK") { "pill-pass" } else { "pill-fail" }
        $conds = @($qg.conditions)
        if ($conds.Count -gt 0) {
            $sonarCondHtml = ($conds | ForEach-Object {
                $cCls = if ($_.status -eq "OK") { "pill-pass" } else { "pill-fail" }
                "<tr><td class='mono'>$(ConvertTo-HtmlEncoded $_.metricKey)</td><td><span class='pill $cCls'>$(ConvertTo-HtmlEncoded $_.status)</span></td><td class='mono'>$(ConvertTo-HtmlEncoded $_.actualValue)</td><td class='mono muted'>$(ConvertTo-HtmlEncoded $_.comparator) $(ConvertTo-HtmlEncoded $_.errorThreshold)</td></tr>"
            }) -join "`n"
        }
    }
    if ($sonarDoc.measures -and $sonarDoc.measures.component -and $sonarDoc.measures.component.measures) {
        $sonarMetricsHtml = (@($sonarDoc.measures.component.measures) | ForEach-Object {
            "<div class='mini-stat'><div class='mini-label'>$(ConvertTo-HtmlEncoded ($_.metric -replace '_',' '))</div><div class='mini-val mono'>$(ConvertTo-HtmlEncoded $_.value)</div></div>"
        }) -join "`n"
    }
}
if (-not $sonarCondHtml) {
    $sonarCondHtml = "<tr><td colspan='4' class='empty-state'>No SonarQube Quality Gate conditions captured for this run.</td></tr>"
}

# 5. Parse Trivy FS & Image JSON
function Get-TrivySummary([string]$Path, [string]$Label) {
    $doc = Read-JsonSafe $Path
    $counts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; Misconfig = 0; Secrets = 0 }
    $items = @()
    if ($doc -and $doc.Results) {
        foreach ($r in @($doc.Results)) {
            if ($r.Vulnerabilities) {
                foreach ($v in @($r.Vulnerabilities)) {
                    $sev = ([string]$v.Severity).ToUpper()
                    if ($counts.ContainsKey($sev)) { $counts[$sev]++ }
                    $items += [pscustomobject]@{
                        Source   = "$Label $dot $($r.Target)"
                        Id       = [string]$v.VulnerabilityID
                        Package  = "$($v.PkgName) $($v.InstalledVersion)"
                        Fixed    = if ($v.FixedVersion) { [string]$v.FixedVersion } else { "-" }
                        Severity = $sev
                    }
                }
            }
            if ($r.Misconfigurations) { $counts.Misconfig += @($r.Misconfigurations).Count }
            if ($r.Secrets)           { $counts.Secrets   += @($r.Secrets).Count }
        }
    }
    return [pscustomobject]@{ Present = ($null -ne $doc); Counts = $counts; Items = $items }
}

$trivyFs  = Get-TrivySummary "reports/trivy-fs.json" "FS"
$trivyImg = Get-TrivySummary "reports/trivy-image.json" "Image"

# 6. Parse Grype, Scout, Syft SBOM, Dive
$grypeDoc = Read-JsonSafe "reports/grype.json"
$grypeCrit = 0; $grypeHigh = 0; $grypeTotal = 0
if ($grypeDoc -and $grypeDoc.matches) {
    $grypeTotal = @($grypeDoc.matches).Count
    foreach ($m in @($grypeDoc.matches)) {
        $sev = ([string]$m.vulnerability.severity).ToUpper()
        if ($sev -eq "CRITICAL") { $grypeCrit++ }
        elseif ($sev -eq "HIGH") { $grypeHigh++ }
    }
}

$scoutDoc   = Read-JsonSafe "reports/docker-scout.sarif"
$scoutCount = if ($scoutDoc -and $scoutDoc.runs -and $scoutDoc.runs[0].results) { @($scoutDoc.runs[0].results).Count } else { 0 }

$sbomDoc        = Read-JsonSafe "reports/sbom.cdx.json"
$sbomComponents = if ($sbomDoc -and $sbomDoc.components) { @($sbomDoc.components).Count } else { 0 }

$diveDoc = Read-JsonSafe "reports/dive.json"
$diveEffText = "-"; $diveSizeText = "-"; $diveWasteText = "-"; $diveLayersHtml = ""
if ($diveDoc -and $diveDoc.image) {
    $effPct        = [math]::Round([double]$diveDoc.image.efficiencyScore * 100, 1)
    $diveEffText   = "$effPct%"
    $diveSizeText  = Format-Bytes ([double]$diveDoc.image.sizeBytes)
    $diveWasteText = Format-Bytes ([double]$diveDoc.image.inefficientBytes)
    if ($diveDoc.layer) {
        $layers = @($diveDoc.layer)
        $maxSz  = ($layers | Measure-Object -Property sizeBytes -Maximum).Maximum
        if ($null -eq $maxSz -or $maxSz -le 0) { $maxSz = 1 }
        $diveLayersHtml = ($layers | Select-Object -First 10 | ForEach-Object {
            $w        = [math]::Round(([double]$_.sizeBytes / [double]$maxSz) * 100, 1)
            $cmdClean = Format-TruncatedText (([string]$_.command) -replace '^#\([^)]+\)\s*','') 82
            "<tr><td class='mono muted'>#$($_.index)</td><td class='mono'>$(ConvertTo-HtmlEncoded $cmdClean)</td><td class='mono' style='white-space:nowrap'>$(Format-Bytes ([double]$_.sizeBytes))</td><td><div class='mini-bar wide'><span style='width:$($w.ToString('0.0', $inv))%'></span></div></td></tr>"
        }) -join "`n"
    }
}
if (-not $diveLayersHtml) {
    $diveLayersHtml = "<tr><td colspan='4' class='empty-state'>No Dive layer report (reports/dive.json) captured for this run.</td></tr>"
}

$sevRank = @{ "CRITICAL" = 0; "HIGH" = 1; "MEDIUM" = 2; "LOW" = 3 }
$allFindings = @($trivyImg.Items + $trivyFs.Items) |
    Sort-Object @{ Expression = { if ($sevRank.ContainsKey($_.Severity)) { $sevRank[$_.Severity] } else { 9 } } }, Id |
    Select-Object -First 60

$findingRowsHtml = if ($allFindings.Count -gt 0) {
    ($allFindings | ForEach-Object {
        $bCls = if ($_.Severity -eq "CRITICAL") { "pill-fail" } elseif ($_.Severity -eq "HIGH") { "pill-warn" } else { "pill-neutral" }
        "<tr><td><span class='pill $bCls'>$(ConvertTo-HtmlEncoded $_.Severity)</span></td><td class='mono'>$(ConvertTo-HtmlEncoded $_.Id)</td><td>$(ConvertTo-HtmlEncoded $_.Package)</td><td class='mono'>$(ConvertTo-HtmlEncoded $_.Fixed)</td><td class='muted'>$(ConvertTo-HtmlEncoded $_.Source)</td></tr>"
    }) -join "`n"
} else {
    "<tr><td colspan='5' class='empty-state'>Zero fixable HIGH/CRITICAL vulnerabilities reported by Trivy.</td></tr>"
}

$nugetText = if (Test-Path "reports/nuget-audit.txt") { Get-Content "reports/nuget-audit.txt" -Raw } else { "No NuGet vulnerability audit output found." }

# 7. Build Live End-to-End Pipeline SVG Diagram
function New-PipeNode(
    [double]$X, [double]$Y, [double]$W, [double]$H,
    [string]$Tag, [string]$Title, [string]$Sub,
    [string]$State = "neutral", [string]$Href = ""
) {
    $c = switch ($State) {
        "pass"  { @{ Stroke = "#A7CDB7"; Bar = "#2F7D57"; Fill = "#FFFFFF"; Dot = "#2F7D57" } }
        "warn"  { @{ Stroke = "#E4C796"; Bar = "#B4690E"; Fill = "#FFFCF7"; Dot = "#B4690E" } }
        "fail"  { @{ Stroke = "#E3A7A7"; Bar = "#C93B3B"; Fill = "#FFF8F8"; Dot = "#C93B3B" } }
        default { @{ Stroke = "#D5DCD2"; Bar = "#9BA79E"; Fill = "#FAFBF9"; Dot = "#9BA79E" } }
    }
    $ty1  = ($Y + $(if ($H -lt 56) { 15 } else { 17 })).ToString($inv)
    $ty2  = ($Y + $(if ($H -lt 56) { 30 } else { 33 })).ToString($inv)
    $ty3  = ($Y + $(if ($H -lt 56) { 43 } else { 47 })).ToString($inv)
    $tx   = ($X + 13).ToString($inv)
    $dx   = ($X + $W - 11).ToString($inv)
    $dy   = ($Y + 13).ToString($inv)
    $sx   = $X.ToString($inv)
    $sy   = $Y.ToString($inv)
    $sw   = $W.ToString($inv)
    $sh   = $H.ToString($inv)
    $barH = ($H - 12).ToString($inv)
    $barY = ($Y + 6).ToString($inv)
    $barX = ($X + 1.5).ToString($inv)

    $node = @"
<g class="pnode">
  <rect x="$sx" y="$sy" width="$sw" height="$sh" rx="7" fill="$($c.Fill)" stroke="$($c.Stroke)" stroke-width="1.2"/>
  <rect x="$barX" y="$barY" width="3.5" height="$barH" rx="1.75" fill="$($c.Bar)"/>
  <circle cx="$dx" cy="$dy" r="3.5" fill="$($c.Dot)"/>
  <text x="$tx" y="$ty1" font-size="9" font-weight="600" fill="#5C6B61" letter-spacing="0.04em">$(ConvertTo-HtmlEncoded $Tag)</text>
  <text x="$tx" y="$ty2" font-size="11.5" font-weight="700" fill="#28342C">$(ConvertTo-HtmlEncoded $Title)</text>
  <text x="$tx" y="$ty3" font-size="9.5" fill="#5C6B61">$(ConvertTo-HtmlEncoded $Sub)</text>
</g>
"@
    if ($Href) { return "<a href=`"$Href`">$node</a>" }
    return $node
}

$stJenkins = if ($BuildNumber -ne "local") { "pass" } else { "neutral" }
$stGhaLin  = Get-GhJobState "Secrets|SAST|Dockerfile|Lint"
$stGhaWin  = Get-GhJobState "Windows|Roslyn|xUnit"
if ($stGhaWin -eq "neutral" -and $tTotal -gt 0) {
    $stGhaWin = if ($tFailed -eq 0) { "pass" } else { "fail" }
}
$stSonar = if ($sonarStatus -eq "OK") { "pass" } elseif ($sonarStatus -eq "ERROR") { "fail" } else { "neutral" }
$stLocal = if ($trivyFs.Counts.CRITICAL -gt 0 -or $trivyFs.Counts.Secrets -gt 0) { "fail" } elseif ($trivyFs.Counts.HIGH -gt 0) { "warn" } elseif ($trivyFs.Present -or (Test-Path "reports/nuget-audit.txt")) { "pass" } else { "neutral" }
$stBuild = if ($trivyImg.Present -or $diveDoc -or $sbomDoc) { "pass" } else { "neutral" }
$stTest  = if ($trivyImg.Present -or $diveDoc) { "pass" } else { "neutral" }
$stGate  = if ($trivyImg.Counts.CRITICAL -gt 0) { "fail" } elseif ($trivyImg.Counts.HIGH -gt 0) { "warn" } elseif ($trivyImg.Present) { "pass" } else { "neutral" }
$stPush  = if ($scoutDoc -or $sbomDoc) { "pass" } else { "neutral" }
$stFinal = if ($grypeCrit -gt 0) { "fail" } elseif ($grypeHigh -gt 0 -or $scoutCount -gt 0) { "warn" } elseif ($sbomDoc -or $grypeDoc -or $diveDoc -or $scoutDoc) { "pass" } else { "neutral" }

$sonarSub = if ($sonarStatus -ne "NOT RUN") { "QG: $sonarStatus" } else { "Analysis & Quality Gate" }
$winSub   = if ($tTotal -gt 0) { "Roslyn $dot $tPassed/$tTotal Allure" } else { "Roslyn $dot xUnit $dot Allure" }

$pipelineSvg = @"
<svg class="pipe-svg" viewBox="0 0 1100 326" width="100%" role="img" aria-label="AegisX 12-stage CI/CD DevSecOps pipeline diagram">
  <defs>
    <marker id="pipe-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
      <path d="M0,0.5 L6.5,3.5 L0,6.5 z" fill="#8C9990"/>
    </marker>
  </defs>

  <!-- GitHub Actions cloud container -->
  <rect x="330" y="14" width="254" height="156" rx="10" fill="#F4F7F4" stroke="#C7D0C2" stroke-width="1.2" stroke-dasharray="4 3"/>
  <text x="457" y="30" text-anchor="middle" font-size="9.5" font-weight="700" fill="#5C6B61" letter-spacing="0.04em">GITHUB ACTIONS CLOUD (STAGE 3)</text>
  <text x="457" y="186" text-anchor="middle" font-size="9" fill="#6C7871">Artifacts fetched: allure-results &#183; OpenCover XML &#183; TRX</text>

  <!-- Row 1 Connectors (left to right) -->
  <line x1="148" y1="92" x2="169" y2="92" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <path d="M306,92 L320,92 L320,67 L343,67" fill="none" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <path d="M320,92 L320,129 L343,129" fill="none" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <path d="M570,67 L594,67 L594,92 L611,92" fill="none" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <path d="M570,129 L594,129 L594,92" fill="none" stroke="#8C9990" stroke-width="1.4"/>
  <line x1="758" y1="92" x2="779" y2="92" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <line x1="924" y1="92" x2="945" y2="92" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>

  <!-- Vertical turn connector Row 1 -> Row 2 -->
  <line x1="1015" y1="122" x2="1015" y2="213" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>

  <!-- Row 2 Connectors (right to left) -->
  <line x1="946" y1="245" x2="925" y2="245" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <line x1="780" y1="245" x2="759" y2="245" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <line x1="612" y1="245" x2="591" y2="245" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <line x1="394" y1="245" x2="373" y2="245" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>
  <line x1="196" y1="245" x2="175" y2="245" stroke="#8C9990" stroke-width="1.4" marker-end="url(#pipe-arrow)"/>

  <!-- Row 1 Nodes -->
  $(New-PipeNode 16  62 132 60 "TRIGGER"   "GitHub Push"          "AbhayBR27/AegisX"                       "pass"     "#pipeline")
  $(New-PipeNode 170 62 136 60 "STAGE 1-2" "Jenkins Trigger"      "Checkout + Dispatch"                    $stJenkins "#pipeline")
  $(New-PipeNode 344 41 226 52 "LINUX JOB" "ubuntu-latest"        "Gitleaks $dot Hadolint $dot Semgrep"    $stGhaLin  "#pipeline")
  $(New-PipeNode 344 103 226 52 "WIN JOB"  "windows-latest"       $winSub                                  $stGhaWin  "#allure")
  $(New-PipeNode 612 62 146 60 "STAGE 4"   "SonarQube + QG"       $sonarSub                                $stSonar   "#quality")
  $(New-PipeNode 780 62 144 60 "STAGE 5"   "Local Security"       "NuGet $dot Trivy FS"                    $stLocal   "#security")
  $(New-PipeNode 946 62 138 60 "STAGE 6"   "Docker Build"         "Multi-stage Core"                       $stBuild   "#container")

  <!-- Row 2 Nodes (right to left) -->
  $(New-PipeNode 946 214 138 62 "STAGE 7"  "Test in Docker"       "Smoke $dot Non-Root"                    $stTest    "#container")
  $(New-PipeNode 780 214 144 62 "STAGE 8"  "Pre-Push Gate"        "Trivy Image (C=0)"                      $stGate    "#security")
  $(New-PipeNode 612 214 146 62 "STAGE 9"  "Docker Hub"           "abhaybr/aegisx-backend"                 $stPush    "#container")
  $(New-PipeNode 394 214 196 62 "STAGE 10" "Final Build Analysis" "Scout $dot Syft $dot Grype $dot Dive"   $stFinal   "#security")
  $(New-PipeNode 196 214 176 62 "STAGE 11" "Unified Report"       "Allure + Security HTML"                 "pass"     "#allure")
  $(New-PipeNode 16  214 158 62 "STAGE 12 $dot DELIVERY" "PDF Email & Sidebar" "HTML $dot PDF $dot Gmail SMTP" $stJenkins "#diagram")

  <!-- Legend -->
  <g transform="translate(16, 304)">
    <circle cx="5" cy="4" r="4" fill="#2F7D57"/><text x="15" y="7.5" font-size="10" fill="#5C6B61">Passed / Active</text>
    <circle cx="116" cy="4" r="4" fill="#B4690E"/><text x="126" y="7.5" font-size="10" fill="#5C6B61">Warnings / Findings</text>
    <circle cx="246" cy="4" r="4" fill="#C93B3B"/><text x="256" y="7.5" font-size="10" fill="#5C6B61">Failed / Blocked</text>
    <circle cx="358" cy="4" r="4" fill="#9BA79E"/><text x="368" y="7.5" font-size="10" fill="#5C6B61">Not Captured (Local Preview)</text>
    <text x="1068" y="7.5" text-anchor="end" font-size="10" fill="#6C7871">Click any stage node to jump to its section</text>
  </g>
</svg>
"@

$overallOk    = ($tFailed -eq 0 -and $trivyImg.Counts.CRITICAL -eq 0 -and ($sonarStatus -eq "OK" -or $sonarStatus -eq "NOT RUN"))
$overallLabel = if ($overallOk) { "PASSED" } else { "REVIEW REQUIRED" }
$overallPill  = if ($overallOk) { "pill-pass" } else { "pill-fail" }
$timestamp    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss zzz")

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AegisX Build Report #$(ConvertTo-HtmlEncoded $BuildNumber)</title>
<style>
  :root {
    --bg: #f5f7f3;
    --surface: #ffffff;
    --surface-sub: #ecf0e9;
    --surface-soft: #f9faf8;
    --border: #dde3d9;
    --border-strong: #c7d0c2;
    --ink: #28342c;
    --ink-2: #435248;
    --muted: #5c6b61;
    --accent: #2f7d57;
    --accent-soft: #e6f2ec;
    --pass-bg: #e6f2ec;
    --pass-fg: #216343;
    --fail-bg: #fbeaea;
    --fail-fg: #a12c2c;
    --warn-bg: #fdf3e3;
    --warn-fg: #8f5309;
    --neutral-bg: #edf0eb;
    --neutral-fg: #515f56;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .topbar { position: sticky; top: 0; z-index: 20; background: var(--surface); border-bottom: 1px solid var(--border); }
  .topbar-inner {
    max-width: 1180px; margin: 0 auto; padding: 12px 24px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
  .brand-mark { width: 10px; height: 10px; border-radius: 3px; background: var(--accent); display: inline-block; }
  .nav { display: flex; flex-wrap: wrap; gap: 15px; }
  .nav a { color: var(--ink-2); text-decoration: none; font-size: 13px; font-weight: 500; }
  .nav a:hover { color: var(--accent); }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 26px 24px 64px; }
  .hero {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 22px 24px; margin-bottom: 16px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px;
  }
  .hero h1 { margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; }
  .hero-meta { margin-top: 8px; font-size: 12.5px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 6px 18px; }
  .mono { font-family: ui-monospace, SFMono-Regular, "Cascadia Code", Consolas, monospace; font-size: 12.5px; }
  .muted { color: var(--muted); }
  .pill {
    display: inline-flex; align-items: center; padding: 3px 9px; border-radius: 999px;
    font-size: 11.5px; font-weight: 600; letter-spacing: 0.02em; white-space: nowrap;
  }
  .pill-lg { padding: 6px 14px; font-size: 12px; letter-spacing: 0.05em; }
  .pill-pass { background: var(--pass-bg); color: var(--pass-fg); }
  .pill-fail { background: var(--fail-bg); color: var(--fail-fg); }
  .pill-warn { background: var(--warn-bg); color: var(--warn-fg); }
  .pill-neutral { background: var(--neutral-bg); color: var(--neutral-fg); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 18px 20px; display: flex; justify-content: space-between; align-items: center; gap: 12px;
  }
  .kpi-label { font-size: 11.5px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .kpi-val { font-size: 25px; font-weight: 700; letter-spacing: -0.02em; margin: 4px 0 2px; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 12.5px; color: var(--ink-2); }
  .bar { height: 6px; width: 100%; background: var(--neutral-bg); border-radius: 999px; overflow: hidden; margin-top: 10px; }
  .bar > span { display: block; height: 100%; background: var(--accent); border-radius: 999px; }
  .section {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 20px 24px; margin-bottom: 16px;
  }
  .section-header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 10px;
    padding-bottom: 12px; border-bottom: 1px solid var(--border); margin-bottom: 16px;
  }
  .section-num { font-size: 11.5px; font-weight: 700; color: var(--accent); letter-spacing: 0.06em; margin-right: 8px; }
  .section h2 { margin: 0; font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
  .section-sub { font-size: 12.5px; color: var(--muted); }
  .pipe-wrap { overflow-x: auto; padding-bottom: 4px; }
  .pipe-svg { display: block; min-width: 820px; height: auto; }
  .pipe-svg a { text-decoration: none; }
  .pipe-svg a:hover .pnode rect:first-child { stroke: #2f7d57; stroke-width: 1.8; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left; font-size: 11.5px; font-weight: 600; text-transform: uppercase;
    letter-spacing: 0.04em; color: var(--muted); padding: 9px 10px;
    border-bottom: 1px solid var(--border); background: var(--surface-soft);
  }
  td { padding: 10px; border-bottom: 1px solid #eef1ec; vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .empty-state { text-align: center; color: var(--muted); padding: 20px; font-size: 13px; }
  .filter-box > input[type="radio"] { position: absolute; opacity: 0; pointer-events: none; }
  .filter-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .filter-pills label {
    padding: 5px 12px; border: 1px solid var(--border); border-radius: 999px;
    font-size: 12.5px; font-weight: 500; color: var(--ink-2); cursor: pointer;
    background: var(--surface); user-select: none;
  }
  .filter-pills label:hover { border-color: var(--border-strong); color: var(--ink); }
  #tf-all:checked ~ .filter-pills label[for="tf-all"],
  #tf-pass:checked ~ .filter-pills label[for="tf-pass"],
  #tf-fail:checked ~ .filter-pills label[for="tf-fail"],
  #tf-skip:checked ~ .filter-pills label[for="tf-skip"] {
    background: var(--accent-soft); color: var(--accent); border-color: #a7cdb7; font-weight: 600;
  }
  #tf-pass:checked ~ .suite-list .t-row:not(.t-passed) { display: none; }
  #tf-fail:checked ~ .suite-list .t-row:not(.t-failed) { display: none; }
  #tf-skip:checked ~ .suite-list .t-row:not(.t-skipped) { display: none; }
  #tf-pass:checked ~ .suite-list details.suite[data-pass="0"] { display: none; }
  #tf-fail:checked ~ .suite-list details.suite[data-fail="0"] { display: none; }
  #tf-skip:checked ~ .suite-list details.suite[data-skip="0"] { display: none; }
  details.suite { border: 1px solid var(--border); border-radius: 8px; margin-bottom: 8px; background: var(--surface); overflow: hidden; }
  details.suite summary {
    list-style: none; padding: 11px 14px; display: flex; flex-wrap: wrap;
    justify-content: space-between; align-items: center; gap: 10px;
    cursor: pointer; background: var(--surface-soft);
  }
  details.suite summary::-webkit-details-marker { display: none; }
  details.suite summary:hover { background: var(--surface-sub); }
  .suite-title { font-weight: 600; font-size: 13.5px; }
  .suite-meta { display: flex; align-items: center; gap: 12px; }
  .mini-bar { width: 72px; height: 5px; background: var(--neutral-bg); border-radius: 999px; overflow: hidden; }
  .mini-bar.wide { width: 110px; }
  .mini-bar > span { display: block; height: 100%; background: var(--accent); }
  .inner-table td { padding: 8px 14px; border-bottom: 1px solid #f0f3ee; font-size: 12.5px; }
  .col-st { width: 88px; }
  .col-dur { width: 92px; text-align: right; color: var(--muted); white-space: nowrap; }
  .err-box { margin-top: 6px; padding: 8px 10px; background: var(--fail-bg); border-radius: 6px; color: var(--fail-fg); font-size: 12px; }
  .err-box pre, .code-block {
    margin: 8px 0 0; padding: 12px; background: var(--surface-soft); border: 1px solid var(--border);
    border-radius: 6px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px;
    color: var(--ink); overflow-x: auto; white-space: pre-wrap; word-break: break-word;
  }
  .mini-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-bottom: 16px; }
  .mini-stat { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; background: var(--surface-soft); }
  .mini-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .mini-val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  details.fold > summary { cursor: pointer; font-weight: 600; font-size: 13px; color: var(--accent); padding: 6px 0; }
  .footer { text-align: center; font-size: 12px; color: var(--muted); margin-top: 28px; }
  @media print {
    .topbar, .filter-pills { display: none; }
    body { background: #fff; }
    .section, .hero, .kpi { break-inside: avoid; }
    .pipe-svg { min-width: 0; }
  }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand"><span class="brand-mark"></span> AegisX Release Report</div>
    <nav class="nav">
      <a href="#diagram">Diagram</a>
      <a href="#pipeline">Cloud CI</a>
      <a href="#allure">Tests</a>
      <a href="#quality">Quality</a>
      <a href="#security">Security</a>
      <a href="#container">Container</a>
      <a href="#nuget">NuGet</a>
    </nav>
  </div>
</header>

<main class="wrap">
  <section class="hero">
    <div>
      <h1>CI/CD Verification &amp; Security Report</h1>
      <div class="hero-meta">
        <span>Build <strong>#$(ConvertTo-HtmlEncoded $BuildNumber)</strong></span>
        <span>Branch: <span class="mono">$(ConvertTo-HtmlEncoded $Branch)</span></span>
        <span>Image: <span class="mono">$(ConvertTo-HtmlEncoded $ImageTag)</span></span>
        <span>GitHub Run: <span class="mono">$(ConvertTo-HtmlEncoded $ghRunId)</span></span>
        <span>Generated: $(ConvertTo-HtmlEncoded $timestamp)</span>
      </div>
    </div>
    <span class="pill pill-lg $overallPill">$overallLabel</span>
  </section>

  <section class="kpi-grid">
    <div class="kpi">
      <div>
        <div class="kpi-label">Allure Test Suite</div>
        <div class="kpi-val">$tPassed / $tTotal</div>
        <div class="kpi-sub">$passPct% passed &middot; $tFailed failed &middot; $(Format-Duration $tDurMs)</div>
      </div>
      <svg width="82" height="82" viewBox="0 0 96 96" aria-hidden="true">
        <circle cx="48" cy="48" r="38" fill="none" stroke="#e9ede7" stroke-width="9"></circle>
        <circle cx="48" cy="48" r="38" fill="none" stroke="#2f7d57" stroke-width="9"
                stroke-dasharray="$passDash $circStr" stroke-linecap="butt" transform="rotate(-90 48 48)"></circle>
        <text x="48" y="52" text-anchor="middle" font-size="14" font-weight="700" fill="#28342c">$passPct%</text>
      </svg>
    </div>
    <div class="kpi" style="display:block">
      <div class="kpi-label">Code Coverage (OpenCover)</div>
      <div class="kpi-val">$linePct%</div>
      <div class="kpi-sub">Branch: $branchPct% ($seqVis / $seqTot pts)</div>
      <div class="bar"><span style="width:$($linePct.ToString('0.0', $inv))%"></span></div>
    </div>
    <div class="kpi" style="display:block">
      <div class="kpi-label">SonarQube &amp; Image CVEs</div>
      <div class="kpi-val">$($trivyImg.Counts.CRITICAL) / $($trivyImg.Counts.HIGH)</div>
      <div class="kpi-sub">Fixable Crit / High &middot; QG: <span class="pill $sonarCls">$(ConvertTo-HtmlEncoded $sonarStatus)</span></div>
    </div>
    <div class="kpi" style="display:block">
      <div class="kpi-label">SBOM &amp; Image Efficiency</div>
      <div class="kpi-val">$diveEffText</div>
      <div class="kpi-sub">$sbomComponents SBOM pkgs &middot; Size: $diveSizeText</div>
    </div>
  </section>

  <section class="section" id="diagram">
    <div class="section-header">
      <h2><span class="section-num">01</span>End-to-End Pipeline Diagram</h2>
      <span class="section-sub">Option B flow: GitHub &rarr; Jenkins &rarr; GitHub Actions &rarr; SonarQube &rarr; Security &rarr; Docker &rarr; Docker Hub &rarr; Final Analysis &rarr; Report &amp; PDF Email</span>
    </div>
    <div class="pipe-wrap">
      $pipelineSvg
    </div>
  </section>

  <section class="section" id="pipeline">
    <div class="section-header">
      <h2><span class="section-num">02</span>Cloud Checks (GitHub Actions)</h2>
      <span class="section-sub">Gitleaks, Hadolint, Semgrep CE &amp; native Windows build/tests</span>
    </div>
    <table>
      <thead><tr><th>Workflow Job</th><th>Result</th><th>Duration</th><th>Steps</th></tr></thead>
      <tbody>$ghJobsHtml</tbody>
    </table>
  </section>

  <section class="section" id="allure">
    <div class="section-header">
      <h2><span class="section-num">03</span>Allure Test Execution Report</h2>
      <span class="section-sub">Zero-JS status filters &middot; Click any suite row to expand tests</span>
    </div>
    <div class="filter-box">
      <input type="radio" name="tf" id="tf-all" checked>
      <input type="radio" name="tf" id="tf-pass">
      <input type="radio" name="tf" id="tf-fail">
      <input type="radio" name="tf" id="tf-skip">
      <div class="filter-pills">
        <label for="tf-all">All ($tTotal)</label>
        <label for="tf-pass">Passed ($tPassed)</label>
        <label for="tf-fail">Failed ($tFailed)</label>
        <label for="tf-skip">Skipped ($tSkip)</label>
      </div>
      <div class="suite-list">
        $suitesRendered
      </div>
    </div>
  </section>

  <section class="section" id="quality">
    <div class="section-header">
      <h2><span class="section-num">04</span>Code Quality &amp; Coverage</h2>
      <span class="section-sub">SonarQube Quality Gate &amp; OpenCover assembly breakdown</span>
    </div>
    $(if ($sonarMetricsHtml) { "<div class='mini-grid'>$sonarMetricsHtml</div>" } else { "" })
    <table style="margin-bottom:18px">
      <thead><tr><th>Quality Gate Condition</th><th>Status</th><th>Actual</th><th>Threshold</th></tr></thead>
      <tbody>$sonarCondHtml</tbody>
    </table>
    <table>
      <thead><tr><th>Assembly</th><th>Line</th><th>Branch</th><th>Sequence Points</th><th>Coverage</th></tr></thead>
      <tbody>$covRowsHtml</tbody>
    </table>
  </section>

  <section class="section" id="security">
    <div class="section-header">
      <h2><span class="section-num">05</span>Security &amp; Supply Chain Matrix</h2>
      <span class="section-sub">Multi-engine cross-verification across Trivy, Grype, Docker Scout &amp; Syft</span>
    </div>
    <table style="margin-bottom:16px">
      <thead><tr><th>Tool</th><th>Scope</th><th>Summary</th><th>Artifact</th></tr></thead>
      <tbody>
        <tr><td><strong>Trivy Filesystem</strong></td><td>Repo, IaC &amp; Secrets</td><td>Crit: $($trivyFs.Counts.CRITICAL), High: $($trivyFs.Counts.HIGH), Secrets: $($trivyFs.Counts.Secrets), Misconfig: $($trivyFs.Counts.Misconfig)</td><td class="mono muted">reports/trivy-fs.json</td></tr>
        <tr><td><strong>Trivy Image</strong></td><td>Final Container</td><td>Crit: $($trivyImg.Counts.CRITICAL), High: $($trivyImg.Counts.HIGH) (fixable)</td><td class="mono muted">reports/trivy-image.json</td></tr>
        <tr><td><strong>Grype</strong></td><td>Independent CVE Cross-Check</td><td>Fixable: $grypeTotal (Crit: $grypeCrit, High: $grypeHigh)</td><td class="mono muted">reports/grype.json</td></tr>
        <tr><td><strong>Docker Scout</strong></td><td>Live Docker Hub Image</td><td>SARIF findings: $scoutCount</td><td class="mono muted">reports/docker-scout.sarif</td></tr>
        <tr><td><strong>Syft SBOM</strong></td><td>CycloneDX Inventory</td><td>$sbomComponents packages indexed</td><td class="mono muted">reports/sbom.cdx.json</td></tr>
      </tbody>
    </table>
    <details class="fold">
      <summary>Inspect Trivy vulnerability findings ($($allFindings.Count) shown, sorted by severity)</summary>
      <table style="margin-top:10px">
        <thead><tr><th>Severity</th><th>Advisory</th><th>Package</th><th>Fixed In</th><th>Source</th></tr></thead>
        <tbody>$findingRowsHtml</tbody>
      </table>
    </details>
  </section>

  <section class="section" id="container">
    <div class="section-header">
      <h2><span class="section-num">06</span>Container Layer Analysis (Dive)</h2>
      <span class="section-sub">Size: $diveSizeText &middot; Wasted: $diveWasteText &middot; Efficiency: $diveEffText</span>
    </div>
    <table>
      <thead><tr><th>Layer</th><th>Command</th><th>Size</th><th>Share</th></tr></thead>
      <tbody>$diveLayersHtml</tbody>
    </table>
  </section>

  <section class="section" id="nuget">
    <div class="section-header">
      <h2><span class="section-num">07</span>NuGet Dependency Audit</h2>
      <span class="section-sub">Output of dotnet list package --vulnerable --include-transitive</span>
    </div>
    <pre class="code-block">$(ConvertTo-HtmlEncoded $nugetText)</pre>
  </section>

  <footer class="footer">AegisX CI/CD Pipeline &middot; Self-contained zero-JS report &middot; Generated &amp; Emailed as PDF by Jenkins</footer>
</main>
</body>
</html>
"@

$outDir = Split-Path -Parent $OutputPath
if (-not $outDir) { $outDir = "." }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$fullPath = Join-Path (Resolve-Path -Path $outDir).Path (Split-Path -Leaf $OutputPath)
[System.IO.File]::WriteAllText($fullPath, $html, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "AegisX unified report generated: $fullPath ($tTotal Allure tests indexed)"