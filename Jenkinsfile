pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    environment {
        GITHUB_OWNER    = "AbhayBR27"
        GITHUB_REPO     = "AegisX"
        GITHUB_WORKFLOW = "aegisx-ci.yml"
        GIT_BRANCH      = "main"

        SONAR_HOST_URL    = "http://localhost:9000"
        SONAR_PROJECT_KEY = "aegisx-backend"

        DOCKER_IMAGE = "abhaybr/aegisx-backend"
        IMAGE_TAG    = "build-${env.BUILD_NUMBER}"

        GITHUB_PAT  = credentials('github-pat')
        SONAR_TOKEN = credentials('sonar-token')
        DOCKERHUB   = credentials('dockerhub-creds')

        GMAIL_SMTP      = credentials('gmail-smtp-creds')
        REPORT_EMAIL_TO = "" // Leave empty to email your own GMAIL_SMTP address
    }

    stages {

        stage('1. Checkout') {
            steps {
                checkout scm
                powershell '''
                    Remove-Item -Recurse -Force reports -ErrorAction SilentlyContinue
                    New-Item -ItemType Directory -Force -Path reports | Out-Null
                '''
            }
        }

        stage('2. Trigger GitHub Actions') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

                    $headers = @{
                        "Accept"               = "application/vnd.github+json"
                        "Authorization"        = "Bearer $env:GITHUB_PAT"
                        "X-GitHub-Api-Version" = "2026-03-10"
                        "User-Agent"           = "AegisX-Jenkins"
                    }

                    $body = @{
                        ref                 = $env:GIT_BRANCH
                        return_run_details  = $true
                        inputs              = @{
                            triggered_by  = "jenkins"
                            jenkins_build = $env:BUILD_NUMBER
                        }
                    } | ConvertTo-Json -Depth 4

                    $uri = "https://api.github.com/repos/$env:GITHUB_OWNER/$env:GITHUB_REPO/actions/workflows/$env:GITHUB_WORKFLOW/dispatches"
                    Write-Host "Dispatching GitHub Actions workflow: $uri"
                    $resp = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -Body $body -ContentType "application/json"

                    $runId = $resp.workflow_run_id
                    if (-not $runId) {
                        Start-Sleep -Seconds 5
                        $runsUri = "https://api.github.com/repos/$env:GITHUB_OWNER/$env:GITHUB_REPO/actions/workflows/$env:GITHUB_WORKFLOW/runs?event=workflow_dispatch&per_page=1"
                        $runsResp = Invoke-RestMethod -Method Get -Uri $runsUri -Headers $headers
                        $runId = $runsResp.workflow_runs[0].id
                    }
                    if (-not $runId) { throw "Could not determine GitHub Actions workflow_run_id." }

                    Write-Host "Triggered GitHub Actions Run ID: $runId ($($resp.html_url))"
                    Set-Content -Path "reports/gh_run_id.txt" -Value "$runId" -NoNewline
                '''
            }
        }

        stage('3. Wait for GitHub Actions & Fetch Reports') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

                    $runId = (Get-Content -Path "reports/gh_run_id.txt" -Raw).Trim()
                    $headers = @{
                        "Accept"               = "application/vnd.github+json"
                        "Authorization"        = "Bearer $env:GITHUB_PAT"
                        "X-GitHub-Api-Version" = "2026-03-10"
                        "User-Agent"           = "AegisX-Jenkins"
                    }
                    $runUri = "https://api.github.com/repos/$env:GITHUB_OWNER/$env:GITHUB_REPO/actions/runs/$runId"

                    $completed = $false
                    for ($i = 1; $i -le 45; $i++) {
                        try {
                            $run = Invoke-RestMethod -Method Get -Uri $runUri -Headers $headers
                            Write-Host "[Poll $i/45] Status=$($run.status) Conclusion=$($run.conclusion)"
                            if ($run.status -eq "completed") {
                                $completed = $true
                                if ($run.conclusion -ne "success") {
                                    throw "GitHub Actions run $runId finished with conclusion: $($run.conclusion) ($($run.html_url))"
                                }
                                break
                            }
                        } catch {
                            if ($_.Exception.Response -and $_.Exception.Response.StatusCode.value__ -eq 404) {
                                Write-Host "[Poll $i/45] Waiting for GitHub to materialize run $runId (transient 404)..."
                            } else {
                                throw
                            }
                        }
                        Start-Sleep -Seconds 15
                    }
                    if (-not $completed) { throw "Timed out waiting for GitHub Actions run $runId." }

                    $artUri = "$runUri/artifacts"
                    $artifacts = (Invoke-RestMethod -Method Get -Uri $artUri -Headers $headers).artifacts
                    $reportArt = $artifacts | Where-Object { $_.name -eq "aegisx-test-reports" } | Select-Object -First 1
                    if (-not $reportArt) { throw "Artifact 'aegisx-test-reports' not found on run $runId." }

                    curl.exe -fSL -H "Authorization: Bearer $env:GITHUB_PAT" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2026-03-10" -o "reports/gh-reports.zip" $reportArt.archive_download_url
                    if ($LASTEXITCODE -ne 0) { throw "Failed to download artifact zip." }

                    Remove-Item -Recurse -Force -Path "TestResults/*" -ErrorAction SilentlyContinue
                    Expand-Archive -Path "reports/gh-reports.zip" -DestinationPath "TestResults" -Force
                    Write-Host "Extracted GitHub Actions test & coverage artifacts."

                    curl.exe -fsSL -H "Authorization: Bearer $env:GITHUB_PAT" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2026-03-10" -o "reports/gh-jobs.json" "$runUri/jobs"
                    if ($LASTEXITCODE -ne 0) { Write-Host "NOTE: Could not save reports/gh-jobs.json" }
                '''
            }
        }

        stage('4. SonarQube Analysis & Quality Gate') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    if (-not (Get-Command dotnet-sonarscanner -ErrorAction SilentlyContinue)) {
                        $toolDir = Join-Path (Join-Path $env:USERPROFILE ".dotnet") "tools"
                        if (-not (Test-Path (Join-Path $toolDir "dotnet-sonarscanner.exe"))) {
                            Write-Host "Installing dotnet-sonarscanner into $toolDir..."
                            & dotnet tool install --tool-path $toolDir dotnet-sonarscanner
                            if ($LASTEXITCODE -ne 0) { throw "Failed to install dotnet-sonarscanner." }
                        }
                        $env:PATH = "$toolDir;$env:PATH"
                    }

                    $covFiles = Get-ChildItem -Path "TestResults" -Recurse -Filter "coverage.opencover.xml" -ErrorAction SilentlyContinue
                    $covArg = ""
                    if ($covFiles) {
                        $covArg = '/d:sonar.cs.opencover.reportsPaths=TestResults/**/coverage.opencover.xml'
                        Write-Host "Found OpenCover report(s): $($covFiles.Count)"
                    } else {
                        Write-Host "WARNING: No coverage.opencover.xml found; proceeding with static analysis only."
                    }

                    $beginArgs = @(
                        "sonarscanner", "begin",
                        "/k:$env:SONAR_PROJECT_KEY",
                        "/d:sonar.host.url=$env:SONAR_HOST_URL",
                        "/d:sonar.token=$env:SONAR_TOKEN",
                        "/d:sonar.qualitygate.wait=true",
                        "/d:sonar.exclusions=reports/**,TestResults/**"
                    )
                    if ($covCount -gt 0) {
                        $beginArgs += $covArg
                    }

                    & dotnet @beginArgs
                    if ($LASTEXITCODE -ne 0) { throw "dotnet sonarscanner begin failed." }

                    & dotnet build backend/AegisX.Backend.sln -c Release --disable-build-servers /nodeReuse:false -p:EnableNETAnalyzers=true -p:AnalysisLevel=latest
                    if ($LASTEXITCODE -ne 0) { throw "dotnet build for SonarQube failed." }

                    & dotnet sonarscanner end "/d:sonar.token=$env:SONAR_TOKEN"
                    if ($LASTEXITCODE -ne 0) { throw "SonarQube Quality Gate or upload failed." }

                    try {
                        $sHeaders = @{ Authorization = "Bearer $env:SONAR_TOKEN" }
                        $qg = Invoke-RestMethod -Uri "$env:SONAR_HOST_URL/api/qualitygates/project_status?projectKey=$env:SONAR_PROJECT_KEY" -Headers $sHeaders
                        $ms = $null
                        try {
                            $ms = Invoke-RestMethod -Uri "$env:SONAR_HOST_URL/api/measures/component?component=$env:SONAR_PROJECT_KEY&metricKeys=bugs,vulnerabilities,security_hotspots,code_smells,coverage,duplicated_lines_density,ncloc" -Headers $sHeaders
                        } catch {
                            Write-Host "NOTE: Token lacks Browse permission for /api/measures/component; saving Quality Gate only."
                        }
                        $sonarJson = @{ qualityGate = $qg; measures = $ms } | ConvertTo-Json -Depth 10
                        $sonarOut  = Join-Path (Get-Location).Path "reports\\sonar-summary.json"
                        [System.IO.File]::WriteAllText($sonarOut, $sonarJson, (New-Object System.Text.UTF8Encoding($false)))
                    } catch {
                        Write-Host "NOTE: Could not save reports/sonar-summary.json ($($_.Exception.Message))"
                    }
                '''
            }
        }

        stage('5. Local Security Tests') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    dotnet list backend/AegisX.Backend.sln package --vulnerable --include-transitive | Out-File -FilePath "reports/nuget-audit.txt" -Encoding utf8
                    Get-Content "reports/nuget-audit.txt"

                    $ws = (Get-Location).Path
                    cmd /c "docker run --rm -v `"$ws`:/scan:ro`" aquasec/trivy:latest fs --scanners vuln,misconfig,secret --ignore-unfixed --severity HIGH,CRITICAL --format json --exit-code 0 /scan > reports\\trivy-fs.json"
                    if ($LASTEXITCODE -ne 0) { throw "Trivy filesystem scan failed to run." }
                '''
            }
        }

        stage('6. Build Docker Image') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    docker build -t "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}" -t "${env:DOCKER_IMAGE}:latest" .
                    if ($LASTEXITCODE -ne 0) { throw "docker build failed." }
                '''
            }
        }

        stage('7. Test App in Docker') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    $img = "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}"

                    docker run --rm $img
                    if ($LASTEXITCODE -ne 0) { throw "Container smoke test failed." }

                    $user = (docker inspect -f "{{.Config.User}}" $img).Trim()
                    Write-Host "Container runtime user: $user"
                    if (-not $user -or $user -eq "0" -or $user -eq "root") {
                        throw "Container must run as non-root user, got: '$user'"
                    }

                    $leaks = docker run --rm --entrypoint sh $img -c "find /app \\( -name '*.pdb' -o -name '*.db' -o -name '*.dpapi' -o -name '*.aegisx' \\)"
                    if ($leaks) { throw "Sensitive or debug files leaked into image: $leaks" }

                    Write-Host "Container smoke test, non-root check, and leak check PASSED."
                '''
            }
        }

        stage('8. Pre-Push Security Gate (Trivy)') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    $img = "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}"
                    cmd /c "docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --ignore-unfixed --severity HIGH,CRITICAL --format json --exit-code 0 $img > reports\\trivy-image.json"

                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --ignore-unfixed --severity CRITICAL --exit-code 1 $img
                    if ($LASTEXITCODE -ne 0) { throw "Blocked push: fixable CRITICAL vulnerability found in $img" }
                '''
            }
        }

        stage('9. Push to Docker Hub') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    $u = if ($env:DOCKERHUB_USR) { $env:DOCKERHUB_USR.Trim() } else { "" }
                    $p = if ($env:DOCKERHUB_PSW) { $env:DOCKERHUB_PSW.Trim() } else { "" }

                    Write-Host "Docker Hub user='$u' (len=$($u.Length)) | isPAT=$($p.StartsWith('dckr_pat_'))"
                    if ([string]::IsNullOrWhiteSpace($u) -or [string]::IsNullOrWhiteSpace($p)) {
                        throw "dockerhub-creds must be a 'Username with password' credential with both Username and Password set."
                    }

                    $imgTag = "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}"
                    $imgLatest = "${env:DOCKER_IMAGE}:latest"

                    $ErrorActionPreference = 'Continue'

                    $existing = (docker images -q $imgTag)
                    if ([string]::IsNullOrWhiteSpace($existing)) {
                        docker tag $imgLatest $imgTag
                        if ($LASTEXITCODE -ne 0) { throw "Local image $imgLatest not found. Run a full build once." }
                    }

                    $cfg = Join-Path $env:WORKSPACE ".docker-cfg"
                    New-Item -ItemType Directory -Force -Path $cfg | Out-Null
                    $env:DOCKER_CONFIG = $cfg

                    $tokFile = Join-Path $cfg "tok.txt"
                    [System.IO.File]::WriteAllText($tokFile, $p, (New-Object System.Text.UTF8Encoding($false)))
                    cmd /c "docker login --username $u --password-stdin < `"$tokFile`""
                    $loginExit = $LASTEXITCODE
                    Remove-Item -Force $tokFile -ErrorAction SilentlyContinue
                    if ($loginExit -ne 0) { throw "Docker Hub login failed." }

                    docker push $imgTag
                    if ($LASTEXITCODE -ne 0) { throw "Failed to push $imgTag" }

                    docker push $imgLatest
                    if ($LASTEXITCODE -ne 0) { throw "Failed to push $imgLatest" }
                '''
            }
        }

        stage('10. Final Build Analysis (Scout, Syft, Grype & Dive)') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Continue'
                    New-Item -ItemType Directory -Force -Path "reports" | Out-Null
                    $img = "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}"
                    $repDir = Join-Path (Get-Location).Path "reports"

                    Write-Host "--- [1/3] Docker Scout ---"
                    docker scout cves $img --only-fixed --format sarif --output "reports/docker-scout.sarif"
                    if ($LASTEXITCODE -ne 0) { Write-Host "NOTE: Docker Scout returned exit code $LASTEXITCODE" }

                    Write-Host "--- [2/3] Syft SBOM & Grype Cross-Check ---"
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${repDir}:/out" anchore/syft:latest $img -o cyclonedx-json=/out/sbom.cdx.json
                    docker run --rm -v "${repDir}:/out" anchore/grype:latest sbom:/out/sbom.cdx.json --only-fixed -o json --file /out/grype.json

                    Write-Host "--- [3/3] Dive Layer Efficiency Audit ---"
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${repDir}:/out" wagoodman/dive:latest --json /out/dive.json $img
                    if ($LASTEXITCODE -ne 0) { Write-Host "NOTE: Could not export reports/dive.json" }
                    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock wagoodman/dive:latest --ci --lowestEfficiency 0.85 $img
                    if ($LASTEXITCODE -ne 0) { Write-Host "NOTE: Dive reported efficiency below 0.85; inspect layers above." }
                '''
            }
        }

        stage('11. Generate Unified Report') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    $branchName = if ($env:GIT_BRANCH) { $env:GIT_BRANCH } else { "main" }
                    & ./scripts/generate-report.ps1 `
                        -BuildNumber $env:BUILD_NUMBER `
                        -ImageTag "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}" `
                        -Branch $branchName `
                        -AllureRoot "TestResults" `
                        -OutputPath "reports/aegisx-project-report.html"
                '''
            }
        }


        stage('12. Convert to PDF & Email Report') {
            steps {
                powershell '''
                    $ErrorActionPreference = 'Stop'
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

                    $from = if ($env:GMAIL_SMTP_USR) { $env:GMAIL_SMTP_USR.Trim() } else { "" }
                    $pass = if ($env:GMAIL_SMTP_PSW) { $env:GMAIL_SMTP_PSW.Replace(" ", "").Trim() } else { "" }
                    $to   = if ([string]::IsNullOrWhiteSpace($env:REPORT_EMAIL_TO)) { $from } else { $env:REPORT_EMAIL_TO.Trim() }

                    if ([string]::IsNullOrWhiteSpace($from) -or [string]::IsNullOrWhiteSpace($pass)) {
                        throw "gmail-smtp-creds must be a 'Username with password' credential with your Gmail address and App Password."
                    }

                    $reportsDir = Join-Path (Get-Location).Path "reports"
                    $htmlPath   = Join-Path $reportsDir "aegisx-project-report.html"
                    $pdfPath    = Join-Path $reportsDir "aegisx-project-report.pdf"

                    if (-not (Test-Path $htmlPath)) {
                        throw "HTML report not found at $htmlPath"
                    }

                    Remove-Item -Force $pdfPath -ErrorAction SilentlyContinue
                    $htmlUri = ([System.Uri]$htmlPath).AbsoluteUri

                    $candidates = @(
                        "C:/Program Files/Google/Chrome/Application/chrome.exe",
                        "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
                        "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
                        "C:/Program Files/Microsoft/Edge/Application/msedge.exe"
                    )

                    $pdfReady = $false
                    $profileDir = Join-Path $env:WORKSPACE ".browser-pdf-profile"

                    try {
                        foreach ($browser in $candidates) {
                            if (-not (Test-Path $browser)) { continue }
                            Remove-Item -Recurse -Force $profileDir -ErrorAction SilentlyContinue
                            New-Item -ItemType Directory -Force -Path $profileDir | Out-Null

                            Write-Host "Attempting PDF render with: $browser"
                            $ErrorActionPreference = 'Continue'
                            & $browser `
                                "--headless=new" `
                                "--disable-gpu" `
                                "--no-sandbox" `
                                "--no-pdf-header-footer" `
                                "--run-all-compositor-stages-before-draw" `
                                "--user-data-dir=$profileDir" `
                                "--print-to-pdf=$pdfPath" `
                                "$htmlUri" 2>&1 | Out-Null
                            $exitCode = $LASTEXITCODE
                            $ErrorActionPreference = 'Stop'

                            if ((Test-Path $pdfPath) -and ((Get-Item $pdfPath).Length -gt 0)) {
                                $pdfReady = $true
                                break
                            }
                            Write-Host "Browser $browser did not produce PDF (exit code $exitCode). Trying next option..."
                        }

                        if (-not $pdfReady) {
                            Write-Host "Falling back to Docker Chromium (zenika/alpine-chrome)..."
                            $ErrorActionPreference = 'Continue'
                            docker run --rm -v "${reportsDir}:/reports" zenika/alpine-chrome:latest `
                                --no-sandbox `
                                --headless `
                                --disable-gpu `
                                --no-pdf-header-footer `
                                --print-to-pdf=/reports/aegisx-project-report.pdf `
                                file:///reports/aegisx-project-report.html
                            $dockerExit = $LASTEXITCODE
                            $ErrorActionPreference = 'Stop'

                            if ((Test-Path $pdfPath) -and ((Get-Item $pdfPath).Length -gt 0)) {
                                $pdfReady = $true
                            } else {
                                throw "PDF conversion failed across local browsers and Docker Chromium (exit code $dockerExit)."
                            }
                        }

                        Write-Host "Generated PDF report: $pdfPath ($([math]::Round((Get-Item $pdfPath).Length / 1KB, 1)) KB)"

                        $branchName = if ($env:GIT_BRANCH) { $env:GIT_BRANCH } else { "main" }
                        $imageRef   = "${env:DOCKER_IMAGE}:${env:IMAGE_TAG}"

                        $msg = New-Object System.Net.Mail.MailMessage
                        $smtp = New-Object System.Net.Mail.SmtpClient("smtp.gmail.com", 587)
                        $attachment = New-Object System.Net.Mail.Attachment($pdfPath, "application/pdf")

                        try {
                            $msg.From = $from
                            $msg.To.Add($to)
                            $msg.Subject = "AegisX CI/CD Report - Build #$($env:BUILD_NUMBER) ($branchName)"
                            $msg.IsBodyHtml = $true
                            $msg.Body = (
                                "<div style='font-family:Segoe UI,Arial,sans-serif;color:#1f2937;line-height:1.5;'>" +
                                "<h2 style='margin:0 0 8px 0;'>AegisX CI/CD Verification &amp; Security Report</h2>" +
                                "<p style='margin:0 0 12px 0;'>Build <strong>#$($env:BUILD_NUMBER)</strong> completed. The full PDF report is attached.</p>" +
                                "<table style='border-collapse:collapse;font-size:14px;'>" +
                                "<tr><td style='padding:4px 12px 4px 0;color:#6b7280;'>Branch</td><td><strong>$branchName</strong></td></tr>" +
                                "<tr><td style='padding:4px 12px 4px 0;color:#6b7280;'>Docker Image</td><td><code>$imageRef</code></td></tr>" +
                                "<tr><td style='padding:4px 12px 4px 0;color:#6b7280;'>Jenkins Build</td><td><a href='$($env:BUILD_URL)'>$($env:BUILD_URL)</a></td></tr>" +
                                "</table></div>"
                            )
                        
                            $msg.Attachments.Add($attachment)

                            $smtp.EnableSsl = $true
                            $smtp.UseDefaultCredentials = $false
                            $smtp.Credentials = New-Object System.Net.NetworkCredential($from, $pass)
                            $smtp.Send($msg)

                            Write-Host "Emailed PDF report to $to"
                        }
                        finally {
                            $attachment.Dispose()
                            $msg.Dispose()
                            $smtp.Dispose()
                        }
                    }
                    finally {
                        Remove-Item -Recurse -Force $profileDir -ErrorAction SilentlyContinue
                    }
                '''
            }
        }
        
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**, TestResults/**', allowEmptyArchive: true
            publishHTML(target: [
                allowMissing: true,
                alwaysLinkToLastBuild: true,
                keepAll: true,
                reportDir: 'reports',
                reportFiles: 'aegisx-project-report.html',
                reportName: 'AegisX Report',
                reportTitles: 'Build & Security Report'
            ])
            powershell '''
                $ErrorActionPreference = 'Continue'
                $cfg = Join-Path $env:WORKSPACE ".docker-cfg"
                if (Test-Path $cfg) {
                    $env:DOCKER_CONFIG = $cfg
                    docker logout 2>$null | Out-Null
                    Remove-Item -Recurse -Force $cfg -ErrorAction SilentlyContinue
                }
            '''
        }
    }
}