# Run Serena Stephan's Sprint II Postman collections with Newman + htmlextra.
# Author: Serena Stephan
#
# usage (from deploy_serena/):  .\run_newman.ps1 <collection> "<folder>" <report-name>
#   e.g. .\run_newman.ps1 threats "Req 5 - HTTP status codes" threats_req5
#
# Demo JWTs are issued with issue_token.py (signed with the JWT_SECRET in .env,
# the same secret the containers use) and passed with --env-var; they are not
# printed; headers (including Authorization) are omitted from the HTML report.
param(
    [Parameter(Mandatory = $true)][string]$Collection,
    [Parameter(Mandatory = $true)][string]$Folder,
    [Parameter(Mandatory = $true)][string]$Report
)
$ErrorActionPreference = 'Stop'
$newman = (Get-Command newman -ErrorAction SilentlyContinue).Source
if (-not $newman) { $newman = Join-Path $env:APPDATA 'npm\newman.cmd' }

$admin   = python issue_token.py admin 1 admin
$analyst = python issue_token.py analyst 2 analyst
$auditor = python issue_token.py auditor 3 auditor
$former  = python issue_token.py admin 99 former.admin   # user 99 does not exist (Playbooks 500 scenario)

$collectionFile = "postman\$($Collection)_sprint2.postman_collection.json"
$reportFile     = "postman\reports\$Report.html"
Write-Host "newman run $collectionFile --folder `"$Folder`" -r cli,htmlextra --reporter-htmlextra-export $reportFile" -ForegroundColor Cyan
Write-Host "(tokens for admin / analyst / auditor / former admin passed with --env-var, not shown)`n" -ForegroundColor DarkGray

& $newman run $collectionFile --folder $Folder `
    --env-var "admin_token=$admin" --env-var "analyst_token=$analyst" --env-var "auditor_token=$auditor" --env-var "former_admin_token=$former" `
    -r cli,htmlextra --reporter-cli-no-console `
    --reporter-htmlextra-export $reportFile `
    --reporter-htmlextra-title "Serena Stephan - Sprint II - $Folder" `
    --reporter-htmlextra-browserTitle "Serena Stephan - $Report" `
    --reporter-htmlextra-omitHeaders
exit $LASTEXITCODE
