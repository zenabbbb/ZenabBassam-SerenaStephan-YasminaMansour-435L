# Reproduce the Reports 503 scenario: Reports is running before the services that
# own its source tables have created them (start-up order of a new deployment).
# Author: Serena Stephan
#
# usage (from deploy_serena/):  .\start_fresh_reports.ps1          start the instance
#                               .\start_fresh_reports.ps1 -Stop    stop and remove it
#
# Reports owns no table: it reads users, assets, incidents, vulnerabilities, threats
# and logs, which the Users/Assets, Incidents, Vulnerabilities, Threat Intelligence
# and Audit services create with their own init_db() when they start. This script
# starts a second Reports container from the same image on an empty database
# (an in-memory /data, so nothing on the shared volume is touched), published on
# host port 8019, with the same secrets from .env. Every report then fails with
# sqlite3.OperationalError "no such table", a temporary condition that ends when
# the owner services start, so the service answers 503 with Retry-After.
# Send GET http://localhost:8019/reports/vulnerabilities, then stop the instance.
param([switch]$Stop)
$ErrorActionPreference = 'Stop'
if ($Stop) {
    docker stop reports-fresh | Out-Null
    Write-Host 'reports-fresh stopped and removed.' -ForegroundColor Yellow
    return
}
docker run -d --rm --name reports-fresh --env-file .env --tmpfs /data:uid=10001,gid=10001 -p 8019:5009 serena-stephan/reports-service:2.0.0 | Out-Null
Start-Sleep 3
Write-Host 'reports-fresh is running on http://localhost:8019 with an empty database (no source tables yet).' -ForegroundColor Yellow
