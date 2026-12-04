# Reproduce the Playbooks 503 scenario: another process holds the database write lock.
# Author: Serena Stephan
#
# usage (from deploy_serena/):  .\hold_db_lock.ps1 [seconds]      (default 60)
#
# Starts, in the background inside the playbooks-service container, a Python process
# that opens the shared SQLite database and keeps a write transaction open
# (BEGIN IMMEDIATE) for the given number of seconds - like a long maintenance job,
# backup or bulk import. Reads still work (WAL mode), but every write request waits
# for SQLite's busy timeout (10 s, common/db.py) and then fails with
# "database is locked", which the service answers with 503 + Retry-After.
# Send a write request (e.g. PUT /actions/<id>/status) while the lock is held.
# The lock is released automatically when the time is up.
param([int]$Seconds = 60)
$ErrorActionPreference = 'Stop'
$code = "import os,sqlite3,time; c=sqlite3.connect(os.environ['DB_PATH']); c.execute('BEGIN IMMEDIATE'); time.sleep($Seconds); c.rollback()"
docker exec -d playbooks-service python -c $code
Write-Host "Write lock on the shared database held for $Seconds s (started $(Get-Date -Format HH:mm:ss))." -ForegroundColor Yellow
