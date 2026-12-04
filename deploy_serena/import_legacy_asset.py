"""Reproduce the Reports 500 scenario: an asset record whose text is not valid UTF-8.

Author: Serena Stephan (Sprint II)

A legacy asset inventory exported from an old Windows tool stores its text in
Windows-1252. Imported straight into SQLite (as a migration script or the
sqlite3 shell would do), the bytes are kept as they are: the French asset type
"Equipement reseau" (with accents on the E and the e) is stored as the bytes
C9 71 75 ... E9 ..., which are not valid UTF-8. Every service writes UTF-8 and
every service reads with Python's sqlite3, which raises
    sqlite3.OperationalError: Could not decode to UTF-8 column 'asset_type'
when a query returns that value. GET /reports/assets reads every asset type,
so it fails: a permanent data fault (retrying cannot help), answered with a
generic 500 and an incident id; the details are only in the server log.
(Sprint I answered the same fault with a misleading 503 "database busy".)

This file is pure ASCII on purpose: Windows PowerShell 5.1 re-encodes
non-ASCII text when it pipes a file into docker exec.

Run inside the container (from deploy_serena/):
    Get-Content import_legacy_asset.py | docker exec -i reports-service python -           add the record
    Get-Content import_legacy_asset.py | docker exec -i reports-service python - remove    delete it again
"""
import os
import sqlite3
import sys

NAME = "legacy-core-switch"
ASSET_TYPE = b"\xc9quipement r\xe9seau"        # Windows-1252 bytes, not valid UTF-8

conn = sqlite3.connect(os.environ.get("DB_PATH", "/data/security.db"), timeout=10)
with conn:
    conn.execute("DELETE FROM assets WHERE name = ?", (NAME,))
    if sys.argv[1:] == ["remove"]:
        print(f"asset '{NAME}' removed: GET /reports/assets works again")
    else:
        conn.execute("INSERT INTO assets (name, asset_type, ip_address, department, owner, "
                     "criticality) VALUES (?, CAST(? AS TEXT), '10.0.9.9', 'IT', "
                     "'legacy.import', 'Medium')", (NAME, ASSET_TYPE))
        print(f"asset '{NAME}' imported with asset_type bytes {ASSET_TYPE.hex(' ')} "
              f"(Windows-1252, not UTF-8)")
conn.close()
