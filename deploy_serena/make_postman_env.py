"""Write the Postman environment "Serena local tokens" with fresh demo tokens.

Author: Serena Stephan (Sprint II)

usage (from deploy_serena/):  python make_postman_env.py

Issues the same tokens as run_newman.ps1 with issue_token.py (signed with the
JWT_SECRET in .env) and stores them as secret-type variables in
postman/local_tokens.postman_environment.json, which is git-ignored.
The tokens are never printed. They expire after 2 hours (common/auth.py),
so run this again before a Postman session if they have expired.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "postman", "local_tokens.postman_environment.json")
TOKENS = [("admin_token", ["admin", "1", "admin"]),
          ("analyst_token", ["analyst", "2", "analyst"]),
          ("auditor_token", ["auditor", "3", "auditor"]),
          ("former_admin_token", ["admin", "99", "former.admin"])]   # user 99 does not exist


def issue(args):
    result = subprocess.run([sys.executable, os.path.join(HERE, "issue_token.py"), *args],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


values = [{"key": key, "value": issue(args), "type": "secret", "enabled": True}
          for key, args in TOKENS]
env = {"id": "452aac6f-ae04-494d-8fbc-70bff8438b3c", "name": "Serena local tokens",
       "values": values, "_postman_variable_scope": "environment"}
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump(env, fh, indent=2)
print(f"wrote {OUT}: " + ", ".join(f"{v['key']} ({v['type']})" for v in values)
      + " - values not shown, valid for 2 hours")
