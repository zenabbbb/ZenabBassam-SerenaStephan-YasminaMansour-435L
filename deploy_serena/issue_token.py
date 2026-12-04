"""Issue a demo JWT signed with the deployment's JWT_SECRET.

Author: Serena Stephan (Sprint II)

The containers verify tokens with the JWT_SECRET from deploy_serena/.env, so
tokens for API demonstrations must be signed with that same secret. This
helper reads .env (or the JWT_SECRET environment variable) and prints a token
for the requested role using the Sprint I common.auth.create_token().

usage (from the repository root):
    python deploy_serena/issue_token.py admin|analyst|auditor|user [user_id] [username]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import common.auth as auth  # noqa: E402

ROLES = {"admin": auth.ADMIN, "analyst": auth.ANALYST,
         "auditor": auth.AUDITOR, "user": auth.USER}


def load_secret():
    if os.environ.get("JWT_SECRET"):
        return os.environ["JWT_SECRET"]
    env_file = os.path.join(HERE, ".env")
    with open(env_file, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("JWT_SECRET="):
                return line.split("=", 1)[1].strip()
    sys.exit("JWT_SECRET not found in environment or deploy_serena/.env")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ROLES:
        sys.exit(__doc__)
    role = ROLES[sys.argv[1]]
    user_id = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    username = sys.argv[3] if len(sys.argv) > 3 else sys.argv[1]
    auth.SECRET_KEY = load_secret()
    print(auth.create_token(user_id, username, role))
