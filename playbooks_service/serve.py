"""Sprint II entry point for the Playbooks service.

Author: Serena Stephan

Wraps the unchanged Sprint I app (playbooks_service/app.py):
  * secrets and settings come from environment variables
    (serena_shared/service_runtime.py) - nothing secret is baked into the image;
  * the Sprint II performance optimisations are installed
    (playbooks_service/sprint2/optimizations.py);
  * the input guard turns three Sprint I 500 errors into 400/409
    (playbooks_service/sprint2/input_guard.py);
  * the Security Response Recommendation endpoint is registered
    (playbooks_service/sprint2/recommendations.py);
  * consistent JSON error handlers (404/405, 500, 503) are registered;
  * the server listens on HOST:PORT (default 0.0.0.0:5006) with debug off.

Docker runs it with gunicorn:  gunicorn playbooks_service.serve:app
Local run:                     python -m playbooks_service.serve
"""
import os

from serena_shared.service_runtime import configure_from_env, register_error_handlers

SERVICE = "Playbooks"

configure_from_env(SERVICE)

import playbooks_service.app as playbooks_app  # noqa: E402  (must import after configuration)
from playbooks_service.sprint2 import input_guard, optimizations, recommendations  # noqa: E402

optimizations.install(playbooks_app)
input_guard.install(playbooks_app.app)
recommendations.install(playbooks_app.app)
app = register_error_handlers(playbooks_app.app, SERVICE)

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "0.0.0.0"),
            port=int(os.environ.get("PORT", "5006")), debug=False)
