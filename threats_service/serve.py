"""Sprint II entry point for the Threat Intelligence service.

Author: Serena Stephan

Wraps the unchanged Sprint I app (threats_service/app.py):
  * secrets and settings come from environment variables
    (serena_shared/service_runtime.py) - nothing secret is baked into the image;
  * the Sprint II performance optimisations are installed
    (threats_service/sprint2/optimizations.py);
  * the external threat-intelligence enrichment endpoint is registered
    (threats_service/sprint2/enrichment.py);
  * consistent JSON error handlers (404/405, 500, 503) are registered;
  * the server listens on HOST:PORT (default 0.0.0.0:5005) with debug off.

Docker runs it with gunicorn:  gunicorn threats_service.serve:app
Local run:                     python -m threats_service.serve
"""
import os

from serena_shared.service_runtime import configure_from_env, register_error_handlers

SERVICE = "Threats"

configure_from_env(SERVICE)

import threats_service.app as threats_app  # noqa: E402  (must import after configuration)
from threats_service.sprint2 import enrichment, optimizations  # noqa: E402

optimizations.install(threats_app)
enrichment.install(threats_app.app)
app = register_error_handlers(threats_app.app, SERVICE)

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "0.0.0.0"),
            port=int(os.environ.get("PORT", "5005")), debug=False)
