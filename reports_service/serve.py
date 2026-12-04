"""Sprint II entry point for the Reports service.

Author: Serena Stephan

Wraps the unchanged Sprint I app (reports_service/app.py):
  * secrets and settings come from environment variables
    (serena_shared/service_runtime.py) - nothing secret is baked into the image;
  * the corrections are installed (reports_service/sprint2/corrections.py):
    the activity report no longer counts blocked logins as successful (C1),
    and database errors are classified into 503 (temporary) and 500 (C2);
  * the performance optimisations are installed
    (reports_service/sprint2/optimizations.py);
  * the Security Data Analytics endpoints are registered
    (reports_service/sprint2/analytics.py);
  * consistent JSON error handlers (404/405, 500, 503) are registered;
  * the server listens on HOST:PORT (default 0.0.0.0:5009) with debug off.

Docker runs it with gunicorn:  gunicorn reports_service.serve:app
Local run:                     python -m reports_service.serve
"""
import os

from serena_shared.service_runtime import configure_from_env

SERVICE = "Reports"

configure_from_env(SERVICE)

import reports_service.app as reports_app  # noqa: E402  (must import after configuration)
from reports_service.sprint2 import analytics, corrections, optimizations  # noqa: E402

corrections.install(reports_app)        # also registers the JSON error handlers
optimizations.install(reports_app)
analytics.install(reports_app)
app = reports_app.app

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "0.0.0.0"),
            port=int(os.environ.get("PORT", "5009")), debug=False)
