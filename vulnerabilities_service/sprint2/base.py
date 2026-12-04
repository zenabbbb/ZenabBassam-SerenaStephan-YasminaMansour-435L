"""Import the unchanged Sprint I application safely.

Author: Yasmina Mansour

Sprint I calls init_db() while being imported, which would create tables in
the default database before the configured one is known. That one call is
skipped here; create_app() runs init_db() after configuration.
"""
import vulnerabilities_service.database as database

_original_init_db = database.init_db
database.init_db = lambda: None
try:
    import vulnerabilities_service.app as sprint1
finally:
    database.init_db = _original_init_db

init_db = _original_init_db
__all__ = ["sprint1", "init_db"]
