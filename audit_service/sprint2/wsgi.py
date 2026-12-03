"""WSGI entry point of the Audit service for gunicorn.

Author: Zenab Bassam
"""
import logging

from audit_service.sprint2.app import create_app

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
app = create_app()
