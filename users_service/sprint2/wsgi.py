"""WSGI entry point of the Users service for gunicorn.

Author: Zenab Bassam
"""
import logging

from users_service.sprint2.app import create_app

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
app = create_app()
