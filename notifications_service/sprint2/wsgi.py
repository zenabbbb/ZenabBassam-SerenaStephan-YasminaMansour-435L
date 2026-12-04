"""WSGI entry point of the Notifications service for gunicorn.

Author: Yasmina Mansour
"""
import logging

from notifications_service.sprint2.app import create_app

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
app = create_app()
