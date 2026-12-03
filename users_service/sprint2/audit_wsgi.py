"""WSGI entry point of the Audit service for gunicorn.

Author: Zenab Bassam
"""
from users_service.sprint2.audit_app import create_app

app = create_app()
