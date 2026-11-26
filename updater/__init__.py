# -*- coding: utf-8 -*-
"""Relay Manager Standalone Updater

Independent systemd service for self-updating relay-manager.
Decoupled from Gunicorn workers to prevent crashes during restart.
"""

__version__ = "1.0.0"
