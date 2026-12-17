# ==============================================================================
# CyberDesk Gunicorn WSGI Server Configuration (gunicorn.conf.py)
# Used by: BOTH Legacy Self-Hosted (docker-compose.yml) AND Cloud (AWS ECR / EC2)
#
# Purpose: Neutralizes the default `Server: gunicorn` HTTP response header
# (OWASP Secure Headers best practice) to prevent server-software fingerprinting.
# ==============================================================================

import gunicorn
import gunicorn.http.wsgi

# Gunicorn's Response class imports `SERVER` by value from `gunicorn`, so both
# module attributes must be cleared to suppress the `gunicorn` product token.
gunicorn.SERVER = ""
gunicorn.http.wsgi.SERVER = ""
