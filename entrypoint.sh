#!/bin/sh
set -e
mkdir -p /data
exec gunicorn --bind 0.0.0.0:${PORT:-3000} --workers 2 --threads 4 --timeout 120 --access-logfile - app:app
