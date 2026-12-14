FROM python:3.12-slim
WORKDIR /opt/ftv
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
COPY requirements.txt ./
RUN chmod 0644 requirements.txt && pip install --no-cache-dir -r requirements.txt
COPY server.py auth.py database.py migrate_sqlite.py FTV-Journey-Studio.html favicon.png social-image.png ./
# Do not mount writable data over this directory; normalize source modes after COPY.
RUN chmod 0755 /opt/ftv && chmod 0644 /opt/ftv/*.py /opt/ftv/FTV-Journey-Studio.html /opt/ftv/favicon.png /opt/ftv/social-image.png
USER 10001:10001
RUN python -c "from pathlib import Path; import auth, database; paths = ('server.py', 'auth.py', 'database.py', 'migrate_sqlite.py'); [compile(Path(p).read_bytes(), p, 'exec') for p in paths]; assert all(Path(p).read_bytes() for p in ('FTV-Journey-Studio.html', 'favicon.png', 'social-image.png'))"
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + (os.environ.get('PORT') or '8080') + '/health', timeout=5).read()"]
CMD ["python", "/opt/ftv/server.py"]
