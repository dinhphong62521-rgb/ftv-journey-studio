FROM python:3.12-slim
WORKDIR /opt/ftv
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
# Keep the existing SQLite location separate from application code.
RUN mkdir -p /app/data && chmod 0755 /app && chown 10001:10001 /app/data && chmod 0700 /app/data
COPY server.py auth.py FTV-Journey-Studio.html favicon.png social-image.png ./
# ZIP uploads may have mode 0600. Normalize AFTER the final COPY.
RUN chmod 0755 /opt/ftv && chmod 0644 /opt/ftv/server.py /opt/ftv/auth.py /opt/ftv/FTV-Journey-Studio.html /opt/ftv/favicon.png /opt/ftv/social-image.png
USER 10001:10001
# Fail at build time if the runtime user cannot read the application or write to the unmounted data directory.
RUN python -c "import os; from pathlib import Path; paths = ('server.py', 'auth.py', 'FTV-Journey-Studio.html', 'favicon.png', 'social-image.png'); assert all(Path(p).read_bytes() for p in paths); [compile(Path(p).read_bytes(), p, 'exec') for p in paths[:2]]; import auth; assert os.access('/app/data', os.W_OK | os.X_OK)"
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + (os.environ.get('PORT') or '8080') + '/health', timeout=3).read()"]
CMD ["python", "/opt/ftv/server.py"]
