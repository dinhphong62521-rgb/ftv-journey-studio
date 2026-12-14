FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PORT=8080
RUN mkdir -p /app/data && chown 10001:10001 /app/data && chmod 700 /app/data
COPY server.py auth.py FTV-Journey-Studio.html favicon.png social-image.png ./
USER 10001:10001
EXPOSE 8080
CMD ["python", "server.py"]
