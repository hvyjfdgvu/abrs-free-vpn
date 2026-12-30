FROM python:3.12-slim
WORKDIR /app
COPY render_server.py .
ENV VPN_UUID=cbdb2f26-4890-4033-98af-f81acd6d9a63
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-u", "render_server.py"]
