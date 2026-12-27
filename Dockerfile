FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY tarpit ./tarpit
RUN pip install --no-cache-dir . && useradd --create-home pit && mkdir /data && chown pit /data
USER pit
VOLUME /data
# Mount your settings at /etc/tarpit.toml with listen_host and dashboard_host = "0.0.0.0" and data_dir = "/data".
# Publish the dashboard to this machine only: -p 8080:8080 -p 127.0.0.1:8081:8081
CMD ["tarpit", "--config", "/etc/tarpit.toml", "run"]
