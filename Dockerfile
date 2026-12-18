
FROM python:3.12-slim

# Dépendances système pour Tkinter et l'environnement graphique
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-tk \
    xvfb \
    x11vnc \
    novnc \
    websockify \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Installation des dépendances Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copie du code source 
COPY src/ ./src/
COPY docker-entrypoint.sh /app/docker-entrypoint.sh

# Configuration Python et stockage persistant
ENV PYTHONPATH=/app/src
ENV VAULT_DATA_DIR=/data

RUN mkdir -p /data

# Interface accessible via navigateur
EXPOSE 6080

# Démarrage de l'application et du serveur graphique
CMD ["sh", "/app/docker-entrypoint.sh"]
