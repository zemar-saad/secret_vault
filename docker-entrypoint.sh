
#!/bin/sh
set -e

# Écran graphique virtuel
Xvfb :0 -screen 0 1280x800x24 &
sleep 2

# Serveur VNC
x11vnc -display :0 -forever -shared -nopw -rfbport 5900 &

# Interface web noVNC
websockify --web=/usr/share/novnc/ 6080 localhost:5900 &

# Démarrage de Secure Vault
export DISPLAY=:0
exec python -u -m secure_vault.gui
