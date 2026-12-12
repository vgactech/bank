#!/bin/bash
# deploy.sh — déploiement ARTCB Bank sur serveur Ubuntu
# Usage: bash deploy.sh
set -e

APP_DIR="/opt/artcb-bank"
SERVICE="artcb-bank"
PORT=9000

echo "[deploy] Installing dependencies..."
sudo apt-get install -y python3-pip python3-venv 2>/dev/null || true

sudo mkdir -p "$APP_DIR"
sudo cp main.py requirements.txt "$APP_DIR/"
sudo chown -R ubuntu:ubuntu "$APP_DIR"

cd "$APP_DIR"
python3 -m venv venv
venv/bin/pip install --quiet -r requirements.txt

# Systemd service
sudo tee /etc/systemd/system/artcb-bank.service > /dev/null << EOF
[Unit]
Description=ARTCB Bank Hackathon
After=network-online.target

[Service]
User=ubuntu
WorkingDirectory=$APP_DIR
EnvironmentFile=/etc/artcb/bank.env
Environment=BANK_DB_PATH=/var/lib/artcb-bank/bank.db
Environment=PORT=$PORT
ExecStart=$APP_DIR/venv/bin/python main.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo mkdir -p /var/lib/artcb-bank
sudo chown ubuntu:ubuntu /var/lib/artcb-bank

sudo systemctl daemon-reload
sudo systemctl enable artcb-bank
sudo systemctl restart artcb-bank

sleep 3
curl -s http://127.0.0.1:$PORT/health && echo "" && echo "[deploy] OK — bank running on port $PORT"
