#!/bin/bash

# Цвета для вывода
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}=== Настройка окружения для Лабораторной4 ===${NC}"

# 1. Создание директорий
mkdir -p certs config

# 2. Генерация SSL сертификатов (если их нет)
if [ ! -f certs/server.key ] || [ ! -f certs/server.crt ]; then
    echo "Генерация SSL сертификатов..."
    openssl genrsa -out certs/server.key 2048
    openssl req -new -x509 -key certs/server.key -out certs/server.crt -days 365 -subj "/CN=postgres"
    echo -e "${GREEN}Сертификаты сгенерированы.${NC}"
else
    echo "SSL сертификаты уже существуют."
fi

# 3. Установка прав
#пользователь postgres имеет UID 999
echo "Настройка прав доступа..."
sudo chmod 600 certs/server.key
sudo chmod 644 certs/server.crt
sudo chown 999:999 certs/server.key certs/server.crt

# 4. Создание конфигурационных файлов (если пусты)
# postgresql.conf
if [ ! -s config/postgresql.conf ]; then
    echo "Создание postgresql.conf..."
    cat > config/postgresql.conf <<EOF
# Минимальная конфигурация для Docker
listen_addresses = '*'
ssl = on
ssl_cert_file = '/etc/postgresql/ssl/server.crt'
ssl_key_file = '/etc/postgresql/ssl/server.key'
password_encryption = scram-sha-256
log_statement = 'all'

# === PITR & Archive Settings ===
wal_level = replica
archive_mode = on
archive_command = 'gzip -c %p | openssl enc -aes-256-cbc -salt -pass file:/etc/pgcrypto-keys/wal_pass.txt -out /var/lib/postgresql/archive/%f.gz.enc'
EOF
    sudo chown 999:999 config/postgresql.conf
fi

# pg_hba.conf
if [ ! -s config/pg_hba.conf ]; then
    echo "Создание pg_hba.conf..."
    cat > config/pg_hba.conf <<EOF
# TYPE  DATABASE        USER            ADDRESS                 METHOD
# Локальные подключения внутри контейнера
local   all             all                                     trust
local   replication     postgres                                trust
# Подключения по сети (требуем SSL)
hostssl all             all             0.0.0.0/0               scram-sha-256
hostssl all             all             ::/0                    scram-sha-256
# Разрешаем без SSL только для localhost (для отладки, если нужно)
host    all             all             127.0.0.1/32            scram-sha-256
EOF
    sudo chown 999:999 config/pg_hba.conf
fi

echo -e "${GREEN}=== Настройка завершена! ===${NC}"