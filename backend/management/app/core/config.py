# Sentinel Gateway — Management Plane Configuration

[app]
name = "sentinel-gateway"
version = "1.0.0"
debug = false
secret_key = "${SENTINEL_SECRET_KEY}"
access_token_expire_minutes = 30
refresh_token_expire_days = 7

[server]
host = "0.0.0.0"
port = 8000
workers = 4
graceful_timeout = 30

[database.postgresql]
host = "${SENTINEL_PG_HOST:-localhost}"
port = "${SENTINEL_PG_PORT:-5432}"
user = "${SENTINEL_PG_USER:-sentinel}"
password = "${SENTINEL_PG_PASSWORD}"
database = "${SENTINEL_PG_DB:-sentinel_gateway}"
pool_size = 20
max_overflow = 10
pool_recycle = 3600
echo = false

[database.clickhouse]
host = "${SENTINEL_CH_HOST:-localhost}"
port = "${SENTINEL_CH_PORT:-9000}"
http_port = "${SENTINEL_CH_HTTP_PORT:-8123}"
user = "${SENTINEL_CH_USER:-sentinel}"
password = "${SENTINEL_CH_PASSWORD}"
database = "${SENTINEL_CH_DB:-sentinel_events}"
pool_min = 5
pool_max = 20

[redis]
url = "${SENTINEL_REDIS_URL:-redis://localhost:6379/0}"
max_connections = 50

[security]
bcrypt_rounds = 12
encryption_key = "${SENTINEL_ENCRYPTION_KEY}"
allowed_hosts = ["*"]
cors_origins = ["*"]

[dataplane]
grpc_address = "unix:///var/run/sentinel/dataplane.sock"
http_address = "http://127.0.0.1:9001"

[logging]
level = "INFO"
format = "json"
output = "stdout"

[logging.handlers.file]
enabled = true
path = "/var/log/sentinel/management.log"
max_bytes = 104857600
backup_count = 10

[features]
ai_enabled = false
dlp_enabled = true
zero_trust_enabled = true
app_classification_enabled = true
