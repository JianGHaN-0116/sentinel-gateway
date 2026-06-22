# Sentinel Gateway — Management API Dockerfile
# Python FastAPI backend with async PostgreSQL + ClickHouse
# Python 3.11 is used for PyTorch + torch-geometric compatibility
FROM python:3.11-slim AS builder

# 使用清华 apt 源 + pip 源加速
RUN sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null; \
    sed -i 's|http://deb.debian.org|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources 2>/dev/null; \
    echo "done"

WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple --upgrade pip && \
    pip install --no-cache-dir -i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple \
    fastapi uvicorn[standard] sqlalchemy[asyncio] asyncpg \
    clickhouse-driver clickhouse-sqlalchemy redis pydantic pydantic-settings \
    python-jose[cryptography] "passlib[bcrypt]" "bcrypt<4.1" python-multipart httpx \
    cryptography aiofiles jinja2 openai structlog orjson \
    pandas numpy"<2.0" scikit-learn joblib scapy && \
    pip install --no-cache-dir torch==2.0.1 --index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir \
    torch-scatter torch-sparse torch-cluster torch-spline-conv \
    -f https://data.pyg.org/whl/torch-2.0.1+cpu.html && \
    pip install --no-cache-dir torch-geometric

FROM python:3.11-slim
WORKDIR /app

# numpy/pandas use OpenMP runtime
RUN apt-get update -qq && apt-get install -y -qq libgomp1 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

COPY app/ ./app/
COPY static/ ./app/static/
COPY alembic.ini alembic/ ./

RUN useradd -m -s /bin/bash sentinel && chown -R sentinel:sentinel /app
USER sentinel

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=15s --retries=3 --start-period=60s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/system/health')"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--proxy-headers"]
