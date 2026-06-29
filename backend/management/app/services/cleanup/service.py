"""
数据清理服务
============

后台定期检查 pcap 目录与数据库累计大小，当满足以下任一条件时触发清理：

1. pcap + ClickHouse + PostgreSQL 累计超过 50 GB
2. 距离上次清理超过 2 天

清理策略：
- pcap 文件：删除超过 24 小时的文件（保留至少 50 个最新文件）
- ClickHouse：删除超过 7 天的旧分区数据（TTL 之外的主动清理）
- PostgreSQL：VACUUM 回收空间（不删数据，只回收死元组）

**注意**：不会清理 /etc/sentinel/ 下的配置文件。
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timedelta
from typing import Optional

logger = logging.getLogger(__name__)

# ─── 配置常量 ────────────────────────────────────────────────────────
# 检查间隔 (秒) — 30 分钟
CHECK_INTERVAL = int(os.environ.get("SENTINEL_CLEANUP_CHECK_INTERVAL", 1800))

# 触发阈值：pcap + DB 累计大小 (GB)
MAX_TOTAL_SIZE_GB = float(os.environ.get("SENTINEL_CLEANUP_MAX_SIZE_GB", 50))

# 触发阈值：距离上次清理的最大天数
MAX_CLEANUP_AGE_DAYS = int(os.environ.get("SENTINEL_CLEANUP_MAX_AGE_DAYS", 2))

# pcap 文件保留：只保留最近多少小时的文件
PCAP_MAX_AGE_HOURS = int(os.environ.get("SENTINEL_CLEANUP_PCAP_MAX_AGE_H", 24))

# pcap 文件至少保留个数
PCAP_MIN_KEEP = int(os.environ.get("SENTINEL_CLEANUP_PCAP_MIN_KEEP", 50))

# ClickHouse 数据保留天数
CH_RETENTION_DAYS = int(os.environ.get("SENTINEL_CLEANUP_CH_RETENTION_DAYS", 7))

# PostgreSQL 是否执行 VACUUM
PG_VACUUM_ENABLED = os.environ.get("SENTINEL_CLEANUP_PG_VACUUM", "true").lower() == "true"

# 上次清理时间戳文件
LAST_CLEANUP_FILE = "/tmp/sentinel_last_cleanup_ts"

_scheduler_task: Optional[asyncio.Task] = None


# ─── 磁盘大小检查 ────────────────────────────────────────────────────

def _get_pcap_dir_size(pcap_dir: str) -> int:
    """获取 pcap 目录总大小 (bytes)。"""
    total = 0
    if not os.path.isdir(pcap_dir):
        return 0
    for dirpath, _, filenames in os.walk(pcap_dir):
        for f in filenames:
            try:
                total += os.path.getsize(os.path.join(dirpath, f))
            except OSError:
                pass
    return total


def _get_clickhouse_size_bytes() -> int:
    """通过 SQL 查询 ClickHouse 数据总大小 (bytes)。"""
    try:
        from clickhouse_driver import Client as CHClient
        from app.core.settings import get_settings

        ch_settings = get_settings().clickhouse
        ch_client = CHClient(
            host=ch_settings.host,
            port=ch_settings.port,
            user=ch_settings.user,
            password=ch_settings.password.get_secret_value(),
            database=ch_settings.database,
        )
        rows = ch_client.execute(
            "SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database = %(db)s",
            {"db": ch_settings.database},
        )
        return int(rows[0][0] or 0)
    except Exception:
        logger.exception("Failed to query ClickHouse size")
        return 0


def _get_postgresql_size_bytes() -> int:
    """通过 SQL 查询 PostgreSQL 数据总大小 (bytes)。使用同步连接，因为本函数在线程池中运行。"""
    try:
        import psycopg2
        from app.core.settings import get_settings

        pg_settings = get_settings().postgresql
        conn = psycopg2.connect(
            host=pg_settings.host,
            port=pg_settings.port,
            user=pg_settings.user,
            password=pg_settings.password.get_secret_value(),
            database=pg_settings.database,
            connect_timeout=5,
        )
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_database_size(current_database())")
                row = cur.fetchone()
                return int(row[0]) if row else 0
        finally:
            conn.close()
    except Exception:
        logger.exception("Failed to query PostgreSQL size")
        return 0


def get_total_size_gb(pcap_dir: str) -> float:
    """获取 pcap + ClickHouse + PostgreSQL 累计大小 (GB)。"""
    pcap_bytes = _get_pcap_dir_size(pcap_dir)
    ch_bytes = _get_clickhouse_size_bytes()
    pg_bytes = _get_postgresql_size_bytes()

    total_gb = (pcap_bytes + ch_bytes + pg_bytes) / (1024 * 1024 * 1024)
    logger.info(
        "Storage check: pcap=%.2f GB, ClickHouse=%.2f GB, PostgreSQL=%.2f GB, total=%.2f GB",
        pcap_bytes / (1024**3), ch_bytes / (1024**3), pg_bytes / (1024**3), total_gb,
    )
    return total_gb


# ─── 清理操作 ─────────────────────────────────────────────────────────

def _cleanup_pcaps(pcap_dir: str) -> int:
    """清理 pcap 文件：删除超过 PCAP_MAX_AGE_HOURS 小时的文件，保留至少 PCAP_MIN_KEEP 个。"""
    if not os.path.isdir(pcap_dir):
        return 0

    try:
        cutoff_time = time.time() - PCAP_MAX_AGE_HOURS * 3600

        # 收集所有 pcap 文件及其信息
        pcap_files = []
        for fname in os.listdir(pcap_dir):
            if fname.endswith((".pcap", ".pcapng")):
                fpath = os.path.join(pcap_dir, fname)
                try:
                    mtime = os.path.getmtime(fpath)
                    size = os.path.getsize(fpath)
                    pcap_files.append((fpath, mtime, size))
                except OSError:
                    pass

        # 按修改时间排序 (最旧在前)
        pcap_files.sort(key=lambda x: x[1])

        removed = 0
        for fpath, mtime, _ in pcap_files:
            # 只删除超过保留时间的文件
            if mtime >= cutoff_time:
                continue  # 不够旧，跳过
            # 保证至少保留 PCAP_MIN_KEEP 个文件
            remaining = len(pcap_files) - removed
            if remaining <= PCAP_MIN_KEEP:
                break
            try:
                os.remove(fpath)
                removed += 1
                logger.debug("Removed old pcap: %s", os.path.basename(fpath))
            except OSError:
                pass

        if removed:
            logger.info("Cleaned up %d old pcap file(s) (age > %dh)", removed, PCAP_MAX_AGE_HOURS)
        return removed
    except Exception:
        logger.exception("Failed to clean up old pcap files")
        return 0


def _cleanup_clickhouse() -> dict:
    """清理 ClickHouse 旧数据：删除超过 CH_RETENTION_DAYS 天的分区。"""
    tables = [
        "flow_logs", "dns_logs", "tls_logs", "http_logs",
        "policy_hit_logs", "dlp_events", "system_metrics",
        "app_identification_logs", "vpn_flow_event", "vpn_session",
        "tor_detection_event",
    ]
    results = {}
    try:
        from clickhouse_driver import Client as CHClient
        from app.core.settings import get_settings

        ch_settings = get_settings().clickhouse
        ch_client = CHClient(
            host=ch_settings.host,
            port=ch_settings.port,
            user=ch_settings.user,
            password=ch_settings.password.get_secret_value(),
            database=ch_settings.database,
        )

        for table in tables:
            try:
                # 检查表是否存在
                exists = ch_client.execute(
                    "SELECT count() FROM system.tables WHERE database = %(db)s AND name = %(name)s",
                    {"db": ch_settings.database, "name": table},
                )
                if not exists or not exists[0][0]:
                    continue

                # 删除旧数据
                result = ch_client.execute(
                    f"ALTER TABLE {table} DELETE WHERE timestamp < now() - INTERVAL %(days)s DAY",
                    {"days": CH_RETENTION_DAYS},
                )
                # ClickHouse ALTER TABLE DELETE 是异步的，返回空
                results[table] = "submitted"
                logger.info("ClickHouse cleanup submitted for table: %s", table)
            except Exception:
                logger.exception("ClickHouse cleanup failed for table: %s", table)
                results[table] = "failed"
    except Exception:
        logger.exception("Failed to connect to ClickHouse for cleanup")
    return results


def _vacuum_postgresql() -> bool:
    """对 PostgreSQL 执行 VACUUM 回收死元组空间。"""
    if not PG_VACUUM_ENABLED:
        return False
    try:
        import psycopg2
        from app.core.settings import get_settings

        pg_settings = get_settings().postgresql
        conn = psycopg2.connect(
            host=pg_settings.host,
            port=pg_settings.port,
            user=pg_settings.user,
            password=pg_settings.password.get_secret_value(),
            database=pg_settings.database,
        )
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("VACUUM ANALYZE")
            logger.info("PostgreSQL VACUUM ANALYZE completed")
        finally:
            conn.close()
        return True
    except Exception:
        logger.exception("PostgreSQL VACUUM failed")
        return False


# ─── 上次清理时间 ─────────────────────────────────────────────────────

def _get_last_cleanup_time() -> Optional[float]:
    """读取上次清理时间戳。"""
    try:
        with open(LAST_CLEANUP_FILE, "r") as f:
            return float(f.read().strip())
    except (FileNotFoundError, ValueError):
        return None


def _set_last_cleanup_time() -> None:
    """写入本次清理时间戳。"""
    try:
        with open(LAST_CLEANUP_FILE, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass


# ─── 主清理流程 ───────────────────────────────────────────────────────

def run_cleanup(pcap_dir: str) -> dict:
    """执行完整的清理流程。

    Returns:
        {"triggered": bool, "reason": str, "total_size_gb": float,
         "pcap_removed": int, "clickhouse": dict, "pg_vacuum": bool}
    """
    total_gb = get_total_size_gb(pcap_dir)
    last_cleanup = _get_last_cleanup_time()

    # 判断是否需要触发清理
    trigger_reasons = []

    if total_gb >= MAX_TOTAL_SIZE_GB:
        trigger_reasons.append(f"size ({total_gb:.1f} GB >= {MAX_TOTAL_SIZE_GB} GB)")

    if last_cleanup is not None:
        age_hours = (time.time() - last_cleanup) / 3600
        if age_hours >= MAX_CLEANUP_AGE_DAYS * 24:
            trigger_reasons.append(f"age ({age_hours:.1f}h >= {MAX_CLEANUP_AGE_DAYS}d)")
    else:
        # 从未清理过
        trigger_reasons.append("first run")

    if not trigger_reasons:
        logger.debug(
            "Cleanup not triggered: total=%.1f GB, last_cleanup=%s",
            total_gb,
            datetime.fromtimestamp(last_cleanup).isoformat() if last_cleanup else "never",
        )
        return {
            "triggered": False,
            "reason": "below threshold",
            "total_size_gb": round(total_gb, 2),
            "pcap_removed": 0,
            "clickhouse": {},
            "pg_vacuum": False,
        }

    reason = ", ".join(trigger_reasons)
    logger.info("Cleanup triggered: %s", reason)
    print(f"[CLEANUP] Triggered: {reason} (total={total_gb:.1f} GB)", flush=True)

    # 执行清理
    pcap_removed = _cleanup_pcaps(pcap_dir)
    ch_results = _cleanup_clickhouse()
    pg_ok = _vacuum_postgresql()

    _set_last_cleanup_time()

    return {
        "triggered": True,
        "reason": reason,
        "total_size_gb": round(total_gb, 2),
        "pcap_removed": pcap_removed,
        "clickhouse": ch_results,
        "pg_vacuum": pg_ok,
    }


# ─── 后台调度器 ───────────────────────────────────────────────────────

async def _run_loop():
    """后台循环：每 CHECK_INTERVAL 秒检查并执行清理。"""
    import asyncio as _asyncio

    # 首次延迟 60 秒，让系统先稳定运行
    await _asyncio.sleep(60)

    from app.core.settings import get_settings
    settings = get_settings()
    pcap_dir = getattr(settings, "tor_pcap_dir", "/var/lib/sentinel/tor_captures")

    print(f"[CLEANUP] Scheduler started: check_interval={CHECK_INTERVAL}s, "
          f"max_size={MAX_TOTAL_SIZE_GB}GB, max_age={MAX_CLEANUP_AGE_DAYS}d",
          flush=True)

    while True:
        try:
            result = await _asyncio.to_thread(run_cleanup, pcap_dir)
            if result.get("triggered"):
                print(f"[CLEANUP] Done: reason={result['reason']}, "
                      f"pcap_removed={result['pcap_removed']}, "
                      f"pg_vacuum={result['pg_vacuum']}",
                      flush=True)
                logger.info("Cleanup result: %s", result)
        except Exception:
            logger.exception("Cleanup scheduler error")

        await asyncio.sleep(CHECK_INTERVAL)


def start_scheduler():
    """启动后台清理调度器。在 FastAPI startup 中调用。"""
    global _scheduler_task
    if _scheduler_task is not None and not _scheduler_task.done():
        return
    _scheduler_task = asyncio.create_task(_run_loop())
    logger.info("Cleanup scheduler started (interval=%ds, max_size=%.0fGB, max_age=%dd)",
                CHECK_INTERVAL, MAX_TOTAL_SIZE_GB, MAX_CLEANUP_AGE_DAYS)


def stop_scheduler():
    """停止后台调度器。在 FastAPI shutdown 中调用。"""
    global _scheduler_task
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        logger.info("Cleanup scheduler stopped")
