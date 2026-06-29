"""
Tor 检测后台调度器 — DF 1D-CNN 版本

在 management app 启动时自动注册，定期扫描 pcap 输出目录，
对每个新的 pcap 文件触发 Tor 检测，结果写入 ClickHouse。

去重策略：从 ClickHouse tor_detection_event 查询已处理的 pcap 路径，
避免使用本地状态文件（4 worker 进程并发写同一个文件会导致重复/遗漏）。
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
import warnings
from typing import Optional

logger = logging.getLogger(__name__)

# 调度间隔 (秒) — 每 30 秒扫描一次新 pcap 文件
SCAN_INTERVAL = 30

# 每个周期最多处理秒数 — 防止 CPU 长时间满载
MAX_CYCLE_SECONDS = 25

# 每个周期最多处理文件数 — 防止积压文件一次耗尽 CPU
MAX_FILES_PER_CYCLE = 10

# 文件间最小间隔 (秒) — 给 CPU 喘息时间
INTER_FILE_DELAY = 0.5

_scheduler_task: Optional[asyncio.Task] = None


def _get_processed_pcaps() -> set:
    """从 ClickHouse 查询已经检测过的 pcap 文件路径。"""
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
            "SELECT DISTINCT pcap_path FROM tor_detection_event"
            " WHERE event_time >= now() - INTERVAL 2 DAY"
        )
        return {row[0] for row in rows}
    except Exception:
        # ClickHouse 不可用时返回空集，后续重试
        return set()


async def _run_loop():
    """后台循环：每 SCAN_INTERVAL 秒扫描一次 pcap 目录。"""
    import asyncio as _asyncio
    import random

    warnings.filterwarnings("ignore", category=UserWarning, module="torch")

    from app.core.settings import get_settings
    settings = get_settings()
    pcap_dir = getattr(settings, "tor_pcap_dir", "/var/lib/sentinel/tor_captures")

    # 随机延迟避免 4 worker 同时启动
    await _asyncio.sleep(15 + random.uniform(0, 5))
    print(f"[TOR] Scheduler loop started, scanning: {pcap_dir}", flush=True)

    if not os.path.isdir(pcap_dir):
        logger.warning("Tor pcap directory does not exist: %s — scheduler idle", pcap_dir)

    while True:
        try:
            if not os.path.isdir(pcap_dir):
                await asyncio.sleep(SCAN_INTERVAL)
                continue

            # 扫描目录
            all_pcap_files = set()
            for fname in os.listdir(pcap_dir):
                if fname.endswith((".pcap", ".pcapng")):
                    all_pcap_files.add(os.path.join(pcap_dir, fname))

            if not all_pcap_files:
                await asyncio.sleep(SCAN_INTERVAL)
                continue

            # ClickHouse 去重
            processed = _get_processed_pcaps()
            new_files = sorted(all_pcap_files - processed)

            if new_files:
                print(f"[TOR] Found {len(new_files)} new pcap file(s)", flush=True)

                cycle_start = time.time()
                processed_count = 0
                for pcap_path in new_files:
                    # Per-cycle time budget: stop if we've spent too long
                    if time.time() - cycle_start > MAX_CYCLE_SECONDS:
                        print(f"[TOR] Cycle time budget exhausted after {processed_count} file(s)", flush=True)
                        break

                    # Per-cycle file cap: stop if we've processed enough
                    if processed_count >= MAX_FILES_PER_CYCLE:
                        print(f"[TOR] Cycle file cap reached ({MAX_FILES_PER_CYCLE})", flush=True)
                        break

                    # Skip files older than 2 hours — stale backlog is not worth
                    # burning CPU on; the dataplane will keep generating fresh ones.
                    age_s = time.time() - os.path.getmtime(pcap_path)
                    if age_s > 7200:
                        continue

                    try:
                        result = await _asyncio.to_thread(_detect_and_store, pcap_path)
                        if result:
                            print(
                                f"[TOR] Detection done: {os.path.basename(pcap_path)} "
                                f"sessions={result.get('total_sessions', 0)} "
                                f"tor={result.get('tor_sessions', 0)} "
                                f"normal={result.get('normal_sessions', 0)} "
                                f"elapsed={result.get('elapsed_ms', 0):.0f}ms",
                                flush=True,
                            )
                        processed_count += 1
                        # Pause between files so the CPU doesn't saturate
                        await asyncio.sleep(INTER_FILE_DELAY)
                    except Exception:
                        logger.exception("Tor detection failed for %s", pcap_path)

            # 清理旧 pcap 文件（保留最近 200 个）
            _cleanup_old_pcaps(pcap_dir, keep=200)

        except Exception:
            logger.exception("Tor scheduler loop error")

        await asyncio.sleep(SCAN_INTERVAL)


def _detect_and_store(pcap_path: str) -> Optional[dict]:
    """对单个 pcap 文件运行检测并将结果写入 ClickHouse。"""
    from app.services.tor.detector import get_detector

    detector = get_detector()
    result = detector.run(pcap_path)
    _store_results(pcap_path, result)
    return result


def _store_results(pcap_path: str, result: dict) -> None:
    """将检测结果批量写入 ClickHouse tor_detection_event 表。"""
    try:
        from datetime import datetime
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

        event_time = datetime.utcnow()
        rows = []
        for r in result.get("results", []):
            rows.append((
                event_time,
                pcap_path,
                int(r["sample_index"]),
                int(r["prediction"]),
                str(r["label"]),
                str(r.get("src_ip", "")),
                str(r.get("dst_ip", "")),
                int(r.get("src_port", 0)),
                int(r.get("dst_port", 0)),
                str(r.get("protocol", "")),
                str(r.get("src_mac", "")),
                str(r.get("dst_mac", "")),
            ))

        if rows:
            ch_client.execute(
                "INSERT INTO tor_detection_event "
                "(event_time, pcap_path, session_index, prediction, label,"
                " src_ip, dst_ip, src_port, dst_port, protocol, src_mac, dst_mac) "
                "VALUES",
                rows,
            )
            logger.debug("Stored %d tor detection results to ClickHouse", len(rows))
    except Exception:
        logger.exception("Failed to store tor detection results to ClickHouse")


def _cleanup_old_pcaps(pcap_dir: str, keep: int = 200, max_size_gb: float = 25.0) -> None:
    """清理旧的 pcap 文件：保留最近 N 个，且总大小不超过 max_size_gb GB。"""
    try:
        pcap_files = sorted(
            [os.path.join(pcap_dir, f) for f in os.listdir(pcap_dir)
             if f.endswith((".pcap", ".pcapng"))],
            key=lambda p: os.path.getmtime(p),
        )
        if not pcap_files:
            return

        # 计算总大小
        sizes = []
        for fp in pcap_files:
            try:
                sizes.append(os.path.getsize(fp))
            except OSError:
                sizes.append(0)

        total_size = sum(sizes)
        max_bytes = int(max_size_gb * 1024 * 1024 * 1024)
        min_keep = min(20, len(pcap_files))  # 至少保留 20 个，除非总数更少

        # 从最旧的开始删，直到满足数量和大小要求
        removed = 0
        for i, fp in enumerate(pcap_files):
            remaining_count = len(pcap_files) - removed
            remaining_size = total_size
            if remaining_count <= keep and remaining_size <= max_bytes:
                break
            if remaining_count <= min_keep:
                break  # 不能删得太少
            try:
                os.remove(fp)
                total_size -= sizes[i]
                removed += 1
            except OSError:
                pass

        if removed:
            logger.info("Cleaned up %d old pcap file(s)", removed)
    except Exception:
        logger.exception("Failed to clean up old pcap files")


def start_scheduler():
    """启动后台 Tor 检测调度器。在 FastAPI startup 中调用。"""
    global _scheduler_task
    if _scheduler_task is not None and not _scheduler_task.done():
        return
    loop = asyncio.get_running_loop()
    _scheduler_task = loop.create_task(_run_loop())
    logger.info("Tor detection scheduler started (interval=%ds)", SCAN_INTERVAL)
    print(f"[TOR] Scheduler started: interval={SCAN_INTERVAL}s", flush=True)


def stop_scheduler():
    """停止后台调度器。在 FastAPI shutdown 中调用。"""
    global _scheduler_task
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        logger.info("Tor detection scheduler stopped")
