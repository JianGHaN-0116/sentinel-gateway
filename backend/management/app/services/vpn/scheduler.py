"""
VPN 检测后台调度器 — FlowMiner GNN 版本

在 management app 启动时自动注册，每 30 秒运行一次批量检测。
与旧版区别：FlowMiner 需要 3-5 分钟的窗口积累 flow 才能有效构图。
"""
from __future__ import annotations

import asyncio
import logging

from app.services.vpn import run_vpn_detection_batch, DEFAULT_THRESHOLD

logger = logging.getLogger(__name__)

# 检测间隔 (秒) — FlowMiner 图级检测需要足够的窗口积累
DETECTION_INTERVAL = 30
# 向后查看窗口 (分钟) — 至少 3 分钟以确保有效 flow 积累
LOOKBACK_MINUTES = 5

_scheduler_task: asyncio.Task | None = None


async def _run_loop():
    """后台循环：每 DETECTION_INTERVAL 秒运行一次 VPN 批量检测"""
    import asyncio as _asyncio

    # 首次延迟 10 秒，避免阻塞 startup（FlowMiner 模型加载约 2 秒）
    await _asyncio.sleep(10)

    while True:
        try:
            result = await _asyncio.to_thread(
                run_vpn_detection_batch,
                threshold=DEFAULT_THRESHOLD,
                lookback_minutes=LOOKBACK_MINUTES,
            )
            if result.get("total", 0) > 0:
                logger.info(
                    "FlowMiner VPN detection: total=%d vpn=%d nonvpn=%d "
                    "users=%d users_vpn=%d errors=%d",
                    result.get("total", 0),
                    result.get("vpn_count", 0),
                    result.get("nonvpn_count", 0),
                    result.get("users_scanned", 0),
                    result.get("users_vpn", 0),
                    result.get("errors", 0),
                )
        except Exception:
            logger.exception("FlowMiner VPN detection batch failed")
        await asyncio.sleep(DETECTION_INTERVAL)


def start_scheduler():
    """启动后台 VPN 检测调度器。在 FastAPI startup 中调用。"""
    global _scheduler_task
    if _scheduler_task is not None and not _scheduler_task.done():
        return
    _scheduler_task = asyncio.create_task(_run_loop())
    logger.info(
        "FlowMiner VPN detection scheduler started (interval=%ds, lookback=%dm)",
        DETECTION_INTERVAL, LOOKBACK_MINUTES,
    )


def stop_scheduler():
    """停止后台调度器。在 FastAPI shutdown 中调用。"""
    global _scheduler_task
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        logger.info("FlowMiner VPN detection scheduler stopped")
