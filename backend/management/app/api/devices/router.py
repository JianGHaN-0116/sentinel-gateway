"""
Sentinel Gateway — Devices API
"""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser, NetworkDevice
from app.schemas import MessageResponse, PaginatedResponse

router = APIRouter()

@router.get("", response_model=PaginatedResponse)
async def list_devices(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    search: str | None = Query(default=None),
    device_type: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    query = select(NetworkDevice)
    if search:
        query = query.where(
            (NetworkDevice.mac_address.ilike(f"%{search}%"))
            | (NetworkDevice.ip_address.ilike(f"%{search}%"))
            | (NetworkDevice.hostname.ilike(f"%{search}%"))
        )
    if device_type:
        query = query.where(NetworkDevice.device_type == device_type)

    count_q = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_q)).scalar() or 0
    query = query.order_by(NetworkDevice.last_seen.desc().nullslast()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    devices = result.scalars().all()

    return PaginatedResponse(
        items=[{
            "id": d.id, "mac_address": d.mac_address, "ip_address": d.ip_address,
            "hostname": d.hostname, "device_type": d.device_type,
            "os_family": d.os_family, "vendor": d.vendor, "device_group": d.device_group,
            "is_trusted": d.is_trusted, "is_quarantined": d.is_quarantined,
            "risk_score": d.risk_score, "first_seen": d.first_seen.isoformat() if d.first_seen else None,
            "last_seen": d.last_seen.isoformat() if d.last_seen else None,
        } for d in devices],
        total=total, page=page, page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )

@router.post("/{device_id}/quarantine", response_model=MessageResponse)
async def quarantine_device(device_id: int, db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed), _user: AdminUser = Depends(get_current_user)):
    result = await db.execute(select(NetworkDevice).where(NetworkDevice.id == device_id))
    device = result.scalar_one_or_none()
    if device is None: return MessageResponse(message="Device not found", detail="")
    device.is_quarantined = True; await db.commit()
    return MessageResponse(message=f"Device {device.mac_address} quarantined")

@router.post("/{device_id}/trust", response_model=MessageResponse)
async def trust_device(device_id: int, db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed), _user: AdminUser = Depends(get_current_user)):
    result = await db.execute(select(NetworkDevice).where(NetworkDevice.id == device_id))
    device = result.scalar_one_or_none()
    if device is None: return MessageResponse(message="Device not found", detail="")
    device.is_trusted = True; await db.commit()
    return MessageResponse(message=f"Device {device.mac_address} trusted")
