"""
Sentinel Gateway — System Management API
Network interfaces, database config, API keys, audit logs.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, get_current_superuser, require_setup_completed
from app.core.database import get_db
from app.core.security import decrypt_secret, encrypt_secret, hash_fingerprint
from app.models import (
    AdminUser,
    ApiCredential,
    DatabaseConfig,
    NetworkInterface,
    NetworkRuntimeState,
    SystemAuditLog,
)
from app.schemas import (
    ApiCredentialCreate,
    ApiCredentialResponse,
    AuditLogResponse,
    MessageResponse,
    NetworkInterfaceResponse,
    PaginatedResponse,
)

router = APIRouter()


# ─── Network Interfaces ────────────────────────────────────────────────

@router.get("/network/interfaces")
async def list_network_interfaces(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List configured interfaces with live runtime state from sysfs."""
    from pathlib import Path

    def _read(p: str) -> str:
        try: return Path(p).read_text().strip()
        except: return ""

    result = await db.execute(select(NetworkInterface).order_by(NetworkInterface.name))
    interfaces = result.scalars().all()

    # Build live sysfs data map
    live = {}
    for net_path in ["/host/sys/class/net", "/sys/class/net"]:
        base = Path(net_path)
        if not base.exists():
            continue
        for entry in sorted(base.iterdir()):
            name = entry.name
            mac = _read(str(entry / "address"))
            speed = _read(str(entry / "speed"))
            carrier = _read(str(entry / "carrier"))
            operstate = _read(str(entry / "operstate"))
            rx = _read(str(entry / "statistics/rx_bytes"))
            tx = _read(str(entry / "statistics/tx_bytes"))
            speed_val = None
            try:
                s = int(speed); speed_val = s if s > 0 else None
            except ValueError:
                pass
            rx_val = int(rx) if rx else 0
            tx_val = int(tx) if tx else 0
            live[name] = {
                "mac_address": mac or None,
                "speed_mbps": speed_val,
                "link_up": carrier == "1" or operstate == "up",
                "rx_bytes": rx_val,
                "tx_bytes": tx_val,
            }
        if live:
            break

    items = []
    for iface in interfaces:
        ld = live.get(iface.name, {})
        items.append({
            "id": iface.id,
            "name": iface.name,
            "mac_address": iface.mac_address or ld.get("mac_address"),
            "role": iface.role,
            "ip_address": iface.ip_address,
            "netmask": iface.netmask,
            "gateway": iface.gateway,
            "mtu": iface.mtu,
            "speed_mbps": ld.get("speed_mbps"),
            "enabled": iface.enabled,
            "link_up": ld.get("link_up", False),
            "rx_bytes": ld.get("rx_bytes", 0),
            "tx_bytes": ld.get("tx_bytes", 0),
        })

    return items


@router.put("/network/interfaces/{interface_id}")
async def update_network_interface(
    interface_id: int,
    ip_address: str | None = None,
    netmask: str | None = None,
    gateway: str | None = None,
    mtu: int | None = None,
    enabled: bool | None = None,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Update a network interface configuration."""
    result = await db.execute(
        select(NetworkInterface).where(NetworkInterface.id == interface_id)
    )
    iface = result.scalar_one_or_none()
    if iface is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Interface not found")

    if ip_address is not None:
        iface.ip_address = ip_address
    if netmask is not None:
        iface.netmask = netmask
    if gateway is not None:
        iface.gateway = gateway
    if mtu is not None:
        iface.mtu = mtu
    if enabled is not None:
        iface.enabled = enabled

    await db.commit()
    return {"message": f"Interface '{iface.name}' updated", "id": iface.id}


# ─── Database Configuration ────────────────────────────────────────────

@router.get("/database")
async def get_database_config(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get current database configuration (passwords masked)."""
    result = await db.execute(select(DatabaseConfig).order_by(DatabaseConfig.db_type))
    configs = result.scalars().all()

    return [
        {
            "id": c.id,
            "db_type": c.db_type,
            "host": c.host,
            "port": c.port,
            "username": c.username,
            "database_name": c.database_name,
            "enabled": c.enabled,
            "extra_params": c.extra_params,
        }
        for c in configs
    ]


# ─── API Keys Management ───────────────────────────────────────────────

@router.get("/api-keys", response_model=PaginatedResponse)
async def list_api_keys(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all API credentials (keys masked)."""
    count_result = await db.execute(select(func.count()).select_from(ApiCredential))
    total = count_result.scalar() or 0

    result = await db.execute(
        select(ApiCredential)
        .order_by(ApiCredential.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    creds = result.scalars().all()

    return PaginatedResponse(
        items=[ApiCredentialResponse.model_validate(c).model_dump() for c in creds],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("/api-keys", response_model=ApiCredentialResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    req: ApiCredentialCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Add a new API credential (encrypted at rest)."""
    credential = ApiCredential(
        provider=req.provider,
        credential_type=req.credential_type.value,
        encrypted_value=encrypt_secret(req.api_key),
        key_fingerprint=hash_fingerprint(req.api_key),
    )
    db.add(credential)
    await db.commit()
    await db.refresh(credential)

    return ApiCredentialResponse.model_validate(credential)


@router.delete("/api-keys/{key_id}", response_model=MessageResponse)
async def delete_api_key(
    key_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete an API credential."""
    result = await db.execute(select(ApiCredential).where(ApiCredential.id == key_id))
    cred = result.scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")

    await db.delete(cred)
    await db.commit()
    return MessageResponse(message=f"API key for '{cred.provider}' deleted")


# ─── Audit Log ─────────────────────────────────────────────────────────

@router.get("/audit", response_model=PaginatedResponse)
async def query_audit_log(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    actor: str | None = Query(default=None),
    action: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query system audit logs."""
    query = select(SystemAuditLog)

    if actor:
        query = query.where(SystemAuditLog.actor == actor)
    if action:
        query = query.where(SystemAuditLog.action == action)
    if resource_type:
        query = query.where(SystemAuditLog.resource_type == resource_type)
    if start_time:
        query = query.where(SystemAuditLog.created_at >= start_time)
    if end_time:
        query = query.where(SystemAuditLog.created_at <= end_time)

    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    query = query.order_by(SystemAuditLog.created_at.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)

    result = await db.execute(query)
    logs = result.scalars().all()

    return PaginatedResponse(
        items=[AuditLogResponse.model_validate(log).model_dump() for log in logs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


# ─── System Health ─────────────────────────────────────────────────────

@router.get("/health")
async def system_health():
    """Public system health check (no auth required)."""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "components": {
            "api": "ok",
            "database": "ok",
            "dataplane": "checking",
        },
    }


# ─── AI Provider Config ────────────────────────────────────────────────

@router.get("/ai-config")
async def get_ai_config(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get AI provider configuration."""
    from app.models import AIProviderConfig

    result = await db.execute(select(AIProviderConfig).limit(1))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        return {
            "provider_name": "", "api_base_url": "",
            "default_model": "gpt-4o", "enabled": False, "credential_id": 0,
        }
    return {
        "id": cfg.id, "provider_name": cfg.provider_name,
        "api_base_url": cfg.api_base_url or "",
        "default_model": cfg.default_model or "gpt-4o",
        "enabled": cfg.enabled, "credential_id": cfg.credential_id,
    }


@router.put("/ai-config")
async def update_ai_config(
    provider_name: str | None = None,
    api_base_url: str | None = None,
    default_model: str | None = None,
    credential_id: int | None = None,
    enabled: bool | None = None,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Update AI provider configuration."""
    from app.models import AIProviderConfig

    result = await db.execute(select(AIProviderConfig).limit(1))
    cfg = result.scalar_one_or_none()
    if cfg is None:
        cfg = AIProviderConfig(provider_name=provider_name or "default")
        db.add(cfg)
    if provider_name is not None:
        cfg.provider_name = provider_name
    if api_base_url is not None:
        cfg.api_base_url = api_base_url
    if default_model is not None:
        cfg.default_model = default_model
    if credential_id is not None:
        cfg.credential_id = credential_id
    if enabled is not None:
        cfg.enabled = enabled
    await db.commit()
    return {"status": "ok"}
