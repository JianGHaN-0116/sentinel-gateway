"""
Sentinel Gateway — Setup Wizard API
First-time deployment initialization flow.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import (
    decrypt_secret,
    encrypt_secret,
    hash_fingerprint,
    hash_password,
)
from app.models import (
    AdminUser,
    ApiCredential,
    DatabaseConfig,
    NetworkInterface,
    NetworkRole,
    PolicySet,
    RetentionPolicy,
    SystemAuditLog,
    SystemInitState,
)
from app.models.policy import (
    DLPPolicyTemplate,
    DLPRule,
    DLPRuleGroup,
)
from app.schemas import (
    MessageResponse,
    SetupAdminRequest,
    SetupAIRequest,
    SetupDatabaseRequest,
    SetupDefaultPolicyRequest,
    SetupDLPRequest,
    SetupFeatureLibraryRequest,
    SetupNetworkRequest,
    SetupStatusResponse,
)

router = APIRouter()


# ─── Interface Detection ───────────────────────────────────────────────

# Interface name prefixes that indicate virtual/non-physical NICs
_VIRTUAL_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "tun", "tap", "vnet")


def _is_physical_nic(name: str) -> bool:
    """Check if interface name looks like a physical NIC (not virtual)."""
    return not any(name.startswith(p) for p in _VIRTUAL_PREFIXES)


def _read_sysfs(path: str) -> str:
    """Safely read a sysfs file."""
    try:
        return Path(path).read_text().strip()
    except (OSError, PermissionError):
        return ""


def detect_network_interfaces() -> list[dict]:
    """Detect physical network interfaces on the host.

    Tries /host/sys/class/net first (Docker bind mount), falls back to /sys/class/net.
    Filters out known virtual interfaces (docker bridges, veth pairs, etc.).
    Works with both real directories and symlinks (common in containers).
    """
    interfaces = []
    for net_path in ["/host/sys/class/net", "/sys/class/net"]:
        base = Path(net_path)
        if not base.exists():
            continue
        for iface_entry in sorted(base.iterdir()):
            name = iface_entry.name
            if not _is_physical_nic(name):
                continue

            mac = _read_sysfs(str(iface_entry / "address"))
            speed_str = _read_sysfs(str(iface_entry / "speed"))
            carrier = _read_sysfs(str(iface_entry / "carrier"))
            operstate = _read_sysfs(str(iface_entry / "operstate"))

            speed_mbps = None
            try:
                s = int(speed_str)
                if s > 0:
                    speed_mbps = s
            except ValueError:
                pass

            link_up = carrier == "1" or operstate == "up"

            interfaces.append({
                "name": name,
                "mac_address": mac or None,
                "speed_mbps": speed_mbps,
                "link_up": link_up,
            })

        if interfaces:
            break

    return interfaces


@router.get("/interfaces")
async def get_interfaces():
    """Scan and return physical network interfaces on the host.

    Reads /sys/class/net (or /host/sys/class/net in Docker).
    Returns only physical NICs — filtered by presence of device symlink.
    """
    interfaces = detect_network_interfaces()
    return {"interfaces": interfaces, "count": len(interfaces)}


# ─── Status ────────────────────────────────────────────────────────────

@router.get("/status", response_model=SetupStatusResponse)
async def get_setup_status(db: AsyncSession = Depends(get_db)):
    """Check whether the system has been initialized."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()

    if state is None:
        return SetupStatusResponse(initialized=False)

    return SetupStatusResponse(
        initialized=state.initialized,
        setup_version=state.setup_version,
        initialized_at=state.initialized_at,
    )


def _ensure_not_initialized(db_session, state: SystemInitState | None):
    if state is not None and state.initialized:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="System is already initialized. Setup wizard is locked.",
        )


def _audit_log_params(
    actor: str, action: str, resource_type: str, detail: dict, success: bool = True
) -> dict:
    return {
        "actor": actor,
        "action": action,
        "resource_type": resource_type,
        "detail": detail,
        "success": success,
        "created_at": datetime.now(timezone.utc),
    }


# ─── Step 1: Create Admin ──────────────────────────────────────────────

@router.post("/admin", response_model=MessageResponse, status_code=status.HTTP_201_CREATED)
async def setup_admin(req: SetupAdminRequest, db: AsyncSession = Depends(get_db)):
    """Step 1: Create the initial system administrator."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    # Check for existing admin
    existing = await db.execute(
        select(AdminUser).where(AdminUser.username == req.username)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Administrator username already exists",
        )

    admin = AdminUser(
        username=req.username,
        password_hash=hash_password(req.password),
        email=req.email,
        phone=req.phone,
        full_name=req.full_name,
        mfa_enabled=req.mfa_enabled,
        is_superuser=True,
        is_active=True,
    )
    db.add(admin)
    await db.flush()

    # Audit log
    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="create_admin",
        resource_type="admin_user",
        resource_id=str(admin.id),
        detail={"username": req.username, "mfa_enabled": req.mfa_enabled},
        success=True,
    ))

    # Create or update init state record
    if state is None:
        state = SystemInitState(initialized=False)
        db.add(state)

    await db.commit()
    return MessageResponse(message="Administrator created successfully")


# ─── Step 2: Configure Deployment Mode ─────────────────────────────────

@router.post("/network", response_model=MessageResponse)
async def setup_network(req: SetupNetworkRequest, db: AsyncSession = Depends(get_db)):
    """Step 2 & 3: Select deployment mode and configure network interfaces."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    # Clear previous network config (bulk delete to avoid session conflicts)
    from sqlalchemy import delete as sa_delete
    await db.execute(sa_delete(NetworkInterface))
    await db.execute(sa_delete(NetworkRole))
    await db.flush()

    # Create interfaces with MAC addresses from sysfs
    interfaces = []
    seen_names = set()
    existing_scan = detect_network_interfaces()
    mac_map = {i["name"]: i.get("mac_address") for i in existing_scan}

    def _add_iface(name: str, role: str):
        if not name:
            return
        if name in seen_names:
            return  # Mirror can share the same NIC as LAN/WAN
        seen_names.add(name)
        interfaces.append(NetworkInterface(
            name=name, role=role, mtu=req.mtu,
            mac_address=mac_map.get(name),
        ))

    if req.deployment_mode.value == "mirror":
        # Mirror mode: mirror_interface is the primary, optional mgmt
        _add_iface(req.mirror_interface, "mirror")
        _add_iface(req.mgmt_interface or "", "mgmt")
        # If user also provided LAN=mirror, that's fine — already added
        _add_iface(req.lan_interface, "lan")
        _add_iface(req.wan_interface, "wan")
    else:
        # Bridge/Router mode: LAN + WAN required, optional MGMT + mirror
        _add_iface(req.lan_interface, "lan")
        _add_iface(req.wan_interface, "wan")
        _add_iface(req.mgmt_interface or "", "mgmt")
        _add_iface(req.mirror_interface or "", "mirror")

    for iface in interfaces:
        db.add(iface)
    await db.flush()

    # Create network role bindings
    for iface in interfaces:
        db.add(NetworkRole(
            interface_id=iface.id,
            deployment_mode=req.deployment_mode.value,
            role=iface.role,
            nat_enabled=req.enable_nat,
            dhcp_enabled=req.enable_dhcp,
        ))

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_network",
        resource_type="network_interfaces",
        detail={
            "deployment_mode": req.deployment_mode.value,
            "lan": req.lan_interface,
            "wan": req.wan_interface,
            "mgmt": req.mgmt_interface,
            "mtu": req.mtu,
        },
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="Network configuration saved")


# ─── Step 4: Configure Database ────────────────────────────────────────

@router.post("/database", response_model=MessageResponse)
async def setup_database(req: SetupDatabaseRequest, db: AsyncSession = Depends(get_db)):
    """Step 4: Configure database connections and retention policy."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    # PostgreSQL config
    db.add(DatabaseConfig(
        db_type="postgresql",
        host=req.pg_host,
        port=req.pg_port,
        username=req.pg_user,
        encrypted_password=encrypt_secret(req.pg_password),
        database_name=req.pg_database,
    ))

    # ClickHouse config
    db.add(DatabaseConfig(
        db_type="clickhouse",
        host=req.ch_host,
        port=req.ch_port,
        username=req.ch_user,
        encrypted_password=encrypt_secret(req.ch_password),
        database_name=req.ch_database,
        extra_params={"http_port": req.ch_http_port},
    ))

    # Retention policy
    for data_type in ["flow_logs", "dns_logs", "tls_logs", "dlp_events", "policy_hit_logs", "system_metrics"]:
        db.add(RetentionPolicy(
            data_type=data_type,
            retention_days=req.retention_days,
            partition_by=req.partition_by,
            compression_enabled=req.compression_enabled,
            raw_payload_enabled=req.raw_payload_enabled and data_type == "flow_logs",
            batch_size=req.batch_size,
        ))

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_database",
        resource_type="database_config",
        detail={
            "pg_host": req.pg_host,
            "ch_host": req.ch_host,
            "retention_days": req.retention_days,
        },
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="Database configuration saved")


# ─── Step 5: Configure Feature Library ─────────────────────────────────

@router.post("/feature-library", response_model=MessageResponse)
async def setup_feature_library(
    req: SetupFeatureLibraryRequest, db: AsyncSession = Depends(get_db)
):
    """Step 5: Configure application identification feature library."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    from app.models import AppFeatureSource

    source = AppFeatureSource(
        name="应用识别特征库",
        source_type="url" if req.source_url else "manual_upload",
        source_url=req.source_url,
        update_interval=req.update_interval,
        auto_update=req.auto_update,
    )
    db.add(source)

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_feature_library",
        resource_type="app_feature_sources",
        detail={
            "source_url": req.source_url,
            "update_interval": req.update_interval,
            "auto_update": req.auto_update,
        },
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="Feature library configuration saved")


@router.post("/feature-library-upload", response_model=MessageResponse)
async def setup_feature_library_upload(
    file: UploadFile = File(...),
    auto_activate: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
):
    """Upload a .bin feature library file during setup and import immediately."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    if not file.filename or not file.filename.endswith(('.bin', '.tar.gz', '.tgz')):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be a .bin or .tar.gz archive",
        )

    file_data = await file.read()
    if len(file_data) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")
    if len(file_data) > 200 * 1024 * 1024:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File too large (max 200MB)")

    from app.services.feature_importer import FeatureLibraryImporter

    try:
        importer = FeatureLibraryImporter(db)
        result_obj = await importer.import_from_bytes(
            file_data,
            source_name=file.filename or "应用识别特征库",
            auto_activate=auto_activate,
        )

        db.add(SystemAuditLog(
            actor="setup_wizard",
            action="upload_feature_library",
            resource_type="app_feature_sources",
            detail={
                "filename": file.filename,
                "version": result_obj.version,
                "signatures": result_obj.signature_count,
            },
            success=True,
        ))
        await db.commit()

        return MessageResponse(
            message=f"特征库导入成功 — {result_obj.signature_count} 条签名",
            detail=f"版本: {result_obj.version}, 状态: {result_obj.status}",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"导入失败: {e}")


# ─── Step 6: Configure AI ──────────────────────────────────────────────

@router.post("/ai", response_model=MessageResponse)
async def setup_ai(req: SetupAIRequest, db: AsyncSession = Depends(get_db)):
    """Step 6: Configure AI API keys and settings."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    from app.models import AIProviderConfig

    if req.api_key:
        credential = ApiCredential(
            provider=req.api_base_url or "default_ai",
            credential_type="ai_api_key",
            encrypted_value=encrypt_secret(req.api_key),
            key_fingerprint=hash_fingerprint(req.api_key),
        )
        db.add(credential)
        await db.flush()
        credential_id = credential.id
    else:
        # No key provided — still save provider config (admin can add key later)
        credential_id = 0

    provider = AIProviderConfig(
        provider_name="default",
        service_type=req.service_type,
        api_base_url=req.api_base_url,
        credential_id=credential_id,
        default_model=req.default_model,
        allow_log_summary=req.allow_log_summary,
        allow_sensitive_content=req.allow_sensitive_content,
        sanitize_before_call=req.sanitize_before_call,
        max_context_length=req.max_context_length,
        enabled=bool(req.api_key),  # Only enable if key was provided
    )
    db.add(provider)

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_ai",
        resource_type="ai_provider_config",
        detail={
            "service_type": req.service_type,
            "model": req.default_model,
            "sanitize": req.sanitize_before_call,
        },
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="AI configuration saved")


# ─── Step 7: Configure DLP ─────────────────────────────────────────────

@router.post("/dlp", response_model=MessageResponse)
async def setup_dlp(req: SetupDLPRequest, db: AsyncSession = Depends(get_db)):
    """Step 7: Configure Data Loss Prevention with default templates."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    # Load template
    template = await db.execute(
        select(DLPPolicyTemplate).where(DLPPolicyTemplate.template_type == req.template)
    )
    template = template.scalar_one_or_none()

    if template and req.enable_default_rules:
        rule_config = template.rule_config
        group = DLPRuleGroup(
            name=template.name,
            description=template.description,
            template=template.template_type,
        )
        db.add(group)
        await db.flush()

        for rule_data in rule_config.get("rules", []):
            db.add(DLPRule(
                rule_group_id=group.id,
                name=rule_data.get("name", "Default Rule"),
                rule_type=rule_data.get("rule_type", "regex"),
                pattern=rule_data.get("pattern"),
                keywords=rule_data.get("keywords"),
                file_extensions=rule_data.get("file_extensions"),
                sensitive_type=rule_data.get("sensitive_type", "id_card"),
                risk_level=rule_data.get("risk_level", "high"),
                action=rule_data.get("action", "block"),
                masking_pattern=rule_data.get("masking_pattern", "****"),
            ))

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_dlp",
        resource_type="dlp_rules",
        detail={"template": req.template, "default_rules": req.enable_default_rules},
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="DLP configuration saved")


# ─── Step 8: Configure Default Policy ──────────────────────────────────

@router.post("/default-policy", response_model=MessageResponse)
async def setup_default_policy(
    req: SetupDefaultPolicyRequest, db: AsyncSession = Depends(get_db)
):
    """Step 8: Set the default access control policy mode."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()
    _ensure_not_initialized(db, state)

    policy_set = PolicySet(
        name="默认策略集",
        description=f"System default policy set ({req.policy_mode.value} mode)",
        priority=1000,
        mode=req.policy_mode.value,
        is_default=True,
    )
    db.add(policy_set)

    db.add(SystemAuditLog(
        actor="setup_wizard",
        action="configure_default_policy",
        resource_type="policy_set",
        detail={"mode": req.policy_mode.value},
        success=True,
    ))

    await db.commit()
    return MessageResponse(message="Default policy configured")


# ─── Data Plane Config Generator ────────────────────────────────────────

_DATA_PLANE_CONFIG_PATH = Path("/etc/sentinel/dataplane.yaml")


def _build_dataplane_config(db: AsyncSession) -> dict:
    """Build data plane YAML config from PostgreSQL setup data."""
    from sqlalchemy import text as sa_text

    # ═══ Deployment mode ════════════════════════════════════════════════
    deployment_mode = "bridge"
    try:
        result = db.execute(
            select(NetworkRole.deployment_mode).limit(1)
        )
        row = result.scalar_one_or_none()
        if row:
            deployment_mode = row
    except Exception:
        pass

    # ═══ Network interfaces ══════════════════════════════════════════════
    lan_iface = ""
    wan_iface = ""
    mgmt_iface = ""
    mirror_iface = ""
    mtu = 1500
    nat_enabled = False
    dhcp_enabled = False

    try:
        # Query interfaces joined with roles for the current deployment mode
        result = db.execute(
            sa_text("""
                SELECT ni.name, ni.mtu, nr.role, nr.nat_enabled, nr.dhcp_enabled
                FROM network_interfaces ni
                JOIN network_roles nr ON nr.interface_id = ni.id
                WHERE nr.deployment_mode = :mode
            """).bindparams(mode=deployment_mode)
        )
        for row in result.fetchall():
            if row.role == "lan":
                lan_iface = row.name
            elif row.role == "wan":
                wan_iface = row.name
            elif row.role == "mgmt":
                mgmt_iface = row.name
            elif row.role == "mirror":
                mirror_iface = row.name
            mtu = row.mtu or mtu
            nat_enabled = row.nat_enabled or nat_enabled
            dhcp_enabled = row.dhcp_enabled or dhcp_enabled
    except Exception:
        pass

    # ═══ ClickHouse config ═══════════════════════════════════════════════
    ch_host = "clickhouse"
    ch_port = 9000
    ch_user = "sentinel"
    ch_password = ""
    ch_db = "sentinel_events"
    try:
        result = db.execute(
            select(DatabaseConfig).where(DatabaseConfig.db_type == "clickhouse").limit(1)
        )
        cfg = result.scalar_one_or_none()
        if cfg:
            ch_host = cfg.host
            ch_port = cfg.port
            ch_user = cfg.username
            ch_db = cfg.database_name
            try:
                ch_password = decrypt_secret(cfg.encrypted_password)
            except Exception:
                ch_password = cfg.encrypted_password
    except Exception:
        pass

    # ═══ PostgreSQL config (self — for data plane rule loading) ═════════
    pg_host = "postgresql"
    pg_port = 5432
    pg_user = "sentinel"
    pg_password = ""
    pg_db = "sentinel_gateway"
    try:
        result = db.execute(
            select(DatabaseConfig).where(DatabaseConfig.db_type == "postgresql").limit(1)
        )
        cfg = result.scalar_one_or_none()
        if cfg:
            pg_host = cfg.host
            pg_port = cfg.port
            pg_user = cfg.username
            pg_db = cfg.database_name
            try:
                pg_password = decrypt_secret(cfg.encrypted_password)
            except Exception:
                pg_password = cfg.encrypted_password
    except Exception:
        pass

    # ═══ Build YAML dict ═════════════════════════════════════════════════
    return {
        "deployment_mode": deployment_mode,
        "capture": {
            "mode": "af_xdp",
            "lan_interface": lan_iface,
            "wan_interface": wan_iface,
            "mgmt_interface": mgmt_iface,
            "mirror_interface": mirror_iface,
            "num_queues": 8,
            "batch_size": 256,
            "mtu": mtu,
            "promiscuous": False,
            "zero_copy": True,
        },
        "flow_table": {
            "max_entries": 2000000,
            "timeout_seconds": 300,
            "cleanup_interval": 30,
            "hash_size": 4194304,
        },
        "classifier": {
            "cache_size": 500000,
            "enable_dns": True,
            "enable_sni": True,
            "enable_ja3": True,
            "enable_l7_payload": True,
            "enable_quic": True,
            "max_payload_length": 4096,
        },
        "policy": {
            "cache_refresh_interval": 30,
            "max_rules": 50000,
        },
        "dlp": {
            "enabled": True,
            "max_payload_scan": 65536,
            "concurrent_scanners": 4,
        },
        "risk": {
            "enabled": True,
            "score_threshold": 30,
            "history_window_sec": 3600,
        },
        "output": {
            "batch_size": 50000,
            "flush_interval": "1s",
            "buffer_size": 1000000,
            "workers": 4,
        },
        "clickhouse": {
            "host": ch_host,
            "port": ch_port,
            "database": ch_db,
            "username": ch_user,
            "password": ch_password,
        },
        "postgresql": {
            "host": pg_host,
            "port": pg_port,
            "user": pg_user,
            "password": pg_password,
            "database": pg_db,
            "sslmode": "disable",
        },
        "management": {
            "socket_path": "/var/run/sentinel/dataplane.sock",
        },
        "performance": {
            "cpu_bind": True,
            "huge_pages": True,
            "prealloc_mbuf": True,
        },
    }


def _write_dataplane_yaml(cfg: dict) -> Path:
    """Write data plane YAML config to the shared volume path using string formatting."""
    out = (
        "# Sentinel Gateway Data Plane — Auto-generated by Setup Wizard\n"
        "# ===============================================================\n"
        "# Do not edit manually — re-run the setup wizard to regenerate.\n"
        "\n"
    )
    out += f"deployment_mode: \"{cfg['deployment_mode']}\"\n"
    out += "\n"

    # capture
    c = cfg["capture"]
    out += "capture:\n"
    out += f"  mode: \"{c['mode']}\"\n"
    out += f"  lan_interface: \"{c['lan_interface']}\"\n"
    out += f"  wan_interface: \"{c['wan_interface']}\"\n"
    out += f"  mgmt_interface: \"{c['mgmt_interface']}\"\n"
    out += f"  mirror_interface: \"{c['mirror_interface']}\"\n"
    out += f"  num_queues: {c['num_queues']}\n"
    out += f"  batch_size: {c['batch_size']}\n"
    out += f"  mtu: {c['mtu']}\n"
    out += f"  promiscuous: {str(c['promiscuous']).lower()}\n"
    out += f"  zero_copy: {str(c['zero_copy']).lower()}\n"
    out += "\n"

    # flow_table
    ft = cfg["flow_table"]
    out += "flow_table:\n"
    out += f"  max_entries: {ft['max_entries']}\n"
    out += f"  timeout_seconds: {ft['timeout_seconds']}\n"
    out += f"  cleanup_interval: {ft['cleanup_interval']}\n"
    out += f"  hash_size: {ft['hash_size']}\n"
    out += "\n"

    # classifier
    cl = cfg["classifier"]
    out += "classifier:\n"
    out += f"  cache_size: {cl['cache_size']}\n"
    out += f"  enable_dns: {str(cl['enable_dns']).lower()}\n"
    out += f"  enable_sni: {str(cl['enable_sni']).lower()}\n"
    out += f"  enable_ja3: {str(cl['enable_ja3']).lower()}\n"
    out += f"  enable_l7_payload: {str(cl['enable_l7_payload']).lower()}\n"
    out += f"  enable_quic: {str(cl['enable_quic']).lower()}\n"
    out += f"  max_payload_length: {cl['max_payload_length']}\n"
    out += "\n"

    # policy
    p = cfg["policy"]
    out += "policy:\n"
    out += f"  cache_refresh_interval: {p['cache_refresh_interval']}\n"
    out += f"  max_rules: {p['max_rules']}\n"
    out += "\n"

    # dlp
    d = cfg["dlp"]
    out += "dlp:\n"
    out += f"  enabled: {str(d['enabled']).lower()}\n"
    out += f"  max_payload_scan: {d['max_payload_scan']}\n"
    out += f"  concurrent_scanners: {d['concurrent_scanners']}\n"
    out += "\n"

    # risk
    r = cfg["risk"]
    out += "risk:\n"
    out += f"  enabled: {str(r['enabled']).lower()}\n"
    out += f"  score_threshold: {r['score_threshold']}\n"
    out += f"  history_window_sec: {r['history_window_sec']}\n"
    out += "\n"

    # output
    o = cfg["output"]
    out += "output:\n"
    out += f"  batch_size: {o['batch_size']}\n"
    out += f"  flush_interval: \"{o['flush_interval']}\"\n"
    out += f"  buffer_size: {o['buffer_size']}\n"
    out += f"  workers: {o['workers']}\n"
    out += "\n"

    # clickhouse
    ch = cfg["clickhouse"]
    out += "clickhouse:\n"
    out += f"  host: \"{ch['host']}\"\n"
    out += f"  port: {ch['port']}\n"
    out += f"  database: \"{ch['database']}\"\n"
    out += f"  username: \"{ch['username']}\"\n"
    out += f"  password: \"{ch['password']}\"\n"
    out += "\n"

    # postgresql
    pg = cfg["postgresql"]
    out += "postgresql:\n"
    out += f"  host: \"{pg['host']}\"\n"
    out += f"  port: {pg['port']}\n"
    out += f"  user: \"{pg['user']}\"\n"
    out += f"  password: \"{pg['password']}\"\n"
    out += f"  database: \"{pg['database']}\"\n"
    out += f"  sslmode: \"{pg['sslmode']}\"\n"
    out += "\n"

    # management
    m = cfg["management"]
    out += "management:\n"
    out += f"  socket_path: \"{m['socket_path']}\"\n"
    out += "\n"

    # performance
    perf = cfg["performance"]
    out += "performance:\n"
    out += f"  cpu_bind: {str(perf['cpu_bind']).lower()}\n"
    out += f"  huge_pages: {str(perf['huge_pages']).lower()}\n"
    out += f"  prealloc_mbuf: {str(perf['prealloc_mbuf']).lower()}\n"

    output_path = Path(os.getenv("SENTINEL_DATAPLANE_CONFIG_PATH", str(_DATA_PLANE_CONFIG_PATH)))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(out)
    return output_path


# ─── Finalize Setup ────────────────────────────────────────────────────

@router.post("/finish", response_model=MessageResponse)
async def finish_setup(db: AsyncSession = Depends(get_db)):
    """Finalize the setup wizard and lock it."""
    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()

    if state is None:
        state = SystemInitState(initialized=False)
        db.add(state)
        await db.flush()

    if state.initialized:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="System is already initialized",
        )

    # Find admin user to record who completed setup
    admin_result = await db.execute(
        select(AdminUser).where(AdminUser.is_superuser == True).limit(1)
    )
    admin = admin_result.scalar_one_or_none()

    state.initialized = True
    state.initialized_at = datetime.now(timezone.utc)
    state.initialized_by = admin.username if admin else "setup_wizard"
    state.setup_version = "1.0.0"

    # ═══ Auto-generate data plane config from setup data ═══════════════
    try:
        dataplane_cfg = _build_dataplane_config(db)
        out_path = _write_dataplane_yaml(dataplane_cfg)
        print(f"[setup] data plane config written to {out_path}")
    except Exception as exc:
        # Non-fatal: data plane can still fall back to env vars
        print(f"[setup] warning: could not write data plane config: {exc}")

    db.add(SystemAuditLog(
        actor=state.initialized_by,
        action="setup_completed",
        resource_type="system_init_state",
        detail={"setup_version": state.setup_version},
        success=True,
    ))

    await db.commit()
    return MessageResponse(
        message="System initialization completed successfully",
        detail="The setup wizard is now locked. You can now log in and use the system.",
    )
