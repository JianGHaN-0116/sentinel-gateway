"""
Sentinel Gateway — FastAPI Application Factory
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from app.core.settings import Settings, get_settings
from app.core.database import get_pg_async_engine


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # Startup: initialize database connections and singleton schedulers
    settings = get_settings()
    await get_pg_async_engine()

    _owns_lock = False
    try:
        from app.core.worker_lock import try_acquire_worker_lock
        _owns_lock = try_acquire_worker_lock("sentinel-scheduler")
    except Exception:
        pass

    if _owns_lock:
        import logging
        _log = logging.getLogger(__name__)
        _log.info("Worker acquired singleton lock — starting background schedulers")

        # Start VPN detection background scheduler
        try:
            from app.services.vpn.scheduler import start_scheduler
            start_scheduler()
        except Exception:
            _log.warning("VPN detection scheduler failed to start")

        # Start Tor detection background scheduler
        try:
            from app.services.tor.scheduler import start_scheduler as start_tor_scheduler
            start_tor_scheduler()
        except Exception:
            _log.warning("Tor detection scheduler failed to start")

        # Start cleanup background scheduler
        try:
            from app.services.cleanup import start_scheduler as start_cleanup_scheduler
            start_cleanup_scheduler()
        except Exception:
            _log.warning("Cleanup scheduler failed to start")

    yield

    # Shutdown: stop schedulers (only if we own the lock), clean up connections
    if _owns_lock:
        try:
            from app.services.vpn.scheduler import stop_scheduler
            stop_scheduler()
        except Exception:
            pass
        try:
            from app.services.tor.scheduler import stop_scheduler as stop_tor_scheduler
            stop_tor_scheduler()
        except Exception:
            pass
        try:
            from app.services.cleanup import stop_scheduler as stop_cleanup_scheduler
            stop_cleanup_scheduler()
        except Exception:
            pass
    try:
        from app.core.worker_lock import release_worker_lock
        release_worker_lock()
    except Exception:
        pass
    engine = await get_pg_async_engine()
    await engine.dispose()


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="Sentinel Gateway",
        description="Zero Trust & DLP Intelligent Network Behavior Security Management System",
        version=settings.app_version,
        docs_url="/api/docs" if settings.debug else None,
        redoc_url="/api/redoc" if settings.debug else None,
        lifespan=lifespan,
    )

    # Middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.security.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    if settings.security.allowed_hosts != ["*"]:
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=settings.security.allowed_hosts,
        )

    # Global exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "Internal server error",
                "error_code": "INTERNAL_ERROR",
                "detail": str(exc) if settings.debug else None,
            },
        )

    # Register routers
    from app.api.setup.router import router as setup_router
    from app.api.auth.router import router as auth_router
    from app.api.policies.router import router as policies_router
    from app.api.apps.router import router as apps_router
    from app.api.events.router import router as events_router
    from app.api.dlp.router import router as dlp_router
    from app.api.ai.router import router as ai_router
    from app.api.system.router import router as system_router
    from app.api.dashboard.router import router as dashboard_router

    from app.api.users.router import router as users_router
    from app.api.devices.router import router as devices_router
    from app.api.identification.router import router as identification_router
    from app.api.vpn.router import router as vpn_router
    from app.api.tor.router import router as tor_router
    from app.api.reports.router import router as reports_router

    app.include_router(setup_router, prefix="/api/setup", tags=["Setup"])
    app.include_router(auth_router, prefix="/api/auth", tags=["Authentication"])
    app.include_router(dashboard_router, prefix="/api/dashboard", tags=["Dashboard"])
    app.include_router(policies_router, prefix="/api/policies", tags=["Policies"])
    app.include_router(apps_router, prefix="/api/apps", tags=["Applications"])
    app.include_router(events_router, prefix="/api/events", tags=["Events"])
    app.include_router(dlp_router, prefix="/api/dlp", tags=["DLP"])
    app.include_router(ai_router, prefix="/api/ai", tags=["AI Assistant"])
    app.include_router(system_router, prefix="/api/system", tags=["System"])
    app.include_router(users_router, prefix="/api/users", tags=["Users"])
    app.include_router(devices_router, prefix="/api/devices", tags=["Devices"])
    app.include_router(identification_router, prefix="/api/identification", tags=["App Identification"])
    app.include_router(vpn_router, prefix="/api/vpn", tags=["VPN Detection"])
    app.include_router(tor_router, prefix="/api/tor", tags=["Tor Detection"])
    app.include_router(reports_router, prefix="/api/reports", tags=["Reports"])

    # Serve Vue3 SPA static files — after all API routes
    from fastapi.staticfiles import StaticFiles
    from starlette.responses import FileResponse
    import os, os.path
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    if os.path.isdir(static_dir):
        # Mount /assets separately
        assets_dir = os.path.join(static_dir, "assets")
        if os.path.isdir(assets_dir):
            app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        # SPA: serve static files & index.html for client-side routing
        @app.middleware("http")
        async def spa_middleware(request: Request, call_next):
            response = await call_next(request)
            if response.status_code == 404 and not request.url.path.startswith("/api"):
                # Check if it's a static file at root level (logo.svg, etc.)
                file_path = os.path.join(static_dir, request.url.path.lstrip("/"))
                if os.path.isfile(file_path):
                    return FileResponse(file_path)
                # SPA fallback: return index.html for client-side routing
                return FileResponse(os.path.join(static_dir, "index.html"))
            return response

    return app


app = create_app()
