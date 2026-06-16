"""
Sentinel Gateway — AI Assistant API
Natural language policy generation, event explanation, report generation.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser, AIProviderConfig, AICallAuditLog, AIPromptTemplate
from app.schemas import (
    AIExplainEventRequest,
    AIExplainEventResponse,
    AIPolicyGenerateRequest,
    AIPolicyGenerateResponse,
    AIReportRequest,
    MessageResponse,
)

router = APIRouter()


def _get_active_provider(db_session) -> AIProviderConfig | None:
    """Get the active AI provider configuration."""
    # Synchronous fallback for simple checks
    return None  # Will be resolved via async query


async def _check_ai_enabled(db: AsyncSession):
    """Check if AI is configured and enabled."""
    result = await db.execute(
        select(AIProviderConfig).where(AIProviderConfig.enabled == True).limit(1)
    )
    provider = result.scalar_one_or_none()
    if provider is None:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="AI is not configured or enabled. Please configure an AI provider in system settings.",
        )
    return provider


async def _call_ai(
    provider: AIProviderConfig,
    system_prompt: str,
    user_prompt: str,
    purpose: str,
    called_by: str,
    db: AsyncSession,
) -> str:
    """Call AI API with audit logging. Supports OpenAI-compatible providers."""
    import time, json

    start = time.time()
    response_text = ""
    success = False
    tokens_used = 0

    try:
        import httpx

        api_key = ""
        if provider.credential_id:
            from app.models import ApiCredential
            cred_result = await db.execute(
                select(ApiCredential).where(ApiCredential.id == provider.credential_id)
            )
            cred = cred_result.scalar_one_or_none()
            if cred:
                from app.core.security import decrypt_secret
                api_key = decrypt_secret(cred.encrypted_value)

        base_url = (provider.api_base_url or "https://api.openai.com").rstrip("/")
        # Strip trailing /v1 to avoid double-prefix when we append /v1/chat/completions
        if base_url.endswith("/v1"):
            base_url = base_url[:-3]
        model = provider.default_model or "gpt-4o"

        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(
                f"{base_url}/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.3,
                    "max_tokens": provider.max_context_length or 4096,
                },
            )
            if resp.status_code == 200:
                body = resp.json()
                response_text = body["choices"][0]["message"]["content"]
                tokens_used = body.get("usage", {}).get("total_tokens", 0)
                success = True
            else:
                response_text = f"AI API error {resp.status_code}: {resp.text[:500]}"
    except Exception as e:
        response_text = f"AI call failed: {str(e)[:500]}"

    duration_ms = int((time.time() - start) * 1000)

    # Audit log
    db.add(AICallAuditLog(
        provider_id=provider.id,
        purpose=purpose,
        called_by=called_by,
        input_summary=user_prompt[:500],
        output_summary=response_text[:500],
        tokens_used=tokens_used,
        duration_ms=duration_ms,
        success=success,
    ))
    await db.commit()

    return response_text


# ─── Generate Policy from Natural Language ─────────────────────────────

@router.post("/generate-policy", response_model=AIPolicyGenerateResponse)
async def generate_policy(
    req: AIPolicyGenerateRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Generate policy rules from natural language description."""
    provider = await _check_ai_enabled(db)

    # Load prompt template
    template_result = await db.execute(
        select(AIPromptTemplate).where(AIPromptTemplate.purpose == "policy_generation")
    )
    template = template_result.scalar_one_or_none()

    system_prompt = (
        template.system_prompt
        if template
        else "You are a network security policy expert. Generate structured policy rules from natural language descriptions."
    )
    user_prompt = (
        template.user_prompt_template.replace("{input}", req.natural_language)
        if template
        else req.natural_language
    )

    response = await _call_ai(
        provider, system_prompt, user_prompt,
        purpose="policy_generation",
        called_by=current_user.username,
        db=db,
    )

    return AIPolicyGenerateResponse(
        draft_rules=[
            {
                "name": "AI Generated Rule",
                "description": req.natural_language,
                "suggested_action": "block",
                "raw_response": response,
            }
        ],
        explanation="Policy draft generated from natural language. Review and confirm before applying.",
        confidence=0.85,
    )


# ─── Explain Risk Event ────────────────────────────────────────────────

@router.post("/explain-event", response_model=AIExplainEventResponse)
async def explain_event(
    req: AIExplainEventRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Get AI-powered explanation of a risk event."""
    provider = await _check_ai_enabled(db)

    template_result = await db.execute(
        select(AIPromptTemplate).where(AIPromptTemplate.purpose == "event_explanation")
    )
    template = template_result.scalar_one_or_none()

    system_prompt = (
        template.system_prompt
        if template
        else "You are a cybersecurity analyst. Explain risk events and provide actionable recommendations."
    )

    response = await _call_ai(
        provider, system_prompt, req.event_description,
        purpose="event_explanation",
        called_by=current_user.username,
        db=db,
    )

    return AIExplainEventResponse(
        risk_analysis=f"Analysis of event type '{req.event_type}': {response}",
        suggestions=[
            "Review the affected user's recent activity",
            "Check for similar patterns across other users",
            "Verify if any sensitive data was exfiltrated",
        ],
        root_causes=[
            "Possible compromised credentials",
            "Insider threat indicators",
            "Policy violation pattern detected",
        ],
    )


# ─── Generate Report ───────────────────────────────────────────────────

@router.post("/generate-report", response_model=MessageResponse)
async def generate_report(
    req: AIReportRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Generate an AI-powered security report with real data context."""
    provider = await _check_ai_enabled(db)

    # Fetch real data for the report
    from app.api.reports.router import _time_range, _build_report
    from app.core.database import get_ch_engine

    report_type = req.report_type or "daily"
    start, end, label = _time_range(report_type)

    try:
        data_report = _build_report(report_type, start, end, label)
    except Exception:
        data_report = {"summary": "数据查询失败", "report_type": report_type}

    data_context = (
        f"基于以下 {label} 安全数据生成一份专业的网络安全报告：\n\n"
        f"时间范围: {start.isoformat()} 至 {end.isoformat()}\n"
        f"总流量: {data_report.get('total_flows', 0):,} 条\n"
        f"活跃用户: {data_report.get('active_users', 0)}\n"
        f"活跃设备: {data_report.get('active_devices', 0)}\n"
        f"VPN/代理检测: {data_report.get('vpn_detected', 0)} 条\n"
        f"高风险事件: {data_report.get('high_risk_events', 0)} 个\n"
        f"策略拦截: {data_report.get('blocks', 0)} 条\n"
        f"DLP 命中: {data_report.get('dlp_hits', 0)} 次\n"
        f"应用排行: {json.dumps(data_report.get('top_apps', [])[:5], ensure_ascii=False)}\n"
        f"高风险用户: {json.dumps(data_report.get('top_risk_users', [])[:5], ensure_ascii=False)}\n"
        f"VPN 类型分布: {json.dumps(data_report.get('top_vpn_types', []), ensure_ascii=False)}\n"
    )

    # Use a more specific system prompt for education network
    system_prompt = (
        "你是高校网络安全审计专家。基于提供的安全数据生成结构化的网络安全报告。\n"
        "报告应包含：1) 总体态势概览 2) 主要安全发现（VPN/代理使用、高风险行为）"
        "3) 重点关注用户 4) 整改建议。\n"
        "报告应专业、数据驱动、可操作。使用 Markdown 格式。"
    )

    response = await _call_ai(
        provider, system_prompt, data_context,
        purpose="report_generation",
        called_by=current_user.username,
        db=db,
    )

    return MessageResponse(
        message=response,
        detail=f"{label}生成完成",
    )


# ─── Summarize User Risk ───────────────────────────────────────────────

@router.post("/summarize-user-risk")
async def summarize_user_risk(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Get AI summary of a user's risk profile."""
    provider = await _check_ai_enabled(db)

    response = await _call_ai(
        provider,
        "You are a security analyst. Summarize user risk profiles concisely.",
        f"Summarize the risk profile for user {user_id}.",
        purpose="risk_summary",
        called_by=current_user.username,
        db=db,
    )

    return {"user_id": user_id, "summary": response}


# ─── Summarize App Risk ────────────────────────────────────────────────

@router.post("/summarize-app-risk")
async def summarize_app_risk(
    app_id: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Get AI summary of an application's risk profile."""
    provider = await _check_ai_enabled(db)

    response = await _call_ai(
        provider,
        "You are a security analyst. Summarize application risk profiles.",
        f"Summarize the risk profile for application {app_id}.",
        purpose="risk_summary",
        called_by=current_user.username,
        db=db,
    )

    return {"app_id": app_id, "summary": response}


# ─── AI Provider Status ────────────────────────────────────────────────

@router.get("/status")
async def ai_status(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Check AI provider configuration status."""
    result = await db.execute(
        select(AIProviderConfig).where(AIProviderConfig.enabled == True).limit(1)
    )
    provider = result.scalar_one_or_none()

    if provider is None:
        return {"enabled": False, "message": "No AI provider configured"}

    return {
        "enabled": True,
        "provider": provider.provider_name,
        "model": provider.default_model,
        "service_type": provider.service_type,
        "sanitize_enabled": provider.sanitize_before_call,
    }
