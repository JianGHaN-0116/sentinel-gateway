"""
Sentinel Gateway — All PostgreSQL Models
"""
from app.models.system import (
    AdminAuthMethod,
    AdminUser,
    AICallAuditLog,
    AIProviderConfig,
    AIPromptTemplate,
    ApiCredential,
    DatabaseConfig,
    NetworkInterface,
    NetworkRole,
    NetworkRuntimeState,
    RetentionPolicy,
    SystemInitState,
)
from app.models.policy import (
    AppCategory,
    AppFeatureSource,
    AppFeatureVersion,
    AppSignature,
    CustomApp,
    DLPPolicyTemplate,
    DLPRule,
    DLPRuleGroup,
    NetworkDevice,
    NetworkUser,
    PolicyRule,
    PolicySet,
    SystemAuditLog,
    UserDeviceBinding,
    VPNPolicy,
    VPNRemoteIPLabel,
    VPNDetectionThreshold,
)
from app.models.app_identification import (
    AppSignatureNormalized,
    CompiledRuleVersion,
    L7DictPattern,
    LocalAppRule,
    MisclassificationFeedback,
    OafFeaturePackage,
    OafRawSignature,
    SetupFeatureConfig,
)

__all__ = [
    # System
    "SystemInitState",
    "AdminUser",
    "AdminAuthMethod",
    "NetworkInterface",
    "NetworkRole",
    "NetworkRuntimeState",
    "DatabaseConfig",
    "RetentionPolicy",
    "ApiCredential",
    "AIProviderConfig",
    "AIPromptTemplate",
    "AICallAuditLog",
    # Policy & App
    "AppFeatureSource",
    "AppFeatureVersion",
    "AppSignature",
    "AppCategory",
    "CustomApp",
    "PolicySet",
    "PolicyRule",
    "DLPRule",
    "DLPRuleGroup",
    "DLPPolicyTemplate",
    # Users & Devices
    "NetworkUser",
    "NetworkDevice",
    "UserDeviceBinding",
    # Audit
    "SystemAuditLog",
    # VPN / Proxy Detection
    "VPNPolicy",
    "VPNRemoteIPLabel",
    "VPNDetectionThreshold",
    # Post-upgrade: App Identification
    "OafFeaturePackage",
    "OafRawSignature",
    "AppSignatureNormalized",
    "L7DictPattern",
    "CompiledRuleVersion",
    "MisclassificationFeedback",
    "LocalAppRule",
    "SetupFeatureConfig",
]
