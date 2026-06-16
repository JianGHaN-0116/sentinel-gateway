"""
Sentinel Gateway — OpenAppFilter Feature Library Parser
Parses feature.cfg v3.0 format and normalizes to internal signature model.

Format specification:
  #version v26.4.10
  #format v3.0
  #class <class_name> <class_id> <class_name_cn>
  <app_id> <app_name>:[rule1,rule2,...]

Rule format:
  [proto;sport;dport;host;request;dict;search;ignore]

Fields:
  proto   : tcp | udp
  sport   : source port or range (e.g., "8000" or "6000-9000"), empty = any
  dport   : dest port or range, empty = any
  host    : domain/host pattern
            - plain string: substring match on SNI/DNS/HTTP Host
            - leading ^  : regex pattern
            - leading -  : NOT match (negation prefix like "-dy-")
  request : HTTP request path pattern (regex supported with ^ prefix)
  dict    : L7 byte-pattern matching (e.g., "01:f1|02:03" = byte offset:value pairs)
  search  : search string for L7 payload content matching
  ignore  : ignore flag (reserved)
"""
from __future__ import annotations

import hashlib
import re
import tarfile
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Optional

# ─── Category Mapping: OAF class → internal category ───────────────

OAF_CLASS_MAP: dict[str, dict] = {
    "1":  {"internal": "instant_messaging", "cn": "聊天",     "risk": "medium"},
    "2":  {"internal": "online_game",       "cn": "游戏",     "risk": "high"},
    "3":  {"internal": "short_video",       "cn": "视频",     "risk": "medium"},
    "4":  {"internal": "shopping",          "cn": "购物",     "risk": "low"},
    "5":  {"internal": "music_streaming",   "cn": "音乐",     "risk": "low"},
    "6":  {"internal": "office_collab",     "cn": "招聘",     "risk": "low"},
    "7":  {"internal": "download",          "cn": "下载",     "risk": "medium"},
    "8":  {"internal": "social_media",      "cn": "常用网站", "risk": "low"},
    "10": {"internal": "cloud_service",     "cn": "生活",     "risk": "medium"},
    "11": {"internal": "dev_tools",         "cn": "工具",     "risk": "medium"},
    "14": {"internal": "finance",           "cn": "金融",     "risk": "high"},
}


@dataclass
class ParsedRule:
    """A single normalized application identification rule."""
    proto: str = ""              # tcp, udp, or "" (any)
    sport: str = ""             # port or range, "" = any
    dport: str = ""             # port or range, "" = any
    host_pattern: str = ""      # domain/host pattern
    host_is_regex: bool = False
    host_is_negation: bool = False
    request_pattern: str = ""   # HTTP request/URI pattern
    dict_entries: list[tuple[int, int]] = field(default_factory=list)  # [(offset, byte_value), ...]
    search_string: str = ""     # L7 payload search
    ignore: str = ""            # ignore flag

    def to_matcher_type(self) -> str:
        """Determine the primary matcher type for this rule."""
        if self.dict_entries:
            return "l7_payload"
        if self.host_pattern and self.host_pattern.startswith("^"):
            return "domain"
        if self.host_pattern:
            return "domain"
        if self.dport:
            return "port"
        if self.search_string:
            return "l7_payload"
        return "ip"


@dataclass
class ParsedApp:
    """A parsed application with all its identification rules."""
    app_id: str
    app_name: str
    oaf_class_id: str
    oaf_class_name: str
    internal_category: str
    risk_level: str
    rules: list[ParsedRule] = field(default_factory=list)
    icon_path: str = ""

    @property
    def matcher_rules(self) -> list[dict]:
        """Convert rules to the standardized matcher format for DB storage."""
        result = []
        for rule in self.rules:
            matcher_type = rule.to_matcher_type()

            if matcher_type == "domain" and rule.host_pattern:
                value = rule.host_pattern
                if rule.host_is_negation:
                    continue  # Skip negation rules for now
                result.append({
                    "type": "domain",
                    "value": value,
                    "meta": {
                        "is_regex": rule.host_is_regex,
                        "proto": rule.proto,
                        "port": rule.dport,
                    },
                })

            elif matcher_type == "port" and rule.dport:
                result.append({
                    "type": "port",
                    "value": rule.dport,
                    "meta": {"proto": rule.proto},
                })

            elif matcher_type == "l7_payload":
                if rule.dict_entries:
                    # Convert byte-offset pairs to hex pattern string
                    hex_parts = [f"{offset:02x}:{value:02x}" for offset, value in rule.dict_entries]
                    result.append({
                        "type": "l7_payload",
                        "value": "|".join(hex_parts),
                        "meta": {"proto": rule.proto, "port": rule.dport, "kind": "dict"},
                    })
                if rule.search_string:
                    result.append({
                        "type": "l7_payload",
                        "value": rule.search_string,
                        "meta": {"proto": rule.proto, "kind": "search"},
                    })

            if rule.request_pattern:
                result.append({
                    "type": "url",
                    "value": rule.request_pattern,
                    "meta": {"proto": rule.proto},
                })

        return result


class FeatureLibraryParser:
    """Parses OpenAppFilter v3.0 feature.cfg files."""

    def __init__(self):
        self.version: str = ""
        self.format_version: str = ""
        self.author: str = ""
        self.copyright: str = ""
        self.classes: dict[str, dict] = {}
        self.apps: list[ParsedApp] = []
        self.icons: dict[str, bytes] = {}  # app_id → PNG bytes

    # ─── Parse from tar.gz .bin file (uploaded blob) ────────────────

    def parse_bin_file(self, file_data: bytes) -> "FeatureLibraryParser":
        """Parse a .bin file (gzipped tar archive)."""
        with tarfile.open(fileobj=BytesIO(file_data), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.name == "feature.cfg" or member.name == "./feature.cfg":
                    cfg_file = tar.extractfile(member)
                    if cfg_file:
                        self.parse_cfg(cfg_file.read().decode("utf-8", errors="replace"))
                elif "app_icons/" in member.name and member.name.endswith(".png"):
                    icon_data = tar.extractfile(member)
                    if icon_data:
                        # Extract app_id from filename like "app_icons/2011.png"
                        app_id = Path(member.name).stem
                        self.icons[app_id] = icon_data.read()
        return self

    def parse_cfg(self, content: str) -> "FeatureLibraryParser":
        """Parse the feature.cfg text content."""
        current_class_id: Optional[str] = None

        for raw_line in content.split("\n"):
            line = raw_line.strip()
            if not line:
                continue

            # Metadata
            if line.startswith("#version"):
                self.version = line.split(maxsplit=1)[1].strip()
            elif line.startswith("#format"):
                self.format_version = line.split(maxsplit=1)[1].strip()
            elif line.startswith("#Author"):
                self.author = line.split(":", 1)[1].strip() if ":" in line else line[7:].strip()
            elif line.startswith("#Copyright"):
                self.copyright = line.split("(", 1)[1].rstrip(")") if "(" in line else ""
            elif line.startswith("#id"):
                continue  # Format description line
            elif line.startswith("#class"):
                # #class chat 1 聊天
                parts = line.split()
                class_name = parts[1]
                class_id = parts[2]
                class_cn = " ".join(parts[3:]) if len(parts) > 3 else class_name
                current_class_id = class_id
                self.classes[class_id] = {
                    "name": class_name,
                    "cn": class_cn,
                    "internal": OAF_CLASS_MAP.get(class_id, {}).get("internal", "unknown"),
                    "risk": OAF_CLASS_MAP.get(class_id, {}).get("risk", "medium"),
                }
            elif re.match(r"^\d+\s+", line) and current_class_id:
                self._parse_app_line(line, current_class_id)

        return self

    def _parse_app_line(self, line: str, class_id: str) -> None:
        """Parse a single app line: <app_id> <app_name>:[rules]"""
        match = re.match(r"^(\d+)\s+(.+?):\[(.+)\]", line)
        if not match:
            return

        app_id = match.group(1)
        app_name = match.group(2).strip()
        rules_str = match.group(3)

        class_info = self.classes.get(class_id, {})
        app = ParsedApp(
            app_id=app_id,
            app_name=app_name,
            oaf_class_id=class_id,
            oaf_class_name=class_info.get("cn", ""),
            internal_category=class_info.get("internal", "unknown"),
            risk_level=class_info.get("risk", "medium"),
            icon_path=f"app_icons/{app_id}.png" if app_id in self.icons else "",
        )

        # Parse each rule
        for rule_str in rules_str.split(","):
            rule_str = rule_str.strip()
            if not rule_str:
                continue
            try:
                rule = self._parse_rule(rule_str)
                if rule:
                    app.rules.append(rule)
            except Exception:
                pass  # Skip malformed rules

        self.apps.append(app)

    def _parse_rule(self, rule_str: str) -> Optional[ParsedRule]:
        """Parse a single rule: [proto;sport;dport;host;request;dict;search;ignore]

        The format uses 7 semicolons to separate 8 fields. Since trailing empty
        fields are often omitted, we split and pad to exactly 8 fields.
        """
        rule_str = rule_str.strip()
        if rule_str.startswith("[") and rule_str.endswith("]"):
            rule_str = rule_str[1:-1]

        parts = rule_str.split(";")
        # Pad to exactly 8 fields (proto, sport, dport, host, request, dict, search, ignore)
        while len(parts) < 8:
            parts.append("")

        rule = ParsedRule()
        rule.proto = parts[0].strip()
        rule.sport = parts[1].strip()
        rule.dport = parts[2].strip()

        # Host pattern (field 3): supports negation (-prefix) and regex (^prefix)
        host_raw = parts[3].strip()
        if host_raw:
            if host_raw.startswith("-") and len(host_raw) > 1:
                rule.host_is_negation = True
                rule.host_pattern = host_raw[1:]
            elif host_raw.startswith("^"):
                rule.host_is_regex = True
                rule.host_pattern = host_raw
            else:
                rule.host_pattern = host_raw

        # Request/URI pattern (field 4)
        rule.request_pattern = parts[4].strip()

        # Dict byte-offset entries (field 5): "01:f1|02:03"
        dict_raw = parts[5].strip()
        if dict_raw:
            for entry in dict_raw.split("|"):
                entry = entry.strip()
                if ":" in entry:
                    try:
                        offset_str, value_str = entry.split(":", 1)
                        offset = int(offset_str.strip(), 16)
                        value = int(value_str.strip(), 16)
                        rule.dict_entries.append((offset, value))
                    except ValueError:
                        pass

        # Search string (field 6) — may contain embedded semicolons
        rule.search_string = parts[6].strip()

        # Ignore flag (field 7)
        rule.ignore = parts[7].strip() if len(parts) > 7 else ""

        # A rule is valid if it has at least one matching criterion
        if not any([rule.host_pattern, rule.request_pattern, rule.dict_entries,
                     rule.search_string, rule.dport]):
            return None  # Empty rule with no matching criteria

        return rule

    # ─── Statistics ──────────────────────────────────────────────────

    def stats(self) -> dict:
        return {
            "version": self.version,
            "format_version": self.format_version,
            "total_apps": len(self.apps),
            "total_rules": sum(len(a.rules) for a in self.apps),
            "classes": {
                cid: {"name": c["cn"], "app_count": sum(1 for a in self.apps if a.oaf_class_id == cid)}
                for cid, c in sorted(self.classes.items())
            },
            "icons_count": len(self.icons),
        }

    def export_as_signatures(self) -> list[dict]:
        """Export all apps as signature records ready for DB insertion."""
        signatures = []
        for app in self.apps:
            for rule_dict in app.matcher_rules:
                signatures.append({
                    "app_id": app.app_id,
                    "app_name": app.app_name,
                    "category": app.internal_category,
                    "sub_category": app.oaf_class_name,
                    "matcher_type": rule_dict["type"],
                    "matcher_value": rule_dict["value"],
                    "matcher_meta": rule_dict.get("meta", {}),
                    "risk_level": app.risk_level,
                    "feature_version": self.version,
                })
        return signatures


def compute_file_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
