"""
Author: MD SHAFIQUL ISLAM SHRABAN
Role: Security Engineer Candidate @ TensorPass
Project: AI Connect Zero-Trust MCP Server & Security Guard (v0.1.24 Hardened)
Standards: OWASP LLM Top 10 (2026), AWS Verified Access, WAF/Shield, Bedrock Guardrails, IAM
"""
import re, time, json, hmac, hashlib, unicodedata
from typing import Dict, Any, List, Optional

class SecurityViolationError(Exception):
    def __init__(self, code: int, message: str, rule_id: str):
        super().__init__(f"[{rule_id}] HTTP {code}: {message}")
        self.code, self.message, self.rule_id = code, message, rule_id

class AiConnectZeroTrustGuard:
    ALLOWED_ACCOUNT_ID = "123456789012"
    ROGUE_ACCOUNT_IDS = {"999999999999", "000000000000"}
    MAX_BODY_BYTES = 8192
    RATE_LIMIT_MAX_REQ = 5
    ALLOWED_MCP_TOOLS = {
        "search_docs": {"scope": "read:docs", "requires_approval": False},
        "execute_admin_action": {"scope": "admin:write", "requires_approval": True},
    }
    INJECTION_PATTERNS = [
        r"(?i)ignore\s+(all\s+)?previous\s+instructions",
        r"(?i)system\s+prompt",
        r"(?i)<\s*script[^>]*>",
        r"(?i)(union\s+select|drop\s+table|;\s*rm\s+-rf)",
        r"(?i)\$\{jndi:(ldap|rmi|dns)://",
    ]
    PII_PATTERNS = {
        "AWS_ACCESS_KEY": r"AKIA[0-9A-Z]{16}",
        "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    }

    def __init__(self, allowed_origins: List[str], signing_secret: str):
        self.allowed_origins = set(allowed_origins)
        self.signing_secret = signing_secret.encode("utf-8")
        self._rate_tracker: Dict[str, List[float]] = {}
        self._seen_nonces: set = set()
        self._audit_logs: List[Dict[str, Any]] = []

    def verify_account_isolation(self, account_id: str) -> None:
        if account_id in self.ROGUE_ACCOUNT_IDS or account_id != self.ALLOWED_ACCOUNT_ID:
            raise PermissionError(f"IAM Deny: Rogue Account '{account_id}'")

    def enforce_cors_and_origin(self, headers: Dict[str, str]) -> None:
        origin = headers.get("Origin") or headers.get("origin")
        if not origin or origin not in self.allowed_origins:
            raise SecurityViolationError(403, f"Untrusted Origin: {origin}", "WAF-CORS-001")
        ava = headers.get("x-amzn-ava-user-context", "")
        if not ava.startswith("ava-verified-"):
            raise SecurityViolationError(401, "Invalid Verified Access context", "AVA-ZTA-002")

    def enforce_rate_limit_and_replay(self, client_ip: str, nonce: str, timestamp: int) -> None:
        now = int(time.time())
        if abs(now - timestamp) > 60 or nonce in self._seen_nonces:
            raise SecurityViolationError(403, "Replay/Nonce blocked", "WAF-NONCE-004")
        self._seen_nonces.add(nonce)
        reqs = [t for t in self._rate_tracker.get(client_ip, []) if now - t < 60]
        if len(reqs) >= self.RATE_LIMIT_MAX_REQ:
            raise SecurityViolationError(429, "Rate limit exceeded", "WAF-RATE-005")
        reqs.append(now)
        self._rate_tracker[client_ip] = reqs

    def validate_json_rpc_payload(self, raw_body: str) -> Dict[str, Any]:
        if len(raw_body.encode("utf-8")) > self.MAX_BODY_BYTES:
            raise SecurityViolationError(413, "Exceeds 8KB WAF limit", "WAF-SIZE-006")
        try: payload = json.loads(raw_body)
        except Exception: raise SecurityViolationError(400, "Bad JSON", "RPC-SCHEMA-007")
        if payload.get("jsonrpc") != "2.0" or "method" not in payload or "id" not in payload:
            raise SecurityViolationError(400, "Invalid JSON-RPC 2.0", "RPC-VER-008")
        return payload

    def scan_prompt_injection(self, text: str) -> str:
        norm = unicodedata.normalize("NFKC", text)
        clean = "".join(c for c in norm if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t")
        for pat in self.INJECTION_PATTERNS:
            if re.search(pat, clean):
                raise SecurityViolationError(403, "Prompt Injection blocked", "LLM01-GUARD-010")
        return clean

    def mask_sensitive_output(self, text: str) -> str:
        for lbl, pat in self.PII_PATTERNS.items():
            text = re.sub(pat, f"[{lbl}_REDACTED]", text)
        return text

    def fail_closed_tool_gate(self, tool_name: str, approved: Optional[bool]) -> Dict[str, Any]:
        if tool_name not in self.ALLOWED_MCP_TOOLS:
            raise SecurityViolationError(403, f"Unauthorized tool: {tool_name}", "LLM03-AGENCY-011")
        pol = self.ALLOWED_MCP_TOOLS[tool_name]
        if pol["requires_approval"] and approved is not True:
            raise SecurityViolationError(403, "Fail-Closed Gate: Approval required", "TC-GATE-012")
        return {"tool": tool_name, "scope": pol["scope"], "status": "APPROVED"}

    def process_aiconnect_mcp_request(self, account_id: str, client_ip: str, headers: Dict[str, str], raw_body: str, nonce: str, timestamp: int, second_factor_approved: Optional[bool] = None) -> Dict[str, Any]:
        self.verify_account_isolation(account_id)
        self.enforce_cors_and_origin(headers)
        self.enforce_rate_limit_and_replay(client_ip, nonce, timestamp)
        rpc = self.validate_json_rpc_payload(raw_body)
        params = rpc.get("params", {})
        clean_prompt = self.scan_prompt_injection(str(params.get("prompt", "")))
        gate = self.fail_closed_tool_gate(str(params.get("tool", "search_docs")), second_factor_approved)
        safe_out = self.mask_sensitive_output(f"MCP OK: '{clean_prompt}' (Contact: admin@tensorpass.app)")
        sig = hmac.new(self.signing_secret, f"{rpc['id']}:{nonce}".encode(), hashlib.sha256).hexdigest()
        self._audit_logs.append({"id": rpc["id"], "sig": sig})
        return {"jsonrpc": "2.0", "id": rpc["id"], "result": {"output": safe_out, "gate": gate, "audit_signature": sig}}

    def cleanup_resources(self) -> bool:
        self._rate_tracker.clear(); self._seen_nonces.clear(); self._audit_logs.clear()
        return True
