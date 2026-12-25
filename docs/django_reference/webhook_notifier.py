"""
SafeLab — Django Reference Webhook Notification Module
File location in a local Django project: backend/notifications/webhook_notifier.py

This reference mirrors the live SafeLab Express/SQLite webhook notifier implemented
in server/webhookNotifier.ts. It dispatches HMAC-SHA256 signed JSON alert payloads
whenever a completed Scan contains Critical or High severity findings.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import time
from typing import Any
from urllib.parse import urlparse

import requests


ALERT_SEVERITIES_HIGH = {"Critical", "High"}
ALERT_SEVERITIES_CRITICAL = {"Critical"}


class WebhookSafetyError(ValueError):
    """Raised when a webhook destination violates SSRF safety rules."""


def validate_webhook_url(url: str, allow_local_lab: bool = False) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise WebhookSafetyError("Webhook URL must use http:// or https://.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise WebhookSafetyError("Webhook URL must include a hostname and no embedded credentials.")

    hostname = parsed.hostname.lower()
    if hostname in {"localhost"} or hostname.endswith((".local", ".internal")):
        if not allow_local_lab:
            raise WebhookSafetyError("Loopback and internal webhook URLs are blocked by default.")

    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise WebhookSafetyError(f"Could not resolve webhook hostname: {hostname}") from exc

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_link_local:
            raise WebhookSafetyError("Link-local and cloud metadata addresses are always blocked.")
        if ip_obj.is_private or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            if not (allow_local_lab and ip_obj.is_loopback):
                raise WebhookSafetyError(f"Blocked non-public IP address: {ip_str}")

    return url.strip()


def sign_payload(body_bytes: bytes, signing_secret: str) -> str:
    digest = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def build_alert_payload(scan: Any, findings: list[Any], threshold: str = "High") -> dict[str, Any]:
    allowed = ALERT_SEVERITIES_CRITICAL if threshold == "Critical" else ALERT_SEVERITIES_HIGH
    flagged = [f for f in findings if f.status == "issue" and f.severity in allowed]

    critical_count = sum(1 for f in findings if f.status == "issue" and f.severity == "Critical")
    high_count = sum(1 for f in findings if f.status == "issue" and f.severity == "High")

    return {
        "event": "scan.severity_alert",
        "application": "SafeLab",
        "triggerThreshold": threshold,
        "summary": (
            f"SafeLab Alert: Scan {scan.id} on {scan.target_url} found "
            f"{critical_count} Critical and {high_count} High finding(s)."
        ),
        "scan": {
            "id": str(scan.id),
            "targetUrl": scan.target_url,
            "scanType": scan.scan_type,
            "securityScore": scan.security_score,
            "assessmentBand": scan.assessment_band,
            "severityCounts": {
                "critical": scan.critical_count,
                "high": scan.high_count,
                "medium": scan.medium_count,
                "low": scan.low_count,
                "informational": scan.info_count,
            },
        },
        "flaggedFindings": [
            {"title": f.title, "severity": f.severity, "module": f.module}
            for f in flagged
        ],
    }


def trigger_severity_webhooks(scan: Any, findings: list[Any], webhook_queryset: Any) -> int:
    """
    Call right after saving a completed scan in your Django assessment engine.
    Example:
        from notifications.webhook_notifier import trigger_severity_webhooks
        from notifications.models import WebhookEndpoint
        trigger_severity_webhooks(scan, saved_findings, WebhookEndpoint.objects.filter(enabled=True))
    """
    has_critical = any(f.status == "issue" and f.severity == "Critical" for f in findings)
    has_high = any(f.status == "issue" and f.severity == "High" for f in findings)
    if not (has_critical or has_high):
        return 0

    delivered = 0
    for hook in webhook_queryset:
        if hook.min_severity == "Critical" and not has_critical:
            continue

        payload = build_alert_payload(scan, findings, threshold=hook.min_severity)
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "SafeLab-Security-Scanner/1.0",
            "X-SafeLab-Event": "scan.severity_alert",
        }
        if hook.signing_secret:
            headers["X-SafeLab-Signature"] = sign_payload(body_bytes, hook.signing_secret)

        start = time.monotonic()
        try:
            safe_url = validate_webhook_url(hook.url, allow_local_lab=hook.allow_local_lab)
            resp = requests.post(
                safe_url,
                data=body_bytes,
                headers=headers,
                timeout=5,
                allow_redirects=False,
            )
            duration_ms = int((time.monotonic() - start) * 1000)
            if 200 <= resp.status_code < 300:
                delivered += 1
            # Persist WebhookDelivery record (status, resp.status_code, duration_ms) in SQLite here.
            _ = duration_ms
        except (WebhookSafetyError, requests.RequestException):
            # Record failed delivery safely without leaking internal stack traces or secrets.
            continue

    return delivered
