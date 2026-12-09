"""Yeni kritik bulgu / rogue cihaz olduğunda Slack, Teams, Telegram, webhook ve e-posta bildirimi."""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.request
from collections.abc import Callable
from email.message import EmailMessage

from .config import Config
from .diff import Change
from .risk import ORDER, Finding, grade, score


def post_json(url: str, payload: dict) -> None:
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json", "User-Agent": "netscope"})
    with urllib.request.urlopen(req, timeout=15):   # noqa: S310 (yalnızca kullanıcının yapılandırdığı https adresi)
        pass


def send_mail(cfg: dict, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["mail_from"], ", ".join(cfg["mail_to"]), subject
    msg.set_content(body)
    host, port = cfg["smtp_host"], int(cfg.get("smtp_port", 587))
    password = os.environ.get(cfg.get("smtp_password_env", ""), "")   # parola dosyada değil, ortam değişkeninde
    ctx = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=20)
    else:
        server = smtplib.SMTP(host, port, timeout=20)
        server.starttls(context=ctx)
    with server:
        if cfg.get("smtp_user"):
            server.login(cfg["smtp_user"], password)
        server.send_message(msg)


def relevant(change: Change | None, found: list[Finding], min_severity: str = "high") -> list[str]:
    """Bildirime değer satırlar. change yoksa mevcut tüm eşik üstü bulgular."""
    limit = ORDER[min_severity]
    lines: list[str] = []
    if change is None:
        return [f"[{f.severity}] {f.ip} {f.message}" for f in found if ORDER[f.severity] <= limit]
    lines += [f"+ yeni cihaz: {ip}" for ip in change.new_hosts]
    lines += [f"+ port açıldı: {ip}:{p}" for ip, p in change.opened]
    lines += [f"[{f.severity}] yeni bulgu {f.ip}: {f.message}" for f in change.new_findings if ORDER[f.severity] <= limit]
    return lines


def compose(org: str, found: list[Finding], lines: list[str], report_url: str = "") -> tuple[str, str]:
    pts = score([f for f in found if f.category not in ("traffic", "wifi", "policy")])
    title = f"[netscope] {org}: {len(lines)} yeni önemli olay (not {grade(pts)})"
    body = title + "\n\n" + "\n".join(lines[:25]) + (f"\n… ve {len(lines) - 25} satır daha" if len(lines) > 25 else "")
    if report_url:
        body += f"\n\nRapor: {report_url}"
    return title, body


def notify(cfg: Config, found: list[Finding], change: Change | None, report_url: str = "", *,
           post: Callable[[str, dict], None] = post_json, mail: Callable[[dict, str, str], None] = send_mail) -> list[str]:
    """Yapılandırılmış tüm kanallara gönderir; kanal adlarını döner. Gönderilecek olay yoksa boş liste."""
    n = cfg.section("notify")
    if not n:
        return []
    lines = relevant(change, found, n.get("min_severity", "high"))
    if not lines:
        return []
    title, body = compose(cfg.org, found, lines, report_url)
    sent: list[str] = []
    if n.get("webhook_url"):
        kind = n.get("kind", "slack")
        payload = {"text": body} if kind in ("slack", "teams") else {"title": title, "text": body, "lines": lines}
        post(n["webhook_url"], payload)
        sent.append(kind)
    if n.get("telegram_token_env") and n.get("telegram_chat"):
        token = os.environ.get(n["telegram_token_env"], "")
        if token:
            post(f"https://api.telegram.org/bot{token}/sendMessage", {"chat_id": n["telegram_chat"], "text": body})
            sent.append("telegram")
    if n.get("smtp_host") and n.get("mail_to"):
        mail(n, title, body)
        sent.append("e-posta")
    return sent
