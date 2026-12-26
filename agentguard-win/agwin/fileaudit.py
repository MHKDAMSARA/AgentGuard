"""Windows file-read auditing via Security log event 4663.

Prereqs (admin PowerShell):
  auditpol /set /subcategory:"File System" /success:enable
  + a SACL on the folder you want audited (e.g. ~/.ssh).

Run `ag fileaudit --watch` from an elevated PowerShell: reading the Security log
needs administrator rights.
"""
from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET

from . import rules, state, tools
from .events import EventLog

_CREATE = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def read_events(minutes: int = 10, max_events: int = 300):
    """Return (events, error). Each event: rid, object, process_id, process, access, user."""
    script = (
        "$ErrorActionPreference='Stop'\r\n"
        "$t=(Get-Date).AddMinutes(-%d)\r\n"
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663; StartTime=$t} "
        "-MaxEvents %d -ErrorAction Stop | ForEach-Object { $_.ToXml() }\r\n"
        % (int(minutes), int(max_events))
    )
    try:
        r = subprocess.run(
            [tools.system("powershell"), "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=90, creationflags=_CREATE,
        )
    except Exception as exc:
        return [], str(exc)
    if r.returncode != 0 and "<Event" not in (r.stdout or ""):
        msg = (r.stderr or r.stdout or "powershell failed").strip()
        return [], msg[:500]
    out = r.stdout or ""
    events = []
    for xml in re.findall(r"<Event\b.*?</Event>", out, re.S):
        try:
            root = ET.fromstring(xml)
            data: dict[str, str] = {}
            rid = ""
            for el in root.iter():
                tag = el.tag.split("}")[-1]
                if tag == "Data" and el.get("Name"):
                    data[el.get("Name")] = el.text or ""
                elif tag == "EventRecordID":
                    rid = (el.text or "").strip()
            events.append({
                "rid": rid,
                "object": data.get("ObjectName", ""),
                "process_id": data.get("ProcessId", ""),
                "process": data.get("ProcessName", ""),
                "access": data.get("AccessMask", ""),
                "user": data.get("SubjectUserName", ""),
            })
        except ET.ParseError:
            continue
    return events, ""


def is_sensitive(obj: str) -> bool:
    if not obj:
        return False
    return bool(rules.SENSITIVE_PATH_RE.search(obj.replace("/", "\\")))


def collect_once(log: EventLog, seen: set, minutes: int = 10) -> tuple[int, str]:
    events, err = read_events(minutes=minutes)
    if err:
        return 0, err
    added = 0
    for ev in events:
        rid = ev.get("rid") or (ev.get("object", "") + ev.get("process_id", "") + ev.get("access", ""))
        if rid in seen:
            continue
        seen.add(rid)
        sens = is_sensitive(ev.get("object", ""))
        log.emit("file_read", target=ev.get("object", ""),
                 decision="alert" if sens else "info",
                 reason=("Sensitive file access audited (4663)" if sens
                         else "File access audited (4663)"),
                 pid=ev.get("process_id"), process=ev.get("process", ""),
                 access=ev.get("access"), user=ev.get("user"))
        added += 1
    return added, ""
