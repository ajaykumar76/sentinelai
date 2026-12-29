import re
from typing import Any


ENCODED_COMMAND_PATTERN = re.compile(
    r"(?i)(?:^|\s)-(?:e|ec|enc|encodedcommand)(?=\s|:|$)"
)


def detect_process_creation(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply deterministic, evidence-based rules to Event ID 4688."""

    alerts = []

    writable_locations = (
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
    )

    for event in events:
        if event.get("event_id") != 4688:
            continue

        process_name = event.get("process_name")

        if not isinstance(process_name, str) or not process_name.strip():
            continue

        normalized_path = process_name.replace("/", "\\").lower()
        command_line = event.get("command_line")
        command = command_line.lower() if isinstance(command_line, str) else ""

        findings = []

        if any(location in normalized_path for location in writable_locations):
            findings.append({
                "rule_id": "PROC-001",
                "title": "Process launched from a commonly abused writable location",
                "severity": "medium",
                "evidence": process_name,
            })

        executable = normalized_path.rsplit("\\", 1)[-1]
        is_powershell = executable in ("powershell.exe", "pwsh.exe")

        if is_powershell and command:
            encoded_command = bool(
                ENCODED_COMMAND_PATTERN.search(command)
            )

            download_present = (
                "downloadstring(" in command
                or "invoke-webrequest" in command
                or "start-bitstransfer" in command
            )

            execution_present = (
                "invoke-expression" in command
                or re.search(r"(?i)(?:^|[\s;|])iex(?:\s|\()", command)
                is not None
            )

            download_and_execute = (
                download_present and execution_present
            )

            if encoded_command or download_and_execute:
                findings.append({
                    "rule_id": "PROC-002",
                    "title": "Suspicious PowerShell execution pattern",
                    "severity": "high",
                    "evidence": command_line,
                })

        if not findings:
            continue

        severity = (
            "high"
            if any(f["severity"] == "high" for f in findings)
            else "medium"
        )

        alerts.append({
            "event_id": 4688,
            "record_id": event.get("record_id"),
            "time_created": event.get("time_created"),
            "computer": event.get("computer"),
            "user_name": event.get("user_name"),
            "process_name": process_name,
            "process_id": event.get("process_id"),
            "parent_process_name": event.get("parent_process_name"),
            "command_line": command_line,
            "severity": severity,
            "findings": findings,
            "status": "needs_investigation",
            "automated_response": False,
        })

    return alerts
