
import json
import subprocess
from typing import Any


ALLOWED_EVENT_IDS = {4624, 4625, 4688}

POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

try {
    $startTime = (Get-Date).AddHours(-HOURS_PLACEHOLDER)

    $rawEvents = @()

    foreach ($eventId in @(4624, 4625, 4688)) {
        try {
            $matchingEvents = @(
                Get-WinEvent -FilterHashtable @{
                    LogName   = 'Security'
                    Id        = $eventId
                    StartTime = $startTime
                } -MaxEvents MAX_EVENTS_PLACEHOLDER -ErrorAction Stop
            )

            $rawEvents += $matchingEvents
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') {
                throw
            }
        }
    }

    $rawEvents = @($rawEvents | Sort-Object TimeCreated -Descending)

    $results = @(
        foreach ($event in $rawEvents) {
            $xml = [xml]$event.ToXml()
            $eventData = @{}

            foreach ($item in $xml.Event.EventData.Data) {
                if ($item.Name) {
                    $eventData[$item.Name] = [string]$item.'#text'
                }
            }

            # Event 4688: Subject identifies the process creator.
            # Events 4624/4625: Target identifies the account being logged on.
            if ($event.Id -eq 4688) {
                $userSid = $eventData['SubjectUserSid']
                $userName = $eventData['SubjectUserName']
                $userDomain = $eventData['SubjectDomainName']
            }
            else {
                $userSid = $eventData['TargetUserSid']
                $userName = $eventData['TargetUserName']
                $userDomain = $eventData['TargetDomainName']

                if (-not $userSid) {
                    $userSid = $eventData['SubjectUserSid']
                }
                if (-not $userName) {
                    $userName = $eventData['SubjectUserName']
                }
                if (-not $userDomain) {
                    $userDomain = $eventData['SubjectDomainName']
                }
            }

            [PSCustomObject]@{
                event_id              = [int]$event.Id
                time_created          = $event.TimeCreated.ToUniversalTime().ToString('o')
                record_id             = [long]$event.RecordId
                computer              = [string]$event.MachineName
                provider              = [string]$event.ProviderName

                user_sid              = [string]$userSid
                user_name             = [string]$userName
                user_domain           = [string]$userDomain

                process_name          = [string]$eventData['NewProcessName']
                process_id            = [string]$eventData['NewProcessId']
                parent_process_name   = [string]$eventData['ParentProcessName']
                parent_process_id     = [string]$eventData['ProcessId']
                command_line          = [string]$eventData['CommandLine']
                elevation_type        = [string]$eventData['TokenElevationType']

                message               = [string]$event.Message
            }
        }
    )

    $response = @{
        success = $true
        events  = @($results)
        error   = $null
    }

    ConvertTo-Json -InputObject $response -Depth 5 -Compress
}
catch {
    $response = @{
        success = $false
        events  = @()
        error   = $_.Exception.Message
    }

    ConvertTo-Json -InputObject $response -Depth 5 -Compress
    exit 1
}
"""


def _get_value(event: dict, *keys: str) -> Any:
    """Return the first available value from alternative field names."""
    for key in keys:
        if key in event:
            return event[key]
    return None


def parse_event_json(raw_output: str) -> list[dict[str, Any]]:
    """Parse normalized Windows Security event JSON."""

    if not raw_output or not raw_output.strip():
        return []

    try:
        data = json.loads(raw_output)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON returned by PowerShell: {exc}"
        ) from exc

    if isinstance(data, dict) and "success" in data:
        if data["success"] is not True:
            raise RuntimeError(
                data.get("error") or "Windows event collection failed."
            )
        data = data.get("events", [])

    if isinstance(data, dict):
        data = [data]

    if data is None:
        return []

    if not isinstance(data, list):
        raise ValueError("Unexpected event data format.")

    parsed_events = []

    for event in data:
        if not isinstance(event, dict):
            continue

        event_id_value = _get_value(event, "event_id", "Id", "EventId")

        try:
            event_id = int(event_id_value)
        except (TypeError, ValueError):
            continue

        if event_id not in ALLOWED_EVENT_IDS:
            continue

        parsed_events.append({
            "event_id": event_id,
            "time_created": _get_value(
                event, "time_created", "TimeCreated"
            ),
            "record_id": _get_value(
                event, "record_id", "RecordId", "RecordID"
            ),
            "computer": _get_value(
                event, "computer", "MachineName", "Computer"
            ),
            "provider": _get_value(
                event, "provider", "ProviderName", "Provider"
            ),
            "user_sid": _get_value(
                event, "user_sid", "UserSid", "UserSID",
                "SubjectUserSid"
            ),
            "user_name": _get_value(
                event, "user_name", "SubjectUserName"
            ),
            "user_domain": _get_value(
                event, "user_domain", "SubjectDomainName"
            ),
            "process_name": _get_value(
                event, "process_name", "NewProcessName"
            ),
            "process_id": _get_value(
                event, "process_id", "NewProcessId"
            ),
            "parent_process_name": _get_value(
                event, "parent_process_name", "ParentProcessName"
            ),
            "parent_process_id": _get_value(
                event, "parent_process_id", "ProcessId"
            ),
            "command_line": _get_value(
                event, "command_line", "CommandLine"
            ),
            "elevation_type": _get_value(
                event, "elevation_type", "TokenElevationType"
            ),
            "message": _get_value(event, "message", "Message"),
        })

    return parsed_events


def collect_security_events(
    hours: int = 24,
    max_events: int = 100
) -> list[dict[str, Any]]:
    """
    Collect Windows Security events 4624, 4625 and 4688.

    This operation is read-only.

    Raises:
        ValueError: Invalid parameters or malformed JSON.
        RuntimeError: PowerShell execution or event-log access failure.
    """

    if not isinstance(hours, int) or isinstance(hours, bool):
        raise ValueError("hours must be an integer.")

    if not 1 <= hours <= 168:
        raise ValueError("hours must be between 1 and 168.")

    if not isinstance(max_events, int) or isinstance(max_events, bool):
        raise ValueError("max_events must be an integer.")

    if not 1 <= max_events <= 1000:
        raise ValueError("max_events must be between 1 and 1000.")

    script = (
        POWERSHELL_SCRIPT
        .replace("HOURS_PLACEHOLDER", str(hours))
        .replace("MAX_EVENTS_PLACEHOLDER", str(max_events))
    )

    command = [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )

    except FileNotFoundError as exc:
        raise RuntimeError(
            "Windows PowerShell was not found."
        ) from exc

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Windows Security event collection timed out."
        ) from exc

    except OSError as exc:
        raise RuntimeError(
            f"Could not start PowerShell: {exc}"
        ) from exc

    if result.returncode != 0:
        error_message = result.stderr.strip() or result.stdout.strip()

        raise RuntimeError(
            "Windows Security event collection failed: "
            + (error_message or "Unknown PowerShell error.")
        )

    if not result.stdout.strip():
        raise RuntimeError(
            "PowerShell returned no response. Collection status is unknown."
        )

    return parse_event_json(result.stdout)


if __name__ == "__main__":
    try:
        events = collect_security_events(hours=24, max_events=100)

        print(f"Collection successful. Events found: {len(events)}")

        for event in events:
            print(json.dumps(event, indent=2))

    except (RuntimeError, ValueError) as exc:
        print(f"COLLECTION FAILED: {exc}")
