
import pytest

from app.collectors.windows_event_collector import (
    parse_event_json,
    ALLOWED_EVENT_IDS,
)


def test_parse_failed_login():
    payload = """
    {
        "Id": 4625,
        "TimeCreated": "2026-12-29T10:00:00",
        "RecordId": 1001,
        "MachineName": "TEST-PC",
        "ProviderName": "Microsoft-Windows-Security-Auditing",
        "UserSid": "S-1-5-21-TEST",
        "Message": "An account failed to log on"
    }
    """

    events = parse_event_json(payload)

    assert len(events) == 1
    assert events[0]["event_id"] == 4625
    assert events[0]["computer"] == "TEST-PC"


def test_parse_successful_login():
    payload = '{"Id": 4624, "RecordId": 1002}'

    events = parse_event_json(payload)

    assert len(events) == 1
    assert events[0]["event_id"] == 4624


def test_parse_process_creation():
    payload = """
    {
        "event_id": 4688,
        "record_id": 2691314,
        "computer": "DESKTOP-PT63ESF",
        "user_name": "ajayk",
        "process_name": "C:\\\\Program Files\\\\Mozilla Firefox\\\\firefox.exe",
        "process_id": "0x443c",
        "parent_process_name": "C:\\\\Program Files\\\\Mozilla Firefox\\\\firefox.exe",
        "parent_process_id": "0x22f0",
        "command_line": "",
        "elevation_type": "TokenElevationTypeLimited (3)",
        "message": "A new process has been created."
    }
    """

    events = parse_event_json(payload)

    assert len(events) == 1

    event = events[0]

    assert event["event_id"] == 4688
    assert event["user_name"] == "ajayk"
    assert event["process_name"].endswith("firefox.exe")
    assert event["process_id"] == "0x443c"
    assert event["parent_process_id"] == "0x22f0"
    assert event["command_line"] == ""
    assert event["elevation_type"] == "TokenElevationTypeLimited (3)"


def test_missing_process_fields_are_none():
    payload = '{"Id": 4688, "RecordId": 1004}'

    events = parse_event_json(payload)

    assert len(events) == 1
    assert events[0]["process_name"] is None
    assert events[0]["command_line"] is None


def test_ignore_unrelated_events():
    payload = '{"Id": 4672, "RecordId": 1003}'

    assert parse_event_json(payload) == []


def test_empty_event_output():
    assert parse_event_json("[]") == []
    assert parse_event_json("") == []


def test_invalid_json():
    with pytest.raises(ValueError):
        parse_event_json("invalid json")


def test_only_expected_event_ids():
    assert ALLOWED_EVENT_IDS == {4624, 4625, 4688}


def test_success_envelope():
    payload = """
    {
        "success": true,
        "events": [
            {"Id": 4688, "RecordId": 1005}
        ],
        "error": null
    }
    """

    events = parse_event_json(payload)

    assert len(events) == 1
    assert events[0]["event_id"] == 4688


def test_failed_envelope():
    payload = """
    {
        "success": false,
        "events": [],
        "error": "Access denied"
    }
    """

    with pytest.raises(RuntimeError, match="Access denied"):
        parse_event_json(payload)

def test_parse_process_creation_uses_correct_parent_and_creator_fields():
    raw = r'''
    {
        "success": true,
        "events": [{
            "event_id": 4688,
            "SubjectUserSid": "S-1-5-21-123-1001",
            "SubjectUserName": "ajayk",
            "SubjectDomainName": "DESKTOP-PT63ESF",
            "TargetUserSid": "S-1-0-0",
            "NewProcessName": "C:\\Windows\\System32\\notepad.exe",
            "NewProcessId": "0x1234",
            "ParentProcessName": "C:\\Windows\\explorer.exe",
            "ProcessId": "0x5678",
            "CommandLine": "",
            "TokenElevationType": "%%1936"
        }]
    }
    '''

    events = parse_event_json(raw)

    assert len(events) == 1
    event = events[0]

    assert event["user_sid"] == "S-1-5-21-123-1001"
    assert event["user_name"] == "ajayk"
    assert event["user_domain"] == "DESKTOP-PT63ESF"
    assert event["process_name"].endswith("notepad.exe")
    assert event["process_id"] == "0x1234"
    assert event["parent_process_name"].endswith("explorer.exe")
    assert event["parent_process_id"] == "0x5678"
    assert event["command_line"] == ""
    assert event["elevation_type"] == "%%1936"
