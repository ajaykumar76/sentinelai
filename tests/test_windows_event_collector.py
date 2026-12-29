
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

    from app.collectors.windows_event_collector import parse_event_json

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
