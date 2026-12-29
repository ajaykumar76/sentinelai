from app.detectors.process_detector import detect_process_creation


def make_event(**overrides):
    event = {
        "event_id": 4688,
        "record_id": 1001,
        "time_created": "2026-12-29T10:00:00Z",
        "computer": "TEST-PC",
        "user_name": "testuser",
        "process_name": r"C:\Windows\System32\notepad.exe",
        "process_id": "0x1234",
        "parent_process_name": r"C:\Windows\explorer.exe",
        "command_line": "",
    }
    event.update(overrides)
    return event


def test_normal_process_does_not_alert():
    assert detect_process_creation([make_event()]) == []


def test_process_from_user_temp_directory_alerts():
    event = make_event(
        process_name=r"C:\Users\testuser\AppData\Local\Temp\sample.exe"
    )

    alerts = detect_process_creation([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["findings"][0]["rule_id"] == "PROC-001"


def test_encoded_powershell_command_alerts():
    event = make_event(
        process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -EncodedCommand QUJD",
    )

    alerts = detect_process_creation([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["findings"][0]["rule_id"] == "PROC-002"


def test_missing_command_line_does_not_create_command_alert():
    event = make_event(command_line=None)

    assert detect_process_creation([event]) == []


def test_unrelated_event_id_is_ignored():
    event = make_event(event_id=4624)

    assert detect_process_creation([event]) == []


def test_alert_does_not_trigger_automated_response():
    event = make_event(
        process_name=r"C:\Users\Public\sample.exe"
    )

    alerts = detect_process_creation([event])

    assert alerts[0]["automated_response"] is False
    assert alerts[0]["status"] == "needs_investigation"


def test_encoded_command_abbreviation_is_detected():
    event = make_event(
        process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -enc QUJD",
    )

    alerts = detect_process_creation([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"


def test_execution_policy_bypass_alone_does_not_alert():
    event = make_event(
        process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -ExecutionPolicy Bypass -File script.ps1",
    )

    assert detect_process_creation([event]) == []


def test_download_string_alone_does_not_alert():
    event = make_event(
        process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line='powershell.exe -Command "$client.DownloadString(url)"',
    )

    assert detect_process_creation([event]) == []


def test_download_and_execute_combination_alerts():
    event = make_event(
        process_name=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        command_line="powershell.exe -Command IEX (New-Object Net.WebClient).DownloadString('url')",
    )

    alerts = detect_process_creation([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"


def test_non_powershell_process_with_encoded_text_does_not_trigger_rule():
    event = make_event(
        process_name=r"C:\Windows\System32\notepad.exe",
        command_line="notepad.exe -EncodedCommand QUJD",
    )

    assert detect_process_creation([event]) == []
