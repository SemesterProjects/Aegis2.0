from aegis.collector import FileEvent, ProcessEvent
from aegis.collector.windows import new_mock_provider


def test_mock_provider_streams() -> None:
    provider = new_mock_provider(buffer=4)

    processes = provider.process_events()
    provider.processes.put(ProcessEvent(pid=10, ppid=1, action="START"))
    process = processes.get(timeout=1.0)
    assert process is not None and process.pid == 10

    files = provider.file_events()
    provider.files.put(
        FileEvent(action="MODIFY", path=r"C:\Windows\Temp\a", entropy_score=7.9)
    )
    file_event = files.get(timeout=1.0)
    assert file_event is not None and file_event.action == "MODIFY"
