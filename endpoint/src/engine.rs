use crate::{file::FileEvent, process::ProcessEvent};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct FastPathAlert {
    pub event_id: String,
    pub evidence_ref: String,
    pub rule: &'static str,
    pub action: &'static str,
    pub reason: &'static str,
    pub severity: u8,
}

pub fn evaluate_process(event_id: &str, event: &ProcessEvent) -> Vec<FastPathAlert> {
    let Some(parent) = event.parent_process.as_ref() else {
        return Vec::new();
    };

    if event.action.eq_ignore_ascii_case("START")
        && parent.name.eq_ignore_ascii_case("winword.exe")
        && event.name.eq_ignore_ascii_case("powershell.exe")
    {
        return vec![FastPathAlert {
            event_id: event_id.to_owned(),
            evidence_ref: event_id.to_owned(),
            rule: "SUSPICIOUS_PARENT_CHILD",
            action: "ALERT",
            reason: "Microsoft Word started PowerShell",
            severity: 75,
        }];
    }

    Vec::new()
}

pub fn evaluate_file(event_id: &str, event: &FileEvent) -> Vec<FastPathAlert> {
    if event.is_canary {
        return vec![FastPathAlert {
            event_id: event_id.to_owned(),
            evidence_ref: event_id.to_owned(),
            rule: "CANARY_FILE_MODIFIED",
            action: "ALERT",
            reason: "A configured canary file changed",
            severity: 90,
        }];
    }

    if event.write_velocity_events_per_sec >= 3.0 {
        return vec![FastPathAlert {
            event_id: event_id.to_owned(),
            evidence_ref: event_id.to_owned(),
            rule: "FILE_MUTATION_BURST",
            action: "ALERT",
            reason: "Scoped file mutations exceeded the local velocity threshold",
            severity: 50,
        }];
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::{evaluate_file, evaluate_process};
    use crate::{
        file::FileEvent,
        process::{ProcessEvent, ProcessIdentity},
    };

    #[test]
    fn matches_structured_parent_child_lineage_case_insensitively() {
        let event = ProcessEvent::start(
            200,
            100,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
            "powershell.exe -NoProfile".to_owned(),
            None,
            Some(ProcessIdentity {
                pid: 100,
                name: "WINWORD.EXE".to_owned(),
                path: r"C:\Program Files\Microsoft Office\WINWORD.EXE".to_owned(),
            }),
        );

        let alerts = evaluate_process("event-1", &event);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].event_id, "event-1");
        assert_eq!(alerts[0].evidence_ref, "event-1");
    }

    #[test]
    fn does_not_match_names_found_only_in_the_command_line() {
        let event = ProcessEvent::start(
            200,
            100,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
            "powershell.exe winword.exe".to_owned(),
            None,
            None,
        );

        assert!(evaluate_process("event-2", &event).is_empty());
    }

    #[test]
    fn alerts_on_configured_canary_changes() {
        let event = FileEvent {
            action: "MODIFY",
            path: r"C:\ProgramData\Aegis\canary.bin".to_owned(),
            size_bytes: Some(12),
            entropy_score: Some(2.0),
            entropy_status: "AVAILABLE",
            is_canary: true,
            write_velocity_events_per_sec: 0.1,
            process_id: None,
            process_attribution_status: "NOT_EXPOSED_BY_FILESYSTEM_WATCHER",
        };

        let alerts = evaluate_file("event-3", &event);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule, "CANARY_FILE_MODIFIED");
        assert_eq!(alerts[0].severity, 90);
    }
}
