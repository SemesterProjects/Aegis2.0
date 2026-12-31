use crate::{
    file::FileEvent,
    process::ProcessEvent,
    redact::redact_sensitive_arguments,
    telemetry::{AuthEvent, NetworkEvent, RegistryEvent},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;
use std::net::{IpAddr, UdpSocket};
use uuid::Uuid;

const SCHEMA_URL: &str = "https://aegis.ai/schemas/uem/v1.0.json";

#[derive(Clone, Debug, Serialize)]
pub struct Host {
    pub hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<IpAddr>,
    pub os_type: &'static str,
    pub os_version: String,
    pub architecture: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct UemEvent {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub event_id: String,
    pub timestamp_utc: DateTime<Utc>,
    pub agent_id: String,
    pub tenant_id: String,
    pub host: Host,
    pub event_type: &'static str,
    pub event_category: &'static str,
    pub severity_score: u8,
    pub payload: Payload,
}

#[derive(Clone, Debug, Serialize)]
pub struct Payload {
    pub timestamp: String,
    pub severity: u8,
    pub data: Value,
}

impl Host {
    pub fn current(hostname: String, os_version: String) -> Result<Self, String> {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            other => return Err(format!("unsupported endpoint architecture: {other}")),
        };
        Ok(Self {
            hostname,
            ip_address: local_route_address(),
            os_type: match std::env::consts::OS {
                "windows" => "windows",
                "linux" => "linux",
                "macos" => "macos",
                _ => "other",
            },
            os_version,
            architecture,
        })
    }
}

pub fn new_process_event(
    agent_id: String,
    tenant_id: String,
    host: Host,
    mut process: ProcessEvent,
) -> Result<UemEvent, serde_json::Error> {
    process.command_line = redact_sensitive_arguments(&process.command_line);
    new_telemetry_event(
        agent_id,
        tenant_id,
        host,
        if process.action.eq_ignore_ascii_case("TERMINATE") {
            "PROCESS_TERMINATE"
        } else {
            "PROCESS_START"
        },
        0,
        &process,
    )
}

pub fn new_file_event(
    agent_id: String,
    tenant_id: String,
    host: Host,
    event: &FileEvent,
) -> Result<UemEvent, serde_json::Error> {
    let severity = if event.is_canary {
        90
    } else if event.write_velocity_events_per_sec >= 3.0 {
        50
    } else {
        0
    };
    let event_type = match event.action {
        "CREATE" => "FILE_CREATE",
        "MODIFY" => "FILE_MODIFY",
        "RENAME" => "FILE_RENAME",
        "DELETE" => "FILE_DELETE",
        _ => "FILE_ACTIVITY",
    };
    new_telemetry_event(agent_id, tenant_id, host, event_type, severity, event)
}

pub fn new_network_event(
    agent_id: String,
    tenant_id: String,
    host: Host,
    event: &NetworkEvent,
) -> Result<UemEvent, serde_json::Error> {
    let event_type = if event.protocol == "DNS" {
        "DNS_QUERY"
    } else {
        "NETWORK_CONNECTION"
    };
    new_telemetry_event(agent_id, tenant_id, host, event_type, 0, event)
}

pub fn new_registry_event(
    agent_id: String,
    tenant_id: String,
    host: Host,
    event: &RegistryEvent,
) -> Result<UemEvent, serde_json::Error> {
    new_telemetry_event(agent_id, tenant_id, host, "REGISTRY_CHANGE", 0, event)
}

pub fn new_auth_event(
    agent_id: String,
    tenant_id: String,
    host: Host,
    event: &AuthEvent,
) -> Result<UemEvent, serde_json::Error> {
    let severity = if event.privilege_change || event.token_manipulation {
        50
    } else {
        0
    };
    new_telemetry_event(agent_id, tenant_id, host, "AUTH_ACTIVITY", severity, event)
}

pub fn new_telemetry_event<T: Serialize>(
    agent_id: String,
    tenant_id: String,
    host: Host,
    event_type: &'static str,
    severity: u8,
    data: &T,
) -> Result<UemEvent, serde_json::Error> {
    let data = serde_json::to_value(data)?;
    let timestamp = Utc::now();
    let payload_timestamp = timestamp.to_rfc3339_opts(SecondsFormat::Millis, true);

    Ok(UemEvent {
        schema: SCHEMA_URL,
        event_id: Uuid::new_v4().to_string(),
        timestamp_utc: timestamp,
        agent_id,
        tenant_id,
        host,
        event_type,
        event_category: "CONTINUOUS_TELEMETRY",
        severity_score: severity,
        payload: Payload {
            timestamp: payload_timestamp,
            severity,
            data,
        },
    })
}

fn local_route_address() -> Option<IpAddr> {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("1.1.1.1:53")?;
            socket.local_addr()
        })
        .ok()
        .map(|address| address.ip())
}

#[cfg(test)]
mod tests {
    use super::{Host, new_auth_event, new_file_event, new_process_event};
    use crate::file::FileEvent;
    use crate::process::{ProcessEvent, ProcessIdentity};
    use crate::telemetry::AuthEvent;

    #[test]
    fn produces_uem_and_redacts_before_serialization() {
        let process = ProcessEvent::start(
            12,
            4,
            r"C:\Windows\System32\powershell.exe".to_owned(),
            "powershell.exe /password:secret".to_owned(),
            None,
            Some(ProcessIdentity {
                pid: 4,
                name: "winword.exe".to_owned(),
                path: r"C:\Office\winword.exe".to_owned(),
            }),
        );
        let event = new_process_event(
            "agent-1".to_owned(),
            "tenant-1".to_owned(),
            Host::current("host-1".to_owned(), "10.0.26100".to_owned())
                .expect("test host architecture is supported"),
            process,
        )
        .expect("process event normalizes");
        let json = serde_json::to_string(&event).expect("event must serialize");

        assert_eq!(event.event_category, "CONTINUOUS_TELEMETRY");
        assert!(json.contains(r#""$schema":"https://aegis.ai/schemas/uem/v1.0.json""#));
        assert!(json.contains("powershell.exe /password:[REDACTED]"));
        assert!(!json.contains("/password:secret"));
    }

    #[test]
    fn normalizes_file_metadata_without_serializing_file_contents() {
        let event = FileEvent {
            action: "MODIFY",
            path: r"C:\ProgramData\Aegis\settings.ini".to_owned(),
            size_bytes: Some(128),
            entropy_score: Some(4.0),
            entropy_status: "AVAILABLE",
            is_canary: false,
            write_velocity_events_per_sec: 0.5,
            process_id: None,
            process_attribution_status: "NOT_EXPOSED_BY_FILESYSTEM_WATCHER",
        };
        let uem = new_file_event(
            "agent-1".to_owned(),
            "tenant-1".to_owned(),
            Host::current("host-1".to_owned(), "10.0.26100".to_owned())
                .expect("test host architecture is supported"),
            &event,
        )
        .expect("file event normalizes");
        let json = serde_json::to_string(&uem).expect("event must serialize");

        assert_eq!(uem.event_type, "FILE_MODIFY");
        assert_eq!(uem.event_category, "CONTINUOUS_TELEMETRY");
        assert!(json.contains(r#""entropy_score":4.0"#));
        assert!(!json.contains("file_contents"));
    }

    #[test]
    fn normalizes_authentication_events_to_continuous_telemetry() {
        let event = AuthEvent {
            action: "LOGON_FAILURE",
            username: Some("alice".to_owned()),
            domain: Some("ACME".to_owned()),
            logon_id: None,
            source_ip: Some("192.0.2.10".to_owned()),
            process_id: Some(42),
            privilege_change: false,
            token_manipulation: false,
            source: "Microsoft-Windows-Security-Auditing",
        };
        let uem = new_auth_event(
            "agent-1".to_owned(),
            "tenant-1".to_owned(),
            Host::current("host-1".to_owned(), "10.0.26100".to_owned())
                .expect("test host architecture is supported"),
            &event,
        )
        .expect("auth event normalizes");

        assert_eq!(uem.event_type, "AUTH_ACTIVITY");
        assert_eq!(uem.event_category, "CONTINUOUS_TELEMETRY");
        assert_eq!(uem.payload.data["username"], "alice");
    }
}
