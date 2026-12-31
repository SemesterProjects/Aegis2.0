use crate::telemetry::AuthEvent;
use quick_xml::{Reader, events::Event};
use std::collections::HashMap;

pub(crate) fn parse_auth_event(xml: &str) -> Result<Option<AuthEvent>, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut current_data_name = None;
    let mut current_data_value = String::new();
    let mut reading_event_id = false;
    let mut event_id_value = String::new();
    let mut event_id = None;
    let mut fields = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => match element.local_name().as_ref() {
                "Data" => {
                    current_data_name = data_field_name(&element)?;
                    current_data_value.clear();
                }
                "EventID" => {
                    reading_event_id = true;
                    event_id_value.clear();
                }
                _ => {}
            },
            Ok(Event::Text(text)) => {
                if reading_event_id {
                    event_id_value.push_str(&text.xml10_content());
                } else if let Some(name) = current_data_name.as_ref()
                    && is_allowed_auth_field(name)
                {
                    current_data_value.push_str(&text.xml10_content());
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let value = if let Some(character) = reference
                    .resolve_char_ref()
                    .map_err(|error| format!("decode Security event XML reference: {error}"))?
                {
                    character.to_string()
                } else {
                    quick_xml::escape::resolve_predefined_entity(&reference)
                        .ok_or_else(|| "unsupported Security event XML entity".to_owned())?
                        .to_owned()
                };
                if reading_event_id {
                    event_id_value.push_str(&value);
                } else if let Some(name) = current_data_name.as_ref()
                    && is_allowed_auth_field(name)
                {
                    current_data_value.push_str(&value);
                }
            }
            Ok(Event::End(element)) => match element.local_name().as_ref() {
                "Data" => {
                    if let Some(name) = current_data_name.take()
                        && is_allowed_auth_field(&name)
                    {
                        fields.insert(name, std::mem::take(&mut current_data_value));
                    }
                }
                "EventID" => {
                    event_id = event_id_value.parse::<u16>().ok();
                    reading_event_id = false;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => return Err(format!("parse Security event XML: {error}")),
        }
    }

    let Some(event_id) = event_id else {
        return Err("Security event did not contain an event ID".into());
    };
    let (action, privilege_change) = match event_id {
        4624 => ("LOGON_SUCCESS", false),
        4625 => ("LOGON_FAILURE", false),
        4634 | 4647 => ("LOGOFF", false),
        4672 => ("SPECIAL_PRIVILEGES_ASSIGNED", true),
        4673 => ("PRIVILEGED_SERVICE_CALL", true),
        4674 => ("SENSITIVE_OBJECT_OPERATION", true),
        4704 => ("USER_RIGHT_ASSIGNED", true),
        4705 => ("USER_RIGHT_REMOVED", true),
        _ => return Ok(None),
    };
    let username = first_field(&fields, &["TargetUserName", "SubjectUserName"]);
    let domain = first_field(&fields, &["TargetDomainName", "SubjectDomainName"]);
    let logon_id = first_field(&fields, &["TargetLogonId", "SubjectLogonId"]);
    let source_ip = fields
        .get("IpAddress")
        .filter(|address| !address.is_empty() && address.as_str() != "-")
        .cloned();
    let process_id = fields.get("ProcessId").and_then(|value| parse_u32(value));
    Ok(Some(AuthEvent {
        action,
        username,
        domain,
        logon_id,
        source_ip,
        process_id,
        privilege_change,
        token_manipulation: false,
        source: "Microsoft-Windows-Security-Auditing",
    }))
}

fn data_field_name(element: &quick_xml::events::BytesStart<'_>) -> Result<Option<String>, String> {
    for attribute in element.attributes().with_checks(true) {
        let attribute =
            attribute.map_err(|error| format!("parse Security event XML attribute: {error}"))?;
        if attribute.key.as_ref() == "Name" {
            return attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map(|value| Some(value.into_owned()))
                .map_err(|error| format!("decode Security event XML attribute: {error}"));
        }
    }
    Ok(None)
}

fn is_allowed_auth_field(name: &str) -> bool {
    matches!(
        name,
        "TargetUserName"
            | "SubjectUserName"
            | "TargetDomainName"
            | "SubjectDomainName"
            | "TargetLogonId"
            | "SubjectLogonId"
            | "IpAddress"
            | "ProcessId"
    )
}

fn first_field(fields: &HashMap<String, String>, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        fields
            .get(*name)
            .filter(|value| !value.is_empty() && value.as_str() != "-")
            .cloned()
    })
}

fn parse_u32(value: &str) -> Option<u32> {
    value
        .parse()
        .ok()
        .or_else(|| u32::from_str_radix(value.strip_prefix("0x")?, 16).ok())
}

#[cfg(test)]
mod tests {
    use super::parse_auth_event;

    #[test]
    fn extracts_only_allowlisted_logon_fields() {
        let xml = r#"<Event><System><EventID>4624</EventID></System><EventData><Data Name="TargetUserName">alice&amp;admin</Data><Data Name="TargetDomainName">ACME</Data><Data Name="TargetLogonId">0x123</Data><Data Name="IpAddress">192.0.2.10</Data><Data Name="ProcessId">0x2A</Data><Data Name="Password">must-not-be-captured</Data></EventData></Event>"#;
        let event = parse_auth_event(xml)
            .expect("auth event parses")
            .expect("logon event is recognized");

        assert_eq!(event.action, "LOGON_SUCCESS");
        assert_eq!(event.username.as_deref(), Some("alice&admin"));
        assert_eq!(event.domain.as_deref(), Some("ACME"));
        assert_eq!(event.process_id, Some(42));
        let serialized = serde_json::to_string(&event).expect("event serializes");
        assert!(!serialized.contains("must-not-be-captured"));
    }

    #[test]
    fn marks_privilege_events_without_claiming_token_visibility() {
        let xml = r#"<Event><System><EventID>4672</EventID></System><EventData><Data Name="SubjectUserName">admin</Data></EventData></Event>"#;
        let event = parse_auth_event(xml)
            .expect("auth event parses")
            .expect("privilege event is recognized");
        assert!(event.privilege_change);
        assert!(!event.token_manipulation);
    }

    #[test]
    fn ignores_security_events_outside_the_subscription_allowlist() {
        let xml = r#"<Event><System><EventID>4688</EventID></System><EventData><Data Name="ProcessId">3</Data></EventData></Event>"#;
        assert!(
            parse_auth_event(xml)
                .expect("valid event XML parses")
                .is_none()
        );
    }
}
