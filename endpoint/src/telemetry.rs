use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct NetworkEvent {
    pub action: &'static str,
    pub protocol: &'static str,
    pub direction: &'static str,
    pub state: &'static str,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub process_id: Option<u32>,
    pub process_attribution_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryEvent {
    pub action: &'static str,
    pub key_path: String,
    pub process_id: u32,
    pub persistence: bool,
    pub source: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthEvent {
    pub action: &'static str,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub logon_id: Option<String>,
    pub source_ip: Option<String>,
    pub process_id: Option<u32>,
    pub privilege_change: bool,
    pub token_manipulation: bool,
    pub source: &'static str,
}
