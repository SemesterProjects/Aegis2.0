use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessEvent {
    pub action: String,
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_line_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_process: Option<ProcessIdentity>,
    pub injection_indicator: bool,
}

impl ProcessEvent {
    pub fn start(
        pid: u32,
        ppid: u32,
        path: String,
        command_line: String,
        command_line_status: Option<String>,
        parent_process: Option<ProcessIdentity>,
    ) -> Self {
        let name = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_owned();

        Self {
            action: "START".to_owned(),
            pid,
            ppid,
            name,
            path,
            command_line,
            command_line_status,
            user: None,
            sha256: None,
            parent_process,
            injection_indicator: false,
        }
    }

    pub fn terminate(pid: u32, ppid: u32, identity: Option<ProcessIdentity>) -> Self {
        let identity = identity.unwrap_or(ProcessIdentity {
            pid,
            name: String::new(),
            path: String::new(),
        });

        Self {
            action: "TERMINATE".to_owned(),
            pid,
            ppid,
            name: identity.name,
            path: identity.path,
            command_line: String::new(),
            command_line_status: None,
            user: None,
            sha256: None,
            parent_process: None,
            injection_indicator: false,
        }
    }
}
