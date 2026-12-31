use crate::{
    process::{ProcessEvent, ProcessIdentity},
    telemetry::{NetworkEvent, RegistryEvent},
};
use std::{
    collections::HashMap,
    ffi::c_void,
    io, mem,
    net::{Ipv4Addr, Ipv6Addr},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread::{self, JoinHandle},
};
use uuid::Uuid;
use windows_sys::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING, ERROR_NO_MORE_FILES, FILETIME,
            GetLastError, INVALID_HANDLE_VALUE,
        },
        System::Diagnostics::{
            Etw::{
                CONTROLTRACE_HANDLE, CloseTrace, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
                EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
                EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
                PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
                PROPERTY_DATA_DESCRIPTOR, ProcessTrace, StartTraceW, StopTraceW,
                TRACE_LEVEL_INFORMATION, TdhGetProperty, TdhGetPropertySize,
                WNODE_FLAG_TRACED_GUID,
            },
            ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
        },
    },
    core::GUID,
};

#[repr(C)]
struct OsVersionInfo {
    size: u32,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
    platform_id: u32,
    service_pack: [u16; 128],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(version: *mut OsVersionInfo) -> i32;
}

const PROCESS_PROVIDER: GUID = GUID {
    data1: 0x22fb2cd6,
    data2: 0x0e7b,
    data3: 0x422b,
    data4: [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16],
};
const NETWORK_PROVIDER: GUID = GUID {
    data1: 0x7dd42a49,
    data2: 0x5329,
    data3: 0x4832,
    data4: [0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88],
};
const REGISTRY_PROVIDER: GUID = GUID {
    data1: 0x70eb4f03,
    data2: 0xc1de,
    data3: 0x4f73,
    data4: [0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd],
};
const DNS_PROVIDER: GUID = GUID {
    data1: 0x1c95126e,
    data2: 0x7eea,
    data3: 0x49a9,
    data4: [0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d],
};
const PROCESS_KEYWORD: u64 = 0x10;
const NETWORK_IPV4_KEYWORD: u64 = 0x10;
const NETWORK_IPV6_KEYWORD: u64 = 0x20;
const PROCESS_START: u16 = 1;
const PROCESS_STOP: u16 = 2;
const PROCESS_RUNDOWN_START: u16 = 3;
const TCP_CONNECT_ATTEMPT_V4: u16 = 12;
const TCP_CLOSE_V4: u16 = 13;
const TCP_ESTABLISHED_V4: u16 = 15;
const TCP_CONNECT_ATTEMPT_V6: u16 = 28;
const TCP_CLOSE_V6: u16 = 29;
const TCP_ESTABLISHED_V6: u16 = 31;
const UDP_SEND_V4: u16 = 42;
const UDP_RECEIVE_V4: u16 = 43;
const DNS_QUERY_EVENT_IDS: &[u16] = &[
    1013, 1014, 1015, 1016, 1017, 1018, 1021, 1022, 1024, 1025, 1026, 1027, 1028, 3000, 3002, 3003,
    3004, 3005, 3006, 3007, 3008, 3009, 3010, 3011, 3012, 3013, 3014, 3015, 3016, 3018, 3019, 3020,
];
const MAX_PROPERTY_BYTES: u32 = 64 * 1024;

#[derive(Clone, Debug)]
pub enum WindowsEvent {
    Process(ProcessEvent),
    Network(NetworkEvent),
    Registry(RegistryEvent),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub process_events: u64,
    pub network_events: u64,
    pub registry_events: u64,
    pub decode_errors: u64,
    pub queue_drops: u64,
    pub etw_events_lost: u64,
}

#[derive(Default)]
struct Metrics {
    process_events: AtomicU64,
    network_events: AtomicU64,
    registry_events: AtomicU64,
    decode_errors: AtomicU64,
    queue_drops: AtomicU64,
    etw_events_lost: AtomicU64,
}

#[derive(Clone, Default)]
pub struct EtwMetrics(Arc<Metrics>);

impl EtwMetrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            process_events: self.0.process_events.load(Ordering::Relaxed),
            network_events: self.0.network_events.load(Ordering::Relaxed),
            registry_events: self.0.registry_events.load(Ordering::Relaxed),
            decode_errors: self.0.decode_errors.load(Ordering::Relaxed),
            queue_drops: self.0.queue_drops.load(Ordering::Relaxed),
            etw_events_lost: self.0.etw_events_lost.load(Ordering::Relaxed),
        }
    }
}

struct ProcessRecord {
    parent_pid: u32,
    identity: ProcessIdentity,
}

struct CallbackContext {
    sender: SyncSender<WindowsEvent>,
    processes: Mutex<HashMap<u32, ProcessRecord>>,
    metrics: EtwMetrics,
}

pub struct EtwProcessSource {
    session_handle: CONTROLTRACE_HANDLE,
    session_name: Vec<u16>,
    session_properties: Vec<u64>,
    trace_handle: PROCESSTRACE_HANDLE,
    worker: Option<JoinHandle<u32>>,
    context: Box<CallbackContext>,
    stopped: bool,
}

impl EtwProcessSource {
    pub fn start(queue_capacity: usize) -> Result<(Self, Receiver<WindowsEvent>), String> {
        if queue_capacity == 0 {
            return Err("ETW process queue capacity must be positive".to_owned());
        }

        let processes = snapshot_processes()?;
        let session_name = format!(
            "AegisProcess_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        )
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
        let mut session_properties = properties_buffer(&session_name)?;
        let properties = session_properties
            .as_mut_ptr()
            .cast::<EVENT_TRACE_PROPERTIES>();
        let mut session_handle = CONTROLTRACE_HANDLE::default();

        let status = unsafe { StartTraceW(&mut session_handle, session_name.as_ptr(), properties) };
        if status != 0 {
            return Err(win32_error("StartTraceW", status));
        }

        for (provider, keyword, name) in [
            (&PROCESS_PROVIDER, PROCESS_KEYWORD, "process"),
            (
                &NETWORK_PROVIDER,
                NETWORK_IPV4_KEYWORD | NETWORK_IPV6_KEYWORD,
                "network",
            ),
            (&REGISTRY_PROVIDER, u64::MAX, "registry"),
            (&DNS_PROVIDER, u64::MAX, "DNS"),
        ] {
            let status = unsafe {
                EnableTraceEx2(
                    session_handle,
                    provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    keyword,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if status != 0 {
                let error = win32_error(&format!("enable {name} ETW provider"), status);
                return match stop_session(session_handle, &session_name, properties) {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(format!("{error}; {cleanup_error}")),
                };
            }
        }

        let (sender, receiver) = sync_channel(queue_capacity);
        let metrics = EtwMetrics::default();
        let context = Box::new(CallbackContext {
            sender,
            processes: Mutex::new(processes),
            metrics: metrics.clone(),
        });
        let context_pointer = (&*context as *const CallbackContext)
            .cast_mut()
            .cast::<c_void>();

        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: session_name.as_ptr() as *mut u16,
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(process_record_callback),
            },
            BufferCallback: Some(buffer_callback),
            Context: context_pointer,
            ..Default::default()
        };

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            let error = unsafe { GetLastError() };
            let error = win32_error("OpenTraceW", error);
            return match stop_session(session_handle, &session_name, properties) {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(format!("{error}; {cleanup_error}")),
            };
        }

        let worker = match thread::Builder::new()
            .name("aegis-etw-process".to_owned())
            .spawn(move || unsafe {
                let handle = trace_handle;
                ProcessTrace(&handle, 1, ptr::null::<FILETIME>(), ptr::null())
            }) {
            Ok(worker) => worker,
            Err(error) => {
                let mut cleanup_errors = Vec::new();
                let close_status = unsafe { CloseTrace(trace_handle) };
                if close_status != 0 && close_status != ERROR_CTX_CLOSE_PENDING {
                    cleanup_errors
                        .push(win32_error("CloseTrace after thread failure", close_status));
                }
                if let Err(cleanup_error) = stop_session(session_handle, &session_name, properties)
                {
                    cleanup_errors.push(cleanup_error);
                }
                let message = format!("start ETW consumer thread: {error}");
                if cleanup_errors.is_empty() {
                    return Err(message);
                }
                return Err(format!("{message}; {}", cleanup_errors.join("; ")));
            }
        };

        Ok((
            Self {
                session_handle,
                session_name,
                session_properties,
                trace_handle,
                worker: Some(worker),
                context,
                stopped: false,
            },
            receiver,
        ))
    }

    pub fn metrics(&self) -> EtwMetrics {
        self.context.metrics.clone()
    }

    pub fn stop(&mut self) -> Result<(), String> {
        if self.stopped {
            return Ok(());
        }

        let properties = self
            .session_properties
            .as_mut_ptr()
            .cast::<EVENT_TRACE_PROPERTIES>();
        let stop_status =
            unsafe { StopTraceW(self.session_handle, self.session_name.as_ptr(), properties) };
        let close_status = unsafe { CloseTrace(self.trace_handle) };
        self.stopped = stop_status == 0;
        let process_status = self
            .worker
            .take()
            .map(|worker| {
                worker
                    .join()
                    .map_err(|_| "ETW consumer thread panicked".to_owned())
            })
            .transpose()?;

        let mut errors = Vec::new();
        if stop_status != 0 {
            errors.push(win32_error("StopTraceW", stop_status));
        }
        if close_status != 0 && close_status != ERROR_CTX_CLOSE_PENDING {
            errors.push(win32_error("CloseTrace", close_status));
        }
        if let Some(status) = process_status
            && status != 0
            && status != ERROR_CANCELLED
        {
            errors.push(win32_error("ProcessTrace", status));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub fn current_host_details() -> Result<(String, String), String> {
    let hostname =
        std::env::var("COMPUTERNAME").map_err(|error| format!("read COMPUTERNAME: {error}"))?;
    if hostname.trim().is_empty() {
        return Err("COMPUTERNAME is empty".to_owned());
    }

    let mut version = OsVersionInfo {
        size: mem::size_of::<OsVersionInfo>() as u32,
        major_version: 0,
        minor_version: 0,
        build_number: 0,
        platform_id: 0,
        service_pack: [0; 128],
    };
    let status = unsafe { RtlGetVersion(&mut version) };
    if status < 0 {
        return Err(format!(
            "RtlGetVersion failed (NTSTATUS 0x{:08X})",
            status as u32
        ));
    }

    Ok((
        hostname,
        format!(
            "{}.{}.{}",
            version.major_version, version.minor_version, version.build_number
        ),
    ))
}

impl Drop for EtwProcessSource {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            crate::aegis_log!("failed to stop ETW process source: {error}");
        }
    }
}

fn properties_buffer(session_name: &[u16]) -> Result<Vec<u64>, String> {
    let name_bytes = session_name
        .len()
        .checked_mul(mem::size_of::<u16>())
        .ok_or_else(|| "ETW session name size overflow".to_owned())?;
    let total_bytes = mem::size_of::<EVENT_TRACE_PROPERTIES>()
        .checked_add(name_bytes)
        .ok_or_else(|| "ETW properties size overflow".to_owned())?;
    let word_count = total_bytes.div_ceil(mem::size_of::<u64>());
    let mut buffer = vec![0_u64; word_count];
    let properties = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();

    let buffer_bytes = u32::try_from(word_count * mem::size_of::<u64>())
        .map_err(|_| "ETW properties buffer exceeds Win32 size".to_owned())?;
    unsafe {
        (*properties).Wnode.BufferSize = buffer_bytes;
        (*properties).Wnode.ClientContext = 1;
        (*properties).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*properties).Wnode.Guid = guid_from_uuid(Uuid::new_v4());
        (*properties).BufferSize = 64;
        (*properties).MinimumBuffers = 4;
        (*properties).MaximumBuffers = 64;
        (*properties).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*properties).LoggerNameOffset = mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        ptr::copy_nonoverlapping(
            session_name.as_ptr(),
            buffer
                .as_mut_ptr()
                .cast::<u8>()
                .add((*properties).LoggerNameOffset as usize)
                .cast::<u16>(),
            session_name.len(),
        );
    }

    Ok(buffer)
}

fn guid_from_uuid(uuid: Uuid) -> GUID {
    let bytes = uuid.into_bytes();
    GUID {
        data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_be_bytes([bytes[4], bytes[5]]),
        data3: u16::from_be_bytes([bytes[6], bytes[7]]),
        data4: bytes[8..16]
            .try_into()
            .expect("UUID always has eight trailing bytes"),
    }
}

fn stop_session(
    session_handle: CONTROLTRACE_HANDLE,
    session_name: &[u16],
    properties: *mut EVENT_TRACE_PROPERTIES,
) -> Result<(), String> {
    let status = unsafe { StopTraceW(session_handle, session_name.as_ptr(), properties) };
    if status == 0 {
        Ok(())
    } else {
        Err(win32_error("StopTraceW during cleanup", status))
    }
}

fn snapshot_processes() -> Result<HashMap<u32, ProcessRecord>, String> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateToolhelp32Snapshot"));
    }

    let mut processes = HashMap::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let first_status = unsafe { Process32FirstW(snapshot, &mut entry) };
    if first_status == 0 {
        let error = last_error("Process32FirstW");
        if unsafe { CloseHandle(snapshot) } == 0 {
            return Err(format!(
                "{error}; {}",
                last_error("CloseHandle(process snapshot)")
            ));
        }
        return Err(error);
    }

    loop {
        let name = decode_wide_string(&entry.szExeFile);
        processes.insert(
            entry.th32ProcessID,
            ProcessRecord {
                parent_pid: entry.th32ParentProcessID,
                identity: ProcessIdentity {
                    pid: entry.th32ProcessID,
                    name: name.clone(),
                    path: String::new(),
                },
            },
        );
        if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
            let error = unsafe { GetLastError() };
            if error != ERROR_NO_MORE_FILES {
                if unsafe { CloseHandle(snapshot) } == 0 {
                    return Err(format!(
                        "{}; {}",
                        win32_error("Process32NextW", error),
                        last_error("CloseHandle(process snapshot)")
                    ));
                }
                return Err(win32_error("Process32NextW", error));
            }
            break;
        }
    }

    if unsafe { CloseHandle(snapshot) } == 0 {
        return Err(last_error("CloseHandle(process snapshot)"));
    }
    Ok(processes)
}

unsafe extern "system" fn process_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let record = unsafe { &*record };
    let context_pointer = record.UserContext.cast::<CallbackContext>();
    if context_pointer.is_null() {
        return;
    }
    let context = unsafe { &*context_pointer };
    let event_id = record.EventHeader.EventDescriptor.Id;
    let result = if is_provider(&record.EventHeader.ProviderId, &PROCESS_PROVIDER)
        && matches!(
            event_id,
            PROCESS_START | PROCESS_STOP | PROCESS_RUNDOWN_START
        ) {
        unsafe { process_event(record, context, event_id) }
    } else if is_provider(&record.EventHeader.ProviderId, &NETWORK_PROVIDER) {
        unsafe { network_event(record, context, event_id) }
    } else if is_provider(&record.EventHeader.ProviderId, &REGISTRY_PROVIDER) {
        unsafe { registry_event(record, context, event_id) }
    } else if is_provider(&record.EventHeader.ProviderId, &DNS_PROVIDER)
        && DNS_QUERY_EVENT_IDS.contains(&event_id)
    {
        unsafe { dns_event(record, context) }
    } else {
        return;
    };
    if result.is_err() {
        context
            .metrics
            .0
            .decode_errors
            .fetch_add(1, Ordering::Relaxed);
    }
}

unsafe fn process_event(
    record: &EVENT_RECORD,
    context: &CallbackContext,
    event_id: u16,
) -> Result<(), String> {
    let pid = unsafe { read_u32_property(record, &["ProcessId", "ProcessID"]) }
        .map_err(|error| format!("decode process ID: {error}"))?;
    let mut processes = context
        .processes
        .lock()
        .map_err(|_| "process identity table poisoned".to_owned())?;

    if event_id == PROCESS_RUNDOWN_START {
        let ppid = unsafe { read_u32_property(record, &["ParentId", "ParentProcessId"]) }
            .map_err(|error| format!("decode rundown parent process ID: {error}"))?;
        let path = unsafe { read_string_property(record, &["ImageFileName", "ImageName"]) }
            .map_err(|error| format!("decode rundown process image: {error}"))?;
        processes.insert(
            pid,
            ProcessRecord {
                parent_pid: ppid,
                identity: ProcessIdentity {
                    pid,
                    name: image_name(&path),
                    path,
                },
            },
        );
        return Ok(());
    }

    if event_id == PROCESS_START {
        let ppid = unsafe { read_u32_property(record, &["ParentId", "ParentProcessId"]) }
            .map_err(|error| format!("decode parent process ID: {error}"))?;
        let path = unsafe { read_string_property(record, &["ImageFileName", "ImageName"]) }
            .map_err(|error| format!("decode process image: {error}"))?;
        let (command_line, command_line_status) =
            match unsafe { read_string_property(record, &["CommandLine"]) } {
                Ok(command_line) => (command_line, None),
                Err(_) => {
                    context
                        .metrics
                        .0
                        .decode_errors
                        .fetch_add(1, Ordering::Relaxed);
                    (String::new(), Some("UNAVAILABLE".to_owned()))
                }
            };
        let parent_process = processes.get(&ppid).map(|parent| parent.identity.clone());
        let event = ProcessEvent::start(
            pid,
            ppid,
            path.clone(),
            command_line,
            command_line_status,
            parent_process,
        );
        processes.insert(
            pid,
            ProcessRecord {
                parent_pid: ppid,
                identity: ProcessIdentity {
                    pid,
                    name: image_name(&path),
                    path,
                },
            },
        );
        drop(processes);
        send_event(context, WindowsEvent::Process(event));
        return Ok(());
    }

    let process = processes.remove(&pid);
    let parent_pid = process.as_ref().map_or(0, |process| process.parent_pid);
    let identity = process.map(|process| process.identity);
    if parent_pid == 0 && identity.is_none() {
        return Err(format!(
            "no process identity available for stopped PID {pid}"
        ));
    }
    drop(processes);
    send_event(
        context,
        WindowsEvent::Process(ProcessEvent::terminate(pid, parent_pid, identity)),
    );
    Ok(())
}

unsafe fn network_event(
    record: &EVENT_RECORD,
    context: &CallbackContext,
    event_id: u16,
) -> Result<(), String> {
    let is_tcp_v4 = matches!(
        event_id,
        TCP_CONNECT_ATTEMPT_V4 | TCP_CLOSE_V4 | TCP_ESTABLISHED_V4
    );
    let is_tcp_v6 = matches!(
        event_id,
        TCP_CONNECT_ATTEMPT_V6 | TCP_CLOSE_V6 | TCP_ESTABLISHED_V6
    );
    let is_udp = matches!(event_id, UDP_SEND_V4 | UDP_RECEIVE_V4);
    if !is_tcp_v4 && !is_tcp_v6 && !is_udp {
        return Ok(());
    }

    let source_address =
        unsafe { read_address_property(record, "saddr", if is_tcp_v6 { 16 } else { 4 })? };
    let destination_address =
        unsafe { read_address_property(record, "daddr", if is_tcp_v6 { 16 } else { 4 })? };
    let source_port = unsafe { read_port_property(record, "sport")? };
    let destination_port = unsafe { read_port_property(record, "dport")? };
    let (local_ip, local_port, remote_ip, remote_port, direction) = if event_id == UDP_RECEIVE_V4 {
        (
            destination_address,
            destination_port,
            source_address,
            source_port,
            "INBOUND",
        )
    } else {
        (
            source_address,
            source_port,
            destination_address,
            destination_port,
            if event_id == TCP_CONNECT_ATTEMPT_V4 || event_id == TCP_CONNECT_ATTEMPT_V6 || is_udp {
                "OUTBOUND"
            } else {
                "UNKNOWN"
            },
        )
    };
    let (protocol, action, state) = if is_udp {
        (
            "UDP",
            if event_id == UDP_SEND_V4 {
                "DATAGRAM_SEND"
            } else {
                "DATAGRAM_RECEIVE"
            },
            "OBSERVED",
        )
    } else {
        (
            "TCP",
            match event_id {
                TCP_CONNECT_ATTEMPT_V4 | TCP_CONNECT_ATTEMPT_V6 => "CONNECT_ATTEMPT",
                TCP_CLOSE_V4 | TCP_CLOSE_V6 => "CONNECTION_CLOSED",
                _ => "CONNECTION_ESTABLISHED",
            },
            match event_id {
                TCP_CONNECT_ATTEMPT_V4 | TCP_CONNECT_ATTEMPT_V6 => "CONNECTING",
                TCP_CLOSE_V4 | TCP_CLOSE_V6 => "CLOSED",
                _ => "ESTABLISHED",
            },
        )
    };
    let process_id = unsafe { read_u32_property(record, &["PID"]) }
        .map_err(|error| format!("decode network process ID: {error}"))?;
    let event = NetworkEvent {
        action,
        protocol,
        direction,
        state,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        process_id: (process_id != 0).then_some(process_id),
        process_attribution_status: "PROVIDER_PID_PROPERTY",
        dns_query: None,
        source: "Microsoft-Windows-Kernel-Network",
    };
    send_event(context, WindowsEvent::Network(event));
    Ok(())
}

unsafe fn registry_event(
    record: &EVENT_RECORD,
    context: &CallbackContext,
    event_id: u16,
) -> Result<(), String> {
    let action = match event_id {
        1 => "CREATE_KEY",
        3 => "DELETE_KEY",
        5 => "SET_VALUE",
        6 => "DELETE_VALUE",
        11 => "SET_KEY_INFORMATION",
        15 => "SET_KEY_SECURITY",
        _ => return Ok(()),
    };
    let key_path = unsafe { read_string_property(record, &["KeyName"]) }
        .map_err(|error| format!("decode registry key path: {error}"))?;
    if !is_persistence_key(&key_path) {
        return Ok(());
    }
    let event = RegistryEvent {
        action,
        persistence: true,
        key_path,
        process_id: record.EventHeader.ProcessId,
        source: "Microsoft-Windows-Kernel-Registry",
    };
    send_event(context, WindowsEvent::Registry(event));
    Ok(())
}

unsafe fn dns_event(record: &EVENT_RECORD, context: &CallbackContext) -> Result<(), String> {
    let query = unsafe { read_string_property(record, &["QueryName"]) }
        .map_err(|error| format!("decode DNS query name: {error}"))?;
    let process_id = unsafe { read_u32_property(record, &["ClientPID"]) }.ok();
    let event = NetworkEvent {
        action: "DNS_QUERY",
        protocol: "DNS",
        direction: "OUTBOUND",
        state: "QUERY",
        local_ip: String::new(),
        local_port: 0,
        remote_ip: String::new(),
        remote_port: 0,
        process_id,
        process_attribution_status: if process_id.is_some() {
            "DNS_CLIENT_PID"
        } else {
            "NOT_PROVIDED_BY_PROVIDER_VERSION"
        },
        dns_query: Some(query),
        source: "Microsoft-Windows-DNS-Client",
    };
    send_event(context, WindowsEvent::Network(event));
    Ok(())
}

fn send_event(context: &CallbackContext, event: WindowsEvent) {
    match &event {
        WindowsEvent::Process(_) => {
            context
                .metrics
                .0
                .process_events
                .fetch_add(1, Ordering::Relaxed);
        }
        WindowsEvent::Network(_) => {
            context
                .metrics
                .0
                .network_events
                .fetch_add(1, Ordering::Relaxed);
        }
        WindowsEvent::Registry(_) => {
            context
                .metrics
                .0
                .registry_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }
    match context.sender.try_send(event) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            context
                .metrics
                .0
                .queue_drops
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn is_persistence_key(key_path: &str) -> bool {
    let path = key_path.to_ascii_lowercase();
    let well_known_persistence_keys = [
        r"\software\microsoft\windows\currentversion\run",
        r"\software\microsoft\windows\currentversion\runonce",
        r"\system\currentcontrolset\services\",
        r"\system\currentcontrolset\control\session manager\",
        r"\software\microsoft\windows nt\currentversion\winlogon",
        r"\software\microsoft\windows nt\currentversion\windows\appinit_dlls",
        r"\software\microsoft\windows nt\currentversion\image file execution options",
        r"\software\microsoft\windows nt\currentversion\schedule\taskcache",
    ];
    if well_known_persistence_keys
        .iter()
        .any(|needle| path.contains(needle))
    {
        return true;
    }

    let Some(control_set) = path.split_once(r"\system\").map(|(_, rest)| rest) else {
        return false;
    };
    let Some(control_set_end) = control_set.find('\\') else {
        return false;
    };
    let control_set_name = &control_set[..control_set_end];
    let Some(number) = control_set_name.strip_prefix("controlset") else {
        return false;
    };
    if number.is_empty() || !number.chars().all(|character| character.is_ascii_digit()) {
        return false;
    }
    let control_set_path = &control_set[control_set_end..];
    control_set_path.starts_with(r"\services\")
        || control_set_path.starts_with(r"\control\session manager\")
}

unsafe fn read_address_property(
    record: &EVENT_RECORD,
    name: &str,
    width: usize,
) -> Result<String, String> {
    let bytes = unsafe { read_property(record, &[name])? };
    match width {
        4 => {
            let address: [u8; 4] = bytes
                .try_into()
                .map_err(|_| format!("property {name} is not a four-byte IPv4 address"))?;
            Ok(Ipv4Addr::from(address).to_string())
        }
        16 => {
            let address: [u8; 16] = bytes
                .try_into()
                .map_err(|_| format!("property {name} is not a sixteen-byte IPv6 address"))?;
            Ok(Ipv6Addr::from(address).to_string())
        }
        _ => Err(format!("unsupported address width {width}")),
    }
}

unsafe fn read_port_property(record: &EVENT_RECORD, name: &str) -> Result<u16, String> {
    let bytes = unsafe { read_property(record, &[name])? };
    let bytes: [u8; 2] = bytes
        .try_into()
        .map_err(|_| format!("property {name} is not a two-byte port"))?;
    Ok(u16::from_ne_bytes(bytes).to_be())
}

unsafe fn read_u32_property(record: &EVENT_RECORD, names: &[&str]) -> Result<u32, String> {
    let bytes = unsafe { read_property(record, names)? };
    if bytes.len() != mem::size_of::<u32>() {
        return Err(format!(
            "property has {} bytes; expected {}",
            bytes.len(),
            mem::size_of::<u32>()
        ));
    }
    Ok(u32::from_ne_bytes(bytes.try_into().map_err(|_| {
        "invalid process ID property width".to_owned()
    })?))
}

unsafe fn read_string_property(record: &EVENT_RECORD, names: &[&str]) -> Result<String, String> {
    let mut last_error = String::new();
    for name in names {
        match unsafe { read_property(record, &[*name]) } {
            Ok(bytes) => {
                if bytes.len() % mem::size_of::<u16>() != 0 {
                    return Err(format!("property {name} is not UTF-16 aligned"));
                }
                let (pairs, remainder) = bytes.as_chunks::<2>();
                if !remainder.is_empty() {
                    return Err(format!("property {name} is not UTF-16 aligned"));
                }
                let utf16 = pairs
                    .iter()
                    .map(|pair| u16::from_ne_bytes(*pair))
                    .take_while(|character| *character != 0)
                    .collect::<Vec<_>>();
                return String::from_utf16(&utf16)
                    .map_err(|_| format!("property {name} contains invalid UTF-16"));
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

unsafe fn read_property(record: &EVENT_RECORD, names: &[&str]) -> Result<Vec<u8>, String> {
    let mut last_error = String::new();
    for name in names {
        let name_wide = name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let descriptor = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name_wide.as_ptr() as usize as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        };
        let mut size = 0_u32;
        let size_status =
            unsafe { TdhGetPropertySize(record, 0, ptr::null(), 1, &descriptor, &mut size) };
        if size_status != 0 {
            last_error = win32_error("TdhGetPropertySize", size_status);
            continue;
        }
        if size == 0 || size > MAX_PROPERTY_BYTES {
            return Err(format!("property {name} has invalid size {size}"));
        }
        let mut value = vec![0_u8; size as usize];
        let value_status = unsafe {
            TdhGetProperty(
                record,
                0,
                ptr::null(),
                1,
                &descriptor,
                size,
                value.as_mut_ptr(),
            )
        };
        if value_status == 0 {
            return Ok(value);
        }
        last_error = win32_error("TdhGetProperty", value_status);
    }
    Err(last_error)
}

unsafe extern "system" fn buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    if logfile.is_null() {
        return 0;
    }
    let logfile = unsafe { &*logfile };
    let context_pointer = logfile.Context.cast::<CallbackContext>();
    if !context_pointer.is_null() {
        let context = unsafe { &*context_pointer };
        context
            .metrics
            .0
            .etw_events_lost
            .fetch_max(logfile.EventsLost as u64, Ordering::Relaxed);
    }
    1
}

fn decode_wide_string(value: &[u16]) -> String {
    let length = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

fn image_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned()
}

fn is_provider(actual: &GUID, expected: &GUID) -> bool {
    actual.data1 == expected.data1
        && actual.data2 == expected.data2
        && actual.data3 == expected.data3
        && actual.data4 == expected.data4
}

fn win32_error(operation: &str, code: u32) -> String {
    format!(
        "{operation} failed (Windows error {code}): {}",
        io::Error::from_raw_os_error(code as i32)
    )
}

fn last_error(operation: &str) -> String {
    win32_error(operation, unsafe { GetLastError() })
}

#[cfg(test)]
mod tests {
    use super::{
        EtwProcessSource, WindowsEvent, image_name, is_persistence_key, properties_buffer,
    };
    use std::mem;
    use windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES;

    #[test]
    fn process_image_name_uses_windows_path_separators() {
        assert_eq!(image_name(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
        assert_eq!(image_name("/usr/bin/example"), "example");
    }

    #[test]
    fn recognizes_persistence_paths_in_numbered_control_sets() {
        assert!(is_persistence_key(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\BadService"
        ));
        assert!(is_persistence_key(
            r"\REGISTRY\MACHINE\SYSTEM\ControlSet002\Control\Session Manager\BootExecute"
        ));
        assert!(is_persistence_key(
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Task"
        ));
        assert!(!is_persistence_key(
            r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
        ));
    }

    #[test]
    fn trace_properties_include_the_logger_name_buffer() {
        let name = "AegisTest".encode_utf16().chain([0]).collect::<Vec<_>>();
        let buffer = properties_buffer(&name).expect("properties allocation");
        let properties = buffer.as_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        let properties = unsafe { &*properties };
        assert_eq!(
            properties.LoggerNameOffset as usize,
            mem::size_of::<EVENT_TRACE_PROPERTIES>()
        );
        assert_eq!(
            properties.Wnode.BufferSize as usize,
            buffer.len() * mem::size_of::<u64>()
        );
    }

    #[test]
    #[ignore = "requires an elevated Windows session with ETW access"]
    fn live_etw_observes_a_real_child_process() {
        use std::{
            process::Command,
            time::{Duration, Instant},
        };

        let (mut source, events) = EtwProcessSource::start(64).expect("start live ETW session");
        let mut child = Command::new("cmd.exe")
            .args(["/C", "exit 0"])
            .spawn()
            .expect("spawn child process");
        let child_pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut observed = false;

        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match events.recv_timeout(remaining) {
                Ok(WindowsEvent::Process(event))
                    if event.pid == child_pid && event.action == "START" =>
                {
                    observed = true;
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        let child_status = child.wait().expect("wait for child process");
        let source_status = source.stop();
        assert!(
            child_status.success(),
            "child process failed: {child_status}"
        );
        source_status.expect("stop live ETW session");
        assert!(observed, "ETW did not report child PID {child_pid}");
    }
}
