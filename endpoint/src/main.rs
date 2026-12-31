use aegis_endpoint::{
    engine::evaluate_file,
    file::{FileSource, FileSourceError},
    uem::{Host, new_file_event, new_network_event, new_registry_event},
};
use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[cfg(not(windows))]
use aegis_endpoint::{engine::FastPathAlert, uem::UemEvent};

#[cfg(not(windows))]
use std::io::Write;

#[cfg(windows)]
use aegis_endpoint::{
    engine::evaluate_process,
    spool::SpoolWriter,
    uem::{new_auth_event, new_process_event},
    windows::{EtwProcessSource, WindowsEvent, current_host_details},
    windows_auth::WindowsAuthSource,
};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{
        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_SPECIFIC_ERROR, GetLastError,
    },
    System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    },
};

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut service_name = "AegisShield"
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let service_table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: service_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(service_table.as_ptr()) } != 0 {
        return Ok(());
    }
    let error = unsafe { GetLastError() };
    if error != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
        return Err(io::Error::from_raw_os_error(error as i32).into());
    }

    let stopping = Arc::new(AtomicBool::new(false));
    let stop_handler = stopping.clone();
    ctrlc::set_handler(move || stop_handler.store(true, Ordering::Release))?;
    run_windows_agent(stopping, None)
}

#[cfg(windows)]
fn run_windows_agent(
    stopping: Arc<AtomicBool>,
    service_status_handle: Option<SERVICE_STATUS_HANDLE>,
) -> Result<(), Box<dyn std::error::Error>> {
    let agent_id = required_environment("AEGIS_AGENT_ID")?;
    let tenant_id = required_environment("AEGIS_TENANT_ID")?;
    let (hostname, os_version) = current_host_details().map_err(io::Error::other)?;
    let host = Host::current(hostname, os_version).map_err(io::Error::other)?;
    let mut file_source = configured_file_source()?;
    let spool = SpoolWriter::start(configured_spool_directory()?, 512 * 1024 * 1024, 4096)
        .map_err(io::Error::other)?;
    let auth_source = match WindowsAuthSource::start(4096) {
        Ok(source) => {
            aegis_endpoint::aegis_log!("Windows Security event subscription started");
            Some(source)
        }
        Err(error) => {
            aegis_endpoint::aegis_log!("Windows authentication telemetry unavailable: {error}");
            None
        }
    };
    let process_source = match EtwProcessSource::start(4096) {
        Ok((source, receiver)) => {
            aegis_endpoint::aegis_log!(
                "Windows process/network/registry/DNS ETW providers started"
            );
            Some((source, receiver))
        }
        Err(error) if file_source.is_some() || auth_source.is_some() => {
            aegis_endpoint::aegis_log!(
                "Windows ETW providers unavailable; ETW telemetry is disabled: {error}"
            );
            None
        }
        Err(error) => return Err(io::Error::other(error).into()),
    };
    if process_source.is_none() && file_source.is_none() && auth_source.is_none() {
        return Err(
            "no live sensor started; configure AEGIS_MONITOR_ROOTS or run elevated for ETW".into(),
        );
    }
    if file_source.is_some() {
        aegis_endpoint::aegis_log!(
            "native filesystem source started: {} configured roots",
            configured_paths("AEGIS_MONITOR_ROOTS").len()
        );
    }

    if let Some(status_handle) = service_status_handle
        && !set_service_status(status_handle, SERVICE_RUNNING, 0, true)
    {
        return Err(io::Error::last_os_error().into());
    }

    run_windows_monitor(WindowsMonitor {
        agent_id,
        tenant_id,
        host,
        process_source,
        file_source: file_source.take(),
        auth_source,
        spool,
        stopping,
    })
}

#[cfg(windows)]
struct ServiceControlContext {
    stopping: Arc<AtomicBool>,
    status_handle: std::sync::atomic::AtomicPtr<std::ffi::c_void>,
}

#[cfg(windows)]
unsafe extern "system" fn service_main(_argument_count: u32, _arguments: *mut *mut u16) {
    let service_name = "AegisShield"
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let context = Box::new(ServiceControlContext {
        stopping: Arc::new(AtomicBool::new(false)),
        status_handle: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
    });
    let context_pointer = (&*context as *const ServiceControlContext).cast();
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(
            service_name.as_ptr(),
            Some(service_control_handler),
            context_pointer,
        )
    };
    if status_handle.is_null() {
        aegis_endpoint::aegis_log!(
            "RegisterServiceCtrlHandlerExW failed: {}",
            io::Error::last_os_error()
        );
        return;
    }
    context
        .status_handle
        .store(status_handle, Ordering::Release);
    if !set_service_status(status_handle, SERVICE_START_PENDING, 0, false) {
        aegis_endpoint::aegis_log!(
            "failed to report service start-pending status: {}",
            io::Error::last_os_error()
        );
        set_service_status(status_handle, SERVICE_STOPPED, 1, false);
        return;
    }

    let result = run_windows_agent(context.stopping.clone(), Some(status_handle));
    if let Err(error) = &result {
        aegis_endpoint::aegis_log!("Windows service stopped after runtime error: {error}");
    }
    let exit_code = if result.is_ok() {
        0
    } else {
        ERROR_SERVICE_SPECIFIC_ERROR
    };
    if !set_service_status(status_handle, SERVICE_STOPPED, exit_code, false) {
        aegis_endpoint::aegis_log!(
            "failed to report stopped service status: {}",
            io::Error::last_os_error()
        );
    }
}

#[cfg(windows)]
unsafe extern "system" fn service_control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    context: *mut std::ffi::c_void,
) -> u32 {
    if context.is_null() {
        return 87;
    }
    let context = unsafe { &*context.cast::<ServiceControlContext>() };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            context.stopping.store(true, Ordering::Release);
            let status_handle = context.status_handle.load(Ordering::Acquire);
            if !status_handle.is_null()
                && !set_service_status(status_handle, SERVICE_STOP_PENDING, 0, false)
            {
                aegis_endpoint::aegis_log!(
                    "failed to report service stop-pending status: {}",
                    io::Error::last_os_error()
                );
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120,
    }
}

#[cfg(windows)]
fn set_service_status(
    handle: SERVICE_STATUS_HANDLE,
    state: u32,
    exit_code: u32,
    accept_stop: bool,
) -> bool {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if accept_stop {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: if exit_code == ERROR_SERVICE_SPECIFIC_ERROR {
            1
        } else {
            0
        },
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            30_000
        } else {
            0
        },
    };
    unsafe { SetServiceStatus(handle, &status) != 0 }
}

#[cfg(windows)]
struct WindowsMonitor {
    agent_id: String,
    tenant_id: String,
    host: Host,
    process_source: Option<(EtwProcessSource, std::sync::mpsc::Receiver<WindowsEvent>)>,
    file_source: Option<FileSource>,
    auth_source: Option<WindowsAuthSource>,
    spool: SpoolWriter,
    stopping: Arc<AtomicBool>,
}

#[cfg(windows)]
fn run_windows_monitor(monitor: WindowsMonitor) -> Result<(), Box<dyn std::error::Error>> {
    let WindowsMonitor {
        agent_id,
        tenant_id,
        host,
        mut process_source,
        mut file_source,
        auth_source,
        spool,
        stopping,
    } = monitor;
    let process_metrics = process_source.as_ref().map(|(source, _)| source.metrics());
    let file_metrics = file_source.as_ref().map(FileSource::metrics);
    let auth_metrics = auth_source.as_ref().map(WindowsAuthSource::metrics);
    let spool_metrics = spool.metrics();
    let mut last_process_health = process_metrics.as_ref().map(|metrics| metrics.snapshot());
    let mut last_file_health = file_metrics.as_ref().map(|metrics| metrics.snapshot());
    let mut last_auth_health = auth_metrics.as_ref().map(|metrics| metrics.snapshot());
    let mut last_spool_health = spool_metrics.snapshot();
    while !stopping.load(Ordering::Acquire) {
        if let Some((_, events)) = process_source.as_ref() {
            for _ in 0..256 {
                match events.try_recv() {
                    Ok(WindowsEvent::Process(process)) => {
                        let event = new_process_event(
                            agent_id.clone(),
                            tenant_id.clone(),
                            host.clone(),
                            process.clone(),
                        )?;
                        let alerts = evaluate_process(&event.event_id, &process);
                        emit_spooled_event(&spool, &event, &alerts)?;
                    }
                    Ok(WindowsEvent::Network(network)) => {
                        let event = new_network_event(
                            agent_id.clone(),
                            tenant_id.clone(),
                            host.clone(),
                            &network,
                        )?;
                        emit_spooled_event(&spool, &event, &[])?;
                    }
                    Ok(WindowsEvent::Registry(registry)) => {
                        let event = new_registry_event(
                            agent_id.clone(),
                            tenant_id.clone(),
                            host.clone(),
                            &registry,
                        )?;
                        emit_spooled_event(&spool, &event, &[])?;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err("Windows ETW event channel disconnected".into());
                    }
                }
            }
        }

        if let Some(source) = file_source.as_mut() {
            for _ in 0..256 {
                match source.try_recv() {
                    Ok(file_event) => {
                        let event = new_file_event(
                            agent_id.clone(),
                            tenant_id.clone(),
                            host.clone(),
                            &file_event,
                        )?;
                        let alerts = evaluate_file(&event.event_id, &file_event);
                        emit_spooled_event(&spool, &event, &alerts)?;
                    }
                    Err(FileSourceError::Timeout) => break,
                    Err(FileSourceError::Provider(error)) => {
                        aegis_endpoint::aegis_log!("filesystem source error: {error}");
                    }
                    Err(FileSourceError::Disconnected) => {
                        return Err("filesystem event channel disconnected".into());
                    }
                }
            }
        }

        if let Some(source) = auth_source.as_ref() {
            for _ in 0..256 {
                match source.try_recv() {
                    Ok(Some(auth_event)) => {
                        let event = new_auth_event(
                            agent_id.clone(),
                            tenant_id.clone(),
                            host.clone(),
                            &auth_event,
                        )?;
                        emit_spooled_event(&spool, &event, &[])?;
                    }
                    Ok(None) => break,
                    Err(error) => {
                        aegis_endpoint::aegis_log!("authentication source error: {error}")
                    }
                }
            }
        }

        report_health(
            process_metrics.as_ref(),
            &mut last_process_health,
            file_metrics.as_ref(),
            &mut last_file_health,
        );
        if let (Some(metrics), Some(previous)) = (&auth_metrics, &mut last_auth_health) {
            let current = metrics.snapshot();
            if &current != previous {
                aegis_endpoint::aegis_log!(
                    "authentication health: queue_drops={}, provider_errors={}, decode_errors={}, last_provider_error={:?}",
                    current.queue_drops,
                    current.provider_errors,
                    current.decode_errors,
                    current.last_provider_error_code
                );
                *previous = current;
            }
        }
        let current_spool_health = spool_metrics.snapshot();
        if current_spool_health != last_spool_health {
            aegis_endpoint::aegis_log!(
                "encrypted spool health: persisted={}, queue_drops={}, failures={}",
                current_spool_health.persisted,
                current_spool_health.queue_drops,
                current_spool_health.failures
            );
            last_spool_health = current_spool_health;
        }
        match spool.health_error() {
            Ok(Some(error)) => {
                return Err(
                    io::Error::other(format!("encrypted spool worker failed: {error}")).into(),
                );
            }
            Err(error) => return Err(io::Error::other(error).into()),
            Ok(None) => {}
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    if let Some(source) = file_source.as_mut() {
        source.stop();
    }
    if let Some((source, _)) = process_source.as_mut() {
        source.stop().map_err(io::Error::other)?;
    }
    spool.stop().map_err(io::Error::other)?;
    Ok(())
}

#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let agent_id = required_environment("AEGIS_AGENT_ID")?;
    let tenant_id = required_environment("AEGIS_TENANT_ID")?;
    let (hostname, os_version) = portable_host_details()?;
    let host = Host::current(hostname, os_version).map_err(io::Error::other)?;
    let mut source = configured_file_source()?
        .ok_or("configure AEGIS_MONITOR_ROOTS to start the native filesystem sensor")?;
    let metrics = source.metrics();
    let mut last_health = metrics.snapshot();
    let stopping = Arc::new(AtomicBool::new(false));
    let stop_handler = stopping.clone();
    ctrlc::set_handler(move || stop_handler.store(true, Ordering::Release))?;
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    aegis_endpoint::aegis_log!(
        "native filesystem source started: {} configured roots",
        configured_paths("AEGIS_MONITOR_ROOTS").len()
    );

    while !stopping.load(Ordering::Acquire) {
        match source.recv_timeout(Duration::from_millis(100)) {
            Ok(file_event) => {
                let event = new_file_event(
                    agent_id.clone(),
                    tenant_id.clone(),
                    host.clone(),
                    &file_event,
                )?;
                let alerts = evaluate_file(&event.event_id, &file_event);
                emit_event(&mut stdout, &event, &alerts)?;
            }
            Err(FileSourceError::Timeout) => {}
            Err(FileSourceError::Provider(error)) => {
                aegis_endpoint::aegis_log!("filesystem source error: {error}")
            }
            Err(FileSourceError::Disconnected) => {
                return Err("filesystem event channel disconnected".into());
            }
        }

        let current = metrics.snapshot();
        if current != last_health {
            aegis_endpoint::aegis_log!(
                "filesystem health: queue_drops={}, source_errors={}",
                current.queue_drops,
                current.source_errors
            );
            last_health = current;
        }
    }

    source.stop();
    Ok(())
}

fn configured_file_source() -> Result<Option<FileSource>, Box<dyn std::error::Error>> {
    let roots = configured_paths("AEGIS_MONITOR_ROOTS");
    let canaries = configured_paths("AEGIS_CANARY_PATHS");
    let exclusions = configured_paths("AEGIS_EXCLUDE_PATHS");
    if roots.is_empty() {
        if canaries.is_empty() && exclusions.is_empty() {
            return Ok(None);
        }
        return Err(
            "AEGIS_CANARY_PATHS and AEGIS_EXCLUDE_PATHS require AEGIS_MONITOR_ROOTS".into(),
        );
    }
    Ok(Some(
        FileSource::start(&roots, &canaries, &exclusions, 4096).map_err(io::Error::other)?,
    ))
}

#[cfg(windows)]
fn configured_spool_directory() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(path) = std::env::var("AEGIS_SPOOL_DIR")
        && !path.trim().is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .ok_or("LOCALAPPDATA is unavailable; configure AEGIS_SPOOL_DIR")?;
    Ok(PathBuf::from(local_app_data)
        .join("Aegis")
        .join("Shield")
        .join("Spool"))
}

fn required_environment(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let value = std::env::var(name)?;
    if value.trim().is_empty() {
        return Err(format!("{name} must not be empty").into());
    }
    Ok(value)
}

fn configured_paths(name: &str) -> Vec<PathBuf> {
    std::env::var(name)
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(not(windows))]
fn emit_event(
    stdout: &mut impl Write,
    event: &UemEvent,
    alerts: &[FastPathAlert],
) -> Result<(), Box<dyn std::error::Error>> {
    for alert in alerts {
        aegis_endpoint::aegis_log!("{}", serde_json::to_string(alert)?);
    }
    serde_json::to_writer(&mut *stdout, event)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    Ok(())
}

#[cfg(windows)]
fn emit_spooled_event(
    spool: &SpoolWriter,
    event: &aegis_endpoint::uem::UemEvent,
    alerts: &[aegis_endpoint::engine::FastPathAlert],
) -> Result<(), Box<dyn std::error::Error>> {
    for alert in alerts {
        aegis_endpoint::aegis_log!("{}", serde_json::to_string(alert)?);
    }
    let serialized = serde_json::to_vec(event)?;
    spool.try_enqueue(&serialized).map_err(io::Error::other)?;
    Ok(())
}

#[cfg(windows)]
fn report_health(
    process_metrics: Option<&aegis_endpoint::windows::EtwMetrics>,
    last_process: &mut Option<aegis_endpoint::windows::MetricsSnapshot>,
    file_metrics: Option<&aegis_endpoint::file::FileMetrics>,
    last_file: &mut Option<aegis_endpoint::file::FileMetricsSnapshot>,
) {
    if let (Some(metrics), Some(previous)) = (process_metrics, *last_process) {
        let current = metrics.snapshot();
        if current != previous {
            aegis_endpoint::aegis_log!(
                "ETW health: events={}, decode_errors={}, queue_drops={}, events_lost={}",
                current.process_events,
                current.decode_errors,
                current.queue_drops,
                current.etw_events_lost
            );
            if current.network_events != previous.network_events
                || current.registry_events != previous.registry_events
            {
                aegis_endpoint::aegis_log!(
                    "ETW pillar health: network_events={}, registry_events={}",
                    current.network_events,
                    current.registry_events
                );
            }
        }
        *last_process = Some(current);
    }
    report_file_health(file_metrics, last_file);
}

fn report_file_health(
    metrics: Option<&aegis_endpoint::file::FileMetrics>,
    last_file: &mut Option<aegis_endpoint::file::FileMetricsSnapshot>,
) {
    if let (Some(metrics), Some(previous)) = (metrics, *last_file) {
        let current = metrics.snapshot();
        if current != previous {
            aegis_endpoint::aegis_log!(
                "filesystem health: queue_drops={}, source_errors={}",
                current.queue_drops,
                current.source_errors
            );
        }
        *last_file = Some(current);
    }
}

#[cfg(not(windows))]
fn portable_host_details() -> Result<(String, String), Box<dyn std::error::Error>> {
    let mut info = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    if unsafe { libc::uname(info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let info = unsafe { info.assume_init() };
    let hostname = unsafe { std::ffi::CStr::from_ptr(info.nodename.as_ptr()) }
        .to_str()?
        .to_owned();
    let version = unsafe { std::ffi::CStr::from_ptr(info.release.as_ptr()) }
        .to_str()?
        .to_owned();
    Ok((hostname, version))
}
