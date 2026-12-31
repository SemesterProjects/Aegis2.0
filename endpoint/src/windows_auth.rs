use crate::{auth::parse_auth_event, telemetry::AuthEvent};
use std::{
    ffi::c_void,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError},
    System::EventLog::{
        EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtClose, EvtRender, EvtRenderEventXml,
        EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeToFutureEvents,
    },
};

const SECURITY_CHANNEL: &str = "Security";
const AUTH_QUERY: &str = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4672 or EventID=4673 or EventID=4674 or EventID=4704 or EventID=4705)]]";
const MAX_RENDERED_EVENT_BYTES: u32 = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthMetricsSnapshot {
    pub queue_drops: u64,
    pub provider_errors: u64,
    pub decode_errors: u64,
    pub last_provider_error_code: Option<u32>,
}

#[derive(Default)]
struct AuthMetricsInner {
    queue_drops: AtomicU64,
    provider_errors: AtomicU64,
    decode_errors: AtomicU64,
    last_provider_error_code: AtomicU64,
}

#[derive(Clone, Default)]
pub struct AuthMetrics(Arc<AuthMetricsInner>);

impl AuthMetrics {
    pub fn snapshot(&self) -> AuthMetricsSnapshot {
        AuthMetricsSnapshot {
            queue_drops: self.0.queue_drops.load(Ordering::Relaxed),
            provider_errors: self.0.provider_errors.load(Ordering::Relaxed),
            decode_errors: self.0.decode_errors.load(Ordering::Relaxed),
            last_provider_error_code: match self.0.last_provider_error_code.load(Ordering::Relaxed)
            {
                0 => None,
                code => Some(code as u32),
            },
        }
    }
}

struct CallbackContext {
    sender: SyncSender<EVT_HANDLE>,
    metrics: AuthMetrics,
}

pub struct WindowsAuthSource {
    subscription: EVT_HANDLE,
    _context: Box<CallbackContext>,
    receiver: Receiver<EVT_HANDLE>,
    metrics: AuthMetrics,
}

impl WindowsAuthSource {
    pub fn start(queue_capacity: usize) -> Result<Self, String> {
        if queue_capacity == 0 {
            return Err("authentication event queue capacity must be positive".to_owned());
        }
        let channel = wide_string(SECURITY_CHANNEL);
        let query = wide_string(AUTH_QUERY);
        let (sender, receiver) = mpsc::sync_channel(queue_capacity);
        let metrics = AuthMetrics::default();
        let context = Box::new(CallbackContext {
            sender,
            metrics: metrics.clone(),
        });
        let subscription = unsafe {
            EvtSubscribe(
                0,
                ptr::null_mut(),
                channel.as_ptr(),
                query.as_ptr(),
                0,
                (&*context as *const CallbackContext).cast::<c_void>(),
                Some(subscription_callback),
                EvtSubscribeToFutureEvents,
            )
        };
        if subscription == 0 {
            return Err(win32_error("EvtSubscribe(Security)", unsafe {
                GetLastError()
            }));
        }

        Ok(Self {
            subscription,
            _context: context,
            receiver,
            metrics,
        })
    }

    pub fn metrics(&self) -> AuthMetrics {
        self.metrics.clone()
    }

    pub fn try_recv(&self) -> Result<Option<AuthEvent>, String> {
        let handle = match self.receiver.try_recv() {
            Ok(handle) => handle,
            Err(TryRecvError::Empty) => return Ok(None),
            Err(TryRecvError::Disconnected) => {
                return Err("Security event subscription queue disconnected".to_owned());
            }
        };

        let parsed = render_auth_event(handle);
        let close_status = unsafe { EvtClose(handle) };
        if close_status == 0 {
            return Err(win32_error("EvtClose(Security event)", unsafe {
                GetLastError()
            }));
        }
        match parsed {
            Ok(Some(event)) => Ok(Some(event)),
            Ok(None) => Ok(None),
            Err(error) => {
                self.metrics.0.decode_errors.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }
}

impl Drop for WindowsAuthSource {
    fn drop(&mut self) {
        if unsafe { EvtClose(self.subscription) } == 0 {
            crate::aegis_log!(
                "failed to close Security event subscription: {}",
                win32_error("EvtClose(subscription)", unsafe { GetLastError() })
            );
        }
        while let Ok(handle) = self.receiver.try_recv() {
            if unsafe { EvtClose(handle) } == 0 {
                crate::aegis_log!(
                    "failed to close queued Security event: {}",
                    win32_error("EvtClose(queued event)", unsafe { GetLastError() })
                );
            }
        }
    }
}

unsafe extern "system" fn subscription_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    if user_context.is_null() {
        if action == EvtSubscribeActionDeliver && event != 0 {
            unsafe { EvtClose(event) };
        }
        return 0;
    }
    let context = unsafe { &*user_context.cast::<CallbackContext>() };
    if action != EvtSubscribeActionDeliver {
        context
            .metrics
            .0
            .provider_errors
            .fetch_add(1, Ordering::Relaxed);
        context
            .metrics
            .0
            .last_provider_error_code
            .store(event as u32 as u64, Ordering::Relaxed);
        return 0;
    }

    match context.sender.try_send(event) {
        Ok(()) => 0,
        Err(TrySendError::Full(event)) => {
            context
                .metrics
                .0
                .queue_drops
                .fetch_add(1, Ordering::Relaxed);
            unsafe { EvtClose(event) };
            0
        }
        Err(TrySendError::Disconnected(event)) => {
            unsafe { EvtClose(event) };
            0
        }
    }
}

fn render_auth_event(handle: EVT_HANDLE) -> Result<Option<AuthEvent>, String> {
    let mut buffer_used = 0_u32;
    let mut property_count = 0_u32;
    let first_status = unsafe {
        EvtRender(
            0,
            handle,
            EvtRenderEventXml,
            0,
            ptr::null_mut(),
            &mut buffer_used,
            &mut property_count,
        )
    };
    if first_status != 0 {
        return Err("EvtRender unexpectedly succeeded without an output buffer".into());
    }
    let error = unsafe { GetLastError() };
    if error != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32_error("EvtRender(size)", error));
    }
    if buffer_used == 0 || buffer_used > MAX_RENDERED_EVENT_BYTES {
        return Err(format!(
            "rendered Security event size {buffer_used} is outside the permitted bound"
        ));
    }
    if !(buffer_used as usize).is_multiple_of(std::mem::size_of::<u16>()) {
        return Err("EvtRender returned an invalid UTF-16 buffer length".into());
    }

    let mut buffer = vec![0_u16; buffer_used as usize / std::mem::size_of::<u16>()];
    let buffer_size = u32::try_from(buffer.len() * std::mem::size_of::<u16>())
        .map_err(|_| "EvtRender buffer size overflow".to_owned())?;
    let render_status = unsafe {
        EvtRender(
            0,
            handle,
            EvtRenderEventXml,
            buffer_size,
            buffer.as_mut_ptr().cast::<c_void>(),
            &mut buffer_used,
            &mut property_count,
        )
    };
    if render_status == 0 {
        return Err(win32_error("EvtRender(XML)", unsafe { GetLastError() }));
    }
    if buffer_used > buffer_size
        || !(buffer_used as usize).is_multiple_of(std::mem::size_of::<u16>())
    {
        return Err("EvtRender returned an invalid UTF-16 buffer length".into());
    }

    let utf16 = buffer[..buffer_used as usize / std::mem::size_of::<u16>()]
        .iter()
        .copied()
        .take_while(|character| *character != 0)
        .collect::<Vec<_>>();
    let xml = String::from_utf16(&utf16)
        .map_err(|_| "Security event XML contains invalid UTF-16".to_owned())?;
    parse_auth_event(&xml)
}

fn wide_string(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn win32_error(operation: &str, code: u32) -> String {
    format!(
        "{operation} failed (Windows error {code}): {}",
        std::io::Error::from_raw_os_error(code as i32)
    )
}
