use std::ptr;
use windows_sys::Win32::{
    Foundation::GetLastError,
    System::EventLog::{
        DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, RegisterEventSourceW, ReportEventW,
    },
};

pub(crate) fn report(message: &str) -> Result<(), String> {
    let source = "AegisShield"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let message = message
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let handle = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
    if handle.is_null() {
        return Err(last_error("RegisterEventSourceW"));
    }
    let strings = [message.as_ptr()];
    let report_status = unsafe {
        ReportEventW(
            handle,
            EVENTLOG_INFORMATION_TYPE,
            0,
            1000,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        )
    };
    let report_error = (report_status == 0).then(|| last_error("ReportEventW"));
    let close_status = unsafe { DeregisterEventSource(handle) };
    if let Some(error) = report_error {
        return Err(error);
    }
    if close_status == 0 {
        return Err(last_error("DeregisterEventSource"));
    }
    Ok(())
}

fn last_error(operation: &str) -> String {
    let code = unsafe { GetLastError() };
    format!(
        "{operation} failed (Windows error {code}): {}",
        std::io::Error::from_raw_os_error(code as i32)
    )
}
