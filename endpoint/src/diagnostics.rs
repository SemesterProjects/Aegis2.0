use std::{fmt::Display, io::Write};

pub fn report_diagnostic(message: impl Display) {
    let message = message.to_string();
    #[cfg(windows)]
    if crate::windows_event_log::report(&message).is_ok() {
        return;
    }
    let _ = writeln!(std::io::stderr().lock(), "{message}");
}

#[macro_export]
macro_rules! aegis_log {
    ($($argument:tt)*) => {
        $crate::diagnostics::report_diagnostic(format!($($argument)*))
    };
}
