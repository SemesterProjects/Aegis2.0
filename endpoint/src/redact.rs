use regex::Regex;
use std::sync::LazyLock;

static SENSITIVE_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:--?|/)(?:password|passwd|pwd|pass|p|token|api[-_]?key|secret|client[-_]?secret|private[-_]?key|credential|auth)(?:=|:|\s+))("[^"]*"|'[^']*'|\S+)"#,
    )
    .expect("the static redaction expression must compile")
});

pub fn redact_sensitive_arguments(command_line: &str) -> String {
    SENSITIVE_ARGUMENT
        .replace_all(command_line, "${1}[REDACTED]")
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::redact_sensitive_arguments;

    #[test]
    fn redacts_common_secret_argument_forms() {
        let cases = [
            (
                r#"tool.exe --password="secret value" --mode safe"#,
                r#"tool.exe --password=[REDACTED] --mode safe"#,
            ),
            (
                "tool.exe /password:secret /mode:safe",
                "tool.exe /password:[REDACTED] /mode:safe",
            ),
            ("tool.exe -p token-value", "tool.exe -p [REDACTED]"),
            ("tool.exe --api-key=abc123", "tool.exe --api-key=[REDACTED]"),
        ];

        for (input, expected) in cases {
            assert_eq!(redact_sensitive_arguments(input), expected);
        }
    }

    #[test]
    fn preserves_non_secret_arguments() {
        let input = r#"tool.exe --config "safe file.json" --mode=safe"#;
        assert_eq!(redact_sensitive_arguments(input), input);
    }
}
