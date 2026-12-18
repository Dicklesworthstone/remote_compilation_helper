//! Output context and mode detection for CLI applications.
//!
//! Provides automatic detection of output capabilities and preferences,
//! including color support, TTY detection, unicode compatibility, and
//! adaptive colors for light/dark terminal backgrounds.

use super::adaptive::{
    AdaptiveColor, Background, ColorLevel, detect_background, detect_color_level,
    detect_hyperlink_support,
};
use super::theme::Theme;
use super::writer::OutputWriter;
use colored::Color;
use serde::Serialize;
use std::env;

/// Encoding fails before stdout is touched; delivery can leave a partial document.
/// Keep these distinct so callers never retry stdout after a failed delivery.
#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    #[error("structured output could not be delivered")]
    Delivery(#[source] std::io::Error),
}

/// Output mode determining how content is formatted and displayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    /// Colored output with unicode symbols and progress indicators.
    #[default]
    Human,
    /// Plain text without colors or animations, ASCII fallback.
    Plain,
    /// Machine-readable JSON output to stdout.
    Json,
    /// Minimal output - errors only.
    Quiet,
}

/// Machine output format for JSON-mode responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// JSON output (pretty-printed).
    #[default]
    Json,
    /// Token-Optimized Object Notation (TOON).
    Toon,
}

impl OutputFormat {
    /// Parse from CLI or environment values.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "json" => Some(Self::Json),
            "toon" => Some(Self::Toon),
            _ => None,
        }
    }
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Toon => write!(f, "toon"),
        }
    }
}

/// Verbosity level (orthogonal to output mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verbosity {
    /// Only show errors.
    Quiet,
    /// Standard output level.
    #[default]
    Normal,
    /// Additional debug information.
    Verbose,
}

/// Terminal capabilities detected at runtime.
#[derive(Debug, Clone, Copy)]
pub struct TerminalCaps {
    /// Terminal width in columns.
    pub width: u16,
    /// Terminal height in rows.
    pub height: u16,
    /// Whether colors are supported.
    pub supports_color: bool,
    /// Whether unicode is supported.
    pub supports_unicode: bool,
    /// Level of color support (16, 256, or true color).
    pub color_level: ColorLevel,
    /// Whether the terminal supports hyperlinks (OSC 8).
    pub supports_hyperlinks: bool,
    /// Terminal background (light or dark).
    pub background: Background,
}

impl Default for TerminalCaps {
    fn default() -> Self {
        Self {
            width: 80,
            height: 24,
            supports_color: false,
            supports_unicode: false,
            color_level: ColorLevel::default(),
            supports_hyperlinks: false,
            background: Background::default(),
        }
    }
}

impl TerminalCaps {
    /// Detect terminal capabilities from the environment.
    pub fn detect() -> Self {
        let (width, height) = terminal_size::terminal_size()
            .map(|(w, h)| (w.0, h.0))
            .unwrap_or((80, 24));

        let supports_color = Self::detect_color_support();
        let supports_unicode = Self::detect_unicode_support();
        let color_level = detect_color_level();
        let supports_hyperlinks = detect_hyperlink_support();
        let background = detect_background();

        Self {
            width,
            height,
            supports_color,
            supports_unicode,
            color_level,
            supports_hyperlinks,
            background,
        }
    }

    /// Check if the terminal supports colors.
    fn detect_color_support() -> bool {
        ColorChoice::Auto.enabled_for(is_terminal::is_terminal(std::io::stdout()))
    }

    /// Check if the terminal supports unicode.
    fn detect_unicode_support() -> bool {
        // Check LANG or LC_ALL for UTF-8
        for var in &["LC_ALL", "LC_CTYPE", "LANG"] {
            if let Ok(val) = env::var(var) {
                let val_lower = val.to_lowercase();
                if val_lower.contains("utf-8") || val_lower.contains("utf8") {
                    return true;
                }
            }
        }

        // Check for Windows Terminal (supports unicode)
        if env::var("WT_SESSION").is_ok() {
            return true;
        }

        // Default to ASCII on plain Windows cmd.exe
        #[cfg(windows)]
        {
            // Windows Terminal sets WT_SESSION, ConEmu sets ConEmuANSI
            if env::var("ConEmuANSI").is_ok() {
                return true;
            }
            return false;
        }

        #[cfg(not(windows))]
        {
            // Unix-like systems generally support unicode
            true
        }
    }
}

/// Configuration for creating an OutputContext.
#[derive(Debug, Clone, Default)]
pub struct OutputConfig {
    /// Force a specific output mode (overrides auto-detection).
    pub force_mode: Option<OutputMode>,
    /// Color preference from CLI flag.
    pub color: ColorChoice,
    /// Machine output format (json or toon).
    pub format: OutputFormat,
    /// JSON output requested.
    pub json: bool,
    /// Verbose flag.
    pub verbose: bool,
    /// Quiet flag.
    pub quiet: bool,
}

/// Color preference from CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorChoice {
    /// Auto-detect based on terminal.
    #[default]
    Auto,
    /// Always use colors.
    Always,
    /// Never use colors.
    Never,
}

impl ColorChoice {
    /// Resolve against the destination of this particular stream. The CLI
    /// writes tracing to stderr even when stdout carries a machine response.
    pub(crate) fn enabled_for(self, is_terminal: bool) -> bool {
        self.resolve(is_terminal, |key| env::var_os(key))
    }

    fn resolve(self, is_terminal: bool, get: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
        match self {
            Self::Always => return true,
            Self::Never => return false,
            Self::Auto => {}
        }
        if get("NO_COLOR").is_some() {
            return false;
        }
        let force = get("FORCE_COLOR");
        if let Some(forced) = parse_force_color(force.as_deref().and_then(std::ffi::OsStr::to_str))
        {
            return forced;
        }
        if get("TERM").as_deref() == Some(std::ffi::OsStr::new("dumb")) {
            return false;
        }
        get("CLICOLOR_FORCE").is_some() || is_terminal
    }

    /// Parse from CLI string argument.
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "always" | "yes" | "true" => Self::Always,
            "never" | "no" | "false" => Self::Never,
            _ => Self::Auto,
        }
    }
}

/// Central output context that manages all output operations.
#[derive(Debug)]
pub struct OutputContext {
    /// Current output mode.
    mode: OutputMode,
    /// Verbosity level.
    verbosity: Verbosity,
    /// Terminal capabilities.
    caps: TerminalCaps,
    /// Styling configuration.
    theme: Theme,
    /// Machine output format (json or toon).
    format: OutputFormat,
    /// Thread-safe stdout writer.
    stdout: OutputWriter,
    /// Thread-safe stderr writer.
    stderr: OutputWriter,
    /// Once a partial document escapes, no later write can repair it.
    delivery_failure: std::sync::OnceLock<std::io::ErrorKind>,
}

impl OutputContext {
    /// Create a new output context with the given configuration.
    pub fn new(config: OutputConfig) -> Self {
        let stdout = OutputWriter::stdout();
        let stderr = OutputWriter::stderr();
        Self::with_writers(config, stdout, stderr)
    }

    /// Create an output context with custom writers (for testing).
    pub fn with_writers(config: OutputConfig, stdout: OutputWriter, stderr: OutputWriter) -> Self {
        let caps = TerminalCaps::detect();
        let mode = Self::detect_mode(&config, &stdout, &caps);
        let verbosity = Self::detect_verbosity(&config);
        let format = config.format;

        // Determine color and unicode support
        let colors_enabled = match config.color {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => mode == OutputMode::Human && caps.supports_color,
        };
        let supports_unicode = caps.supports_unicode;
        let supports_hyperlinks = mode == OutputMode::Human && caps.supports_hyperlinks;

        // The `colored` crate decides on its own from stdout's TTY state and
        // CLICOLOR*, so an explicit FORCE_COLOR must be handed to it or styled
        // stderr stays plain whenever stdout is piped. Only an explicit request
        // sets the process-global override.
        if config.color == ColorChoice::Auto
            && env::var("NO_COLOR").is_err()
            && force_color_env().is_some()
        {
            colored::control::set_override(colors_enabled);
        }

        let theme = Theme::new(colors_enabled, supports_unicode, supports_hyperlinks);

        Self {
            mode,
            verbosity,
            caps,
            theme,
            format,
            stdout,
            stderr,
            delivery_failure: std::sync::OnceLock::new(),
        }
    }

    /// Detect output mode based on configuration and environment.
    ///
    /// Priority order:
    /// 1. `--json` flag → Json mode
    /// 2. `--quiet` / `-q` flag → Quiet mode
    /// 3. `--no-color` / `--color=never` flag → Plain mode
    /// 4. `--color=always` flag → Human mode (force colors)
    /// 5. `NO_COLOR` env var → Plain mode
    /// 6. `CLICOLOR_FORCE` env var → Human mode
    /// 7. `TERM=dumb` → Plain mode
    /// 8. stdout not TTY → Plain mode for stdout
    /// 9. Otherwise → Human mode
    fn detect_mode(
        config: &OutputConfig,
        stdout: &OutputWriter,
        caps: &TerminalCaps,
    ) -> OutputMode {
        // 1. Force mode if specified
        if let Some(mode) = config.force_mode {
            return mode;
        }

        // 2. --json flag
        if config.json {
            return OutputMode::Json;
        }

        // 3. --quiet flag
        if config.quiet {
            return OutputMode::Quiet;
        }

        // 4. --color=never
        if config.color == ColorChoice::Never {
            return OutputMode::Plain;
        }

        // 5. --color=always
        if config.color == ColorChoice::Always {
            return OutputMode::Human;
        }

        // 6. NO_COLOR env var
        if env::var("NO_COLOR").is_ok() {
            return OutputMode::Plain;
        }

        // 6b. FORCE_COLOR (documented contract: `FORCE_COLOR=1` enables colors
        // without a TTY, `FORCE_COLOR=0` disables them). It outranks TERM=dumb
        // and TTY detection; only NO_COLOR beats it.
        if let Some(forced) = force_color_env() {
            return if forced {
                OutputMode::Human
            } else {
                OutputMode::Plain
            };
        }

        // 7. CLICOLOR_FORCE env var
        if env::var("CLICOLOR_FORCE").is_ok() {
            return OutputMode::Human;
        }

        // 8. TERM=dumb
        if env::var("TERM").is_ok_and(|t| t == "dumb") {
            return OutputMode::Plain;
        }

        // 9. Check if stdout is a TTY
        if !stdout.is_tty() {
            return OutputMode::Plain;
        }

        // 10. Check terminal color support
        if !caps.supports_color {
            return OutputMode::Plain;
        }

        // Default to human mode
        OutputMode::Human
    }

    /// Detect verbosity level from configuration.
    fn detect_verbosity(config: &OutputConfig) -> Verbosity {
        if config.quiet {
            Verbosity::Quiet
        } else if config.verbose {
            Verbosity::Verbose
        } else {
            Verbosity::Normal
        }
    }

    /// Get the current output mode.
    pub fn mode(&self) -> OutputMode {
        self.mode
    }

    /// Get the active machine output format.
    pub fn format(&self) -> OutputFormat {
        self.format
    }

    /// Get the current verbosity level.
    pub fn verbosity(&self) -> Verbosity {
        self.verbosity
    }

    /// Check if stdout is a TTY.
    pub fn is_tty(&self) -> bool {
        self.stdout.is_tty()
    }

    /// Check if JSON output mode is active.
    pub fn is_json(&self) -> bool {
        self.mode == OutputMode::Json
    }

    /// Check if TOON output is active.
    pub fn is_toon(&self) -> bool {
        self.is_json() && self.format == OutputFormat::Toon
    }

    /// Check if quiet mode is active.
    pub fn is_quiet(&self) -> bool {
        self.mode == OutputMode::Quiet || self.verbosity == Verbosity::Quiet
    }

    /// Check if verbose mode is active.
    pub fn is_verbose(&self) -> bool {
        self.verbosity == Verbosity::Verbose
    }

    /// Get terminal width.
    pub fn terminal_width(&self) -> u16 {
        self.caps.width
    }

    /// Get the style configuration.
    pub fn theme(&self) -> &Theme {
        &self.theme
    }

    /// Get the style configuration (alias for theme()).
    ///
    /// This is an alias for `theme()` for API compatibility.
    pub fn style(&self) -> &Theme {
        &self.theme
    }

    // --- Adaptive color support ---

    /// Check if the terminal has a light background.
    pub fn is_light_background(&self) -> bool {
        self.caps.background == Background::Light
    }

    /// Check if the terminal has a dark background.
    pub fn is_dark_background(&self) -> bool {
        self.caps.background == Background::Dark
    }

    /// Get the terminal's background type.
    pub fn background(&self) -> Background {
        self.caps.background
    }

    /// Get the terminal's color level.
    ///
    /// If plain mode is active, returns `ColorLevel::None` regardless of
    /// actual terminal capabilities.
    pub fn color_level(&self) -> ColorLevel {
        if self.mode == OutputMode::Plain {
            ColorLevel::None
        } else {
            self.caps.color_level
        }
    }

    /// Check if the terminal supports hyperlinks (OSC 8).
    pub fn supports_hyperlinks(&self) -> bool {
        self.mode == OutputMode::Human && self.caps.supports_hyperlinks
    }

    /// Resolve an adaptive color for the current terminal background.
    pub fn resolve_color(&self, adaptive: &AdaptiveColor) -> Color {
        adaptive.resolve(self.caps.background)
    }

    // --- Status messages (to stderr in Human/Plain, suppressed in Quiet) ---

    /// Print a success message to stderr.
    pub fn success(&self, msg: &str) {
        if self.is_quiet() || self.is_json() {
            return;
        }
        self.stderr.write_line(&self.theme.format_success(msg));
    }

    /// Print an error message to stderr.
    pub fn error(&self, msg: &str) {
        // Errors always show (except in JSON mode)
        if self.is_json() {
            return;
        }
        self.stderr.write_line(&self.theme.format_error(msg));
    }

    /// Print a warning message to stderr.
    pub fn warning(&self, msg: &str) {
        if self.is_quiet() || self.is_json() {
            return;
        }
        self.stderr.write_line(&self.theme.format_warning(msg));
    }

    /// Print an info message to stderr.
    pub fn info(&self, msg: &str) {
        if self.is_quiet() || self.is_json() {
            return;
        }
        self.stderr.write_line(&self.theme.format_info(msg));
    }

    /// Print a debug message to stderr (only in verbose mode).
    pub fn debug(&self, msg: &str) {
        if !self.is_verbose() || self.is_json() {
            return;
        }
        self.stderr
            .write_line(&format!("[DEBUG] {}", self.theme.muted(msg)));
    }

    // --- Structured output (to stdout) ---

    /// Print raw text to stdout.
    pub fn print(&self, msg: &str) {
        if self.is_json() {
            return;
        }
        self.stdout.write_line(msg);
    }

    /// Print a section header.
    pub fn header(&self, title: &str) {
        if self.is_json() {
            return;
        }
        self.stdout.write_line(&self.theme.format_header(title));
    }

    /// Print a key-value pair with alignment.
    pub fn key_value(&self, key: &str, value: &str) {
        if self.is_json() {
            return;
        }
        self.stdout
            .write_line(&self.theme.format_key_value(key, value, 16));
    }

    /// Print a key-value pair with custom key width.
    pub fn key_value_width(&self, key: &str, value: &str, width: usize) {
        if self.is_json() {
            return;
        }
        self.stdout
            .write_line(&self.theme.format_key_value(key, value, width));
    }

    /// Print a simple table.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        if self.is_json() {
            return;
        }

        // Calculate column widths
        let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate() {
                if i < widths.len() {
                    widths[i] = widths[i].max(cell.len());
                }
            }
        }

        // Print header
        let header_line: Vec<String> = headers
            .iter()
            .zip(widths.iter())
            .map(|(h, w)| format!("{:width$}", h, width = *w))
            .collect();
        self.stdout
            .write_line(&self.theme.highlight(&header_line.join("  ")).to_string());

        // Print separator
        let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
        self.stdout.write_line(&sep.join("  "));

        // Print rows
        for row in rows {
            let row_line: Vec<String> = row
                .iter()
                .zip(widths.iter())
                .map(|(cell, w)| format!("{:width$}", cell, width = *w))
                .collect();
            self.stdout.write_line(&row_line.join("  "));
        }
    }

    // --- JSON output ---

    /// Output machine format (JSON or TOON) in JSON mode.
    pub fn json<T: Serialize>(&self, value: &T) -> Result<(), OutputError> {
        if !self.is_json() {
            return Ok(());
        }
        let output = self.encode_machine(value, true)?;
        self.write_document(&output)
    }

    /// Output JSON regardless of current mode.
    pub fn json_force<T: Serialize>(&self, value: &T) -> Result<(), OutputError> {
        let json = serde_json::to_string_pretty(value)?;
        self.write_document(&json)
    }

    /// Output compact machine format (JSON or TOON) in JSON mode.
    pub fn json_compact<T: Serialize>(&self, value: &T) -> Result<(), OutputError> {
        if !self.is_json() {
            return Ok(());
        }
        let output = self.encode_machine(value, false)?;
        self.write_document(&output)
    }

    pub(crate) fn delivery_failure(&self) -> Option<OutputError> {
        self.delivery_failure
            .get()
            .map(|kind| OutputError::Delivery((*kind).into()))
    }

    pub(crate) fn write_document(&self, output: &str) -> Result<(), OutputError> {
        if let Some(error) = self.delivery_failure() {
            return Err(error);
        }
        self.stdout.write_line_checked(output).map_err(|error| {
            let _ = self.delivery_failure.set(error.kind());
            OutputError::Delivery(error)
        })
    }

    fn encode_machine<T: Serialize>(&self, value: &T, pretty: bool) -> serde_json::Result<String> {
        match self.format {
            OutputFormat::Json => {
                if pretty {
                    serde_json::to_string_pretty(value)
                } else {
                    serde_json::to_string(value)
                }
            }
            OutputFormat::Toon => {
                let mut json_value = serde_json::to_value(value)?;
                if json_value
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| name == "jobs" || name.starts_with("jobs "))
                    && let Some(data) = json_value.get_mut("data")
                {
                    preserve_toon_job_ids(data);
                }
                Ok(toon_rust::encode(json_value, None))
            }
        }
    }

    /// Flush all output streams.
    pub fn flush(&self) {
        self.stdout.flush();
        self.stderr.flush();
    }
}

// tru converts numbers to f64. Above the safe integer range even a value
// representable in binary may print with a different final decimal digit.
// Change only the TOON presentation tree, including retained leases and
// recovery recipes. The daemon's completed cancellation reply uses record.id.
fn preserve_toon_job_ids(data: &mut serde_json::Value) {
    use serde_json::Value;
    fn preserve(value: &mut Value) {
        if let Some(id) = value.as_u64().filter(|id| *id >= 1_u64 << 53) {
            *value = Value::String(id.to_string());
        }
    }

    match data {
        Value::Array(rows) => rows.iter_mut().for_each(preserve_toon_job_ids),
        Value::Object(fields) => {
            for (key, value) in fields {
                if matches!(key.as_str(), "remote_build_id" | "build_id") {
                    preserve(value);
                } else {
                    if key == "record"
                        && let Some(id) = value.get_mut("id")
                    {
                        preserve(id);
                    }
                    preserve_toon_job_ids(value);
                }
            }
        }
        _ => {}
    }
}

/// Create a default output context for typical CLI usage.
pub fn default_context() -> OutputContext {
    OutputContext::new(OutputConfig::default())
}

/// `FORCE_COLOR` as an explicit color request: `Some(false)` for `0`,
/// `Some(true)` for any other value (including empty), `None` when unset.
fn force_color_env() -> Option<bool> {
    parse_force_color(env::var("FORCE_COLOR").ok().as_deref())
}

fn parse_force_color(value: Option<&str>) -> Option<bool> {
    value.map(rch_common::ui::context::force_color_enables)
}

#[cfg(test)]
mod force_color_tests {
    use super::{ColorChoice, parse_force_color};

    #[test]
    fn stream_color_respects_flags_environment_and_destination() {
        let enabled = |choice: ColorChoice, tty, vars: &[(&str, &str)]| {
            choice.resolve(tty, |key| {
                vars.iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| (*v).into())
            })
        };
        use ColorChoice::{Always, Auto, Never};
        assert!(enabled(Auto, true, &[]));
        assert!(!enabled(Auto, false, &[]));
        assert!(!enabled(
            Auto,
            true,
            &[("NO_COLOR", ""), ("FORCE_COLOR", "1")]
        ));
        assert!(!enabled(Auto, true, &[("FORCE_COLOR", "0")]));
        assert!(!enabled(Auto, true, &[("FORCE_COLOR", "false")]));
        assert!(!enabled(Auto, true, &[("TERM", "dumb")]));
        assert!(enabled(
            Auto,
            false,
            &[("FORCE_COLOR", "1"), ("TERM", "dumb")]
        ));
        assert!(enabled(Auto, false, &[("CLICOLOR_FORCE", "1")]));
        assert!(enabled(Always, false, &[("NO_COLOR", "1")]));
        assert!(!enabled(Never, true, &[("FORCE_COLOR", "1")]));
    }

    #[test]
    fn force_color_values_follow_the_documented_contract() {
        assert_eq!(parse_force_color(None), None);
        assert_eq!(parse_force_color(Some("0")), Some(false));
        assert_eq!(parse_force_color(Some(" 0 ")), Some(false));
        assert_eq!(parse_force_color(Some("1")), Some(true));
        assert_eq!(parse_force_color(Some("")), Some(true));
        assert_eq!(parse_force_color(Some("3")), Some(true));
        assert_eq!(parse_force_color(Some("false")), Some(false));
        assert_eq!(parse_force_color(Some("FALSE")), Some(false));
        assert_eq!(parse_force_color(Some("true")), Some(true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::writer::SharedOutputBuffer;
    use serde_json::Value;
    use tracing::info;

    fn log_test_start(name: &str) {
        info!("TEST START: {}", name);
    }

    fn make_test_context(
        config: OutputConfig,
    ) -> (OutputContext, SharedOutputBuffer, SharedOutputBuffer) {
        let stdout_buf = SharedOutputBuffer::new();
        let stderr_buf = SharedOutputBuffer::new();
        let stdout = stdout_buf.as_writer(true);
        let stderr = stderr_buf.as_writer(true);
        let ctx = OutputContext::with_writers(config, stdout, stderr);
        (ctx, stdout_buf, stderr_buf)
    }

    #[test]
    fn structured_output_formats_and_encoding_errors_preserve_real_files() {
        use std::collections::BTreeMap;
        use std::io::Write as _;

        let retained = tempfile::tempdir().unwrap().keep();
        let payload = serde_json::json!({"status": "observed", "count": 7});
        // Non-string map keys are a real serde encoding error, before any write.
        let invalid = BTreeMap::from([(vec![1_u8, 2], "unsupported key")]);
        for (index, (format, compact, forced)) in [
            (OutputFormat::Json, false, false),
            (OutputFormat::Json, true, false),
            (OutputFormat::Toon, false, false),
            (OutputFormat::Toon, true, false),
            (OutputFormat::Json, false, true),
            (OutputFormat::Toon, false, true),
        ]
        .into_iter()
        .enumerate()
        {
            let path = retained.join(format!("output-{index}"));
            let mut file = std::fs::File::create_new(&path).unwrap();
            file.write_all(b"retained prefix\n").unwrap();
            file.flush().unwrap();
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    force_mode: Some(if forced {
                        OutputMode::Plain
                    } else {
                        OutputMode::Json
                    }),
                    color: ColorChoice::Never,
                    format,
                    ..Default::default()
                },
                OutputWriter::new(file, false),
                OutputWriter::stderr(),
            );
            let failure = if forced {
                ctx.json_force(&invalid)
            } else if compact {
                ctx.json_compact(&invalid)
            } else {
                ctx.json(&invalid)
            }
            .unwrap_err();
            assert!(matches!(failure, OutputError::Encoding(_)));
            assert_eq!(std::fs::read(&path).unwrap(), b"retained prefix\n");

            if forced {
                ctx.json_force(&payload)
            } else if compact {
                ctx.json_compact(&payload)
            } else {
                ctx.json(&payload)
            }
            .unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert!(bytes.starts_with(b"retained prefix\n") && bytes.ends_with(b"\n"));
            let encoded = &bytes[b"retained prefix\n".len()..];
            let actual = if format == OutputFormat::Toon && !forced {
                serde_json::from_str::<Value>(
                    &toon_rust::toon_to_json(std::str::from_utf8(encoded).unwrap()).unwrap(),
                )
                .unwrap()
            } else {
                serde_json::from_slice::<Value>(encoded).unwrap()
            };
            // TOON decodes every number as f64 (`7` comes back as `7.0`).
            assert!(
                json_values_loose_eq(&actual, &payload),
                "{format:?} compact={compact} forced={forced}: {actual}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn structured_output_classifies_real_closed_socket_writes_and_flushes() {
        use std::os::unix::net::UnixStream;

        for format in [OutputFormat::Json, OutputFormat::Toon] {
            for operation in ["pretty", "compact", "forced"] {
                for buffered in [false, true] {
                    let (socket, peer) = UnixStream::pair().unwrap();
                    socket
                        .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    // EPIPE even if a sibling test's fork still holds `peer`.
                    socket.shutdown(std::net::Shutdown::Write).unwrap();
                    drop(peer);
                    let stdout = if buffered {
                        OutputWriter::new(std::io::BufWriter::with_capacity(8192, socket), false)
                    } else {
                        OutputWriter::new(socket, false)
                    };
                    let ctx = OutputContext::with_writers(
                        OutputConfig {
                            force_mode: Some(if operation == "forced" {
                                OutputMode::Plain
                            } else {
                                OutputMode::Json
                            }),
                            color: ColorChoice::Never,
                            format,
                            ..Default::default()
                        },
                        stdout,
                        OutputWriter::stderr(),
                    );
                    let payload = serde_json::json!({"status": "observed"});
                    let error = match operation {
                        "pretty" => ctx.json(&payload),
                        "compact" => ctx.json_compact(&payload),
                        "forced" => ctx.json_force(&payload),
                        _ => unreachable!(),
                    }
                    .unwrap_err();
                    let OutputError::Delivery(cause) = error else {
                        panic!("closed socket must be a delivery failure");
                    };
                    assert_eq!(cause.kind(), std::io::ErrorKind::BrokenPipe);
                }
            }
        }
    }

    #[test]
    fn structured_output_rejects_a_partial_document() {
        for format in [OutputFormat::Json, OutputFormat::Toon] {
            // A fixed-capacity cursor accepts the first seven bytes of the
            // document and then returns a short write of zero bytes.
            let stdout = std::io::Cursor::new([0_u8; 7]);
            let ctx = OutputContext::with_writers(
                OutputConfig {
                    json: true,
                    format,
                    ..Default::default()
                },
                OutputWriter::new(stdout, false),
                OutputWriter::stderr(),
            );
            let error = ctx.json(&serde_json::json!({"status": "ok"})).unwrap_err();
            for failure in [
                error,
                ctx.delivery_failure().unwrap(),
                ctx.json_compact(&true).unwrap_err(),
            ] {
                assert!(
                    matches!(&failure, OutputError::Delivery(e) if e.kind() == std::io::ErrorKind::WriteZero),
                    "{failure:?}"
                );
            }
        }
    }

    fn json_values_loose_eq(left: &Value, right: &Value) -> bool {
        match (left, right) {
            (Value::Number(left_num), Value::Number(right_num)) => {
                match (left_num.as_f64(), right_num.as_f64()) {
                    (Some(left_val), Some(right_val)) => {
                        (left_val - right_val).abs() <= f64::EPSILON
                    }
                    _ => false,
                }
            }
            (Value::Array(left_arr), Value::Array(right_arr)) => {
                left_arr.len() == right_arr.len()
                    && left_arr
                        .iter()
                        .zip(right_arr.iter())
                        .all(|(left_item, right_item)| json_values_loose_eq(left_item, right_item))
            }
            (Value::Object(left_obj), Value::Object(right_obj)) => {
                left_obj.len() == right_obj.len()
                    && left_obj.iter().all(|(key, left_val)| {
                        right_obj
                            .get(key)
                            .map(|right_val| json_values_loose_eq(left_val, right_val))
                            .unwrap_or(false)
                    })
            }
            _ => left == right,
        }
    }

    #[test]
    fn test_output_mode_default() {
        log_test_start("test_output_mode_default");
        let mode = OutputMode::default();
        assert_eq!(mode, OutputMode::Human);
    }

    #[test]
    fn test_verbosity_default() {
        log_test_start("test_verbosity_default");
        let v = Verbosity::default();
        assert_eq!(v, Verbosity::Normal);
    }

    #[test]
    fn test_color_choice_parse() {
        log_test_start("test_color_choice_parse");
        assert_eq!(ColorChoice::parse("always"), ColorChoice::Always);
        assert_eq!(ColorChoice::parse("never"), ColorChoice::Never);
        assert_eq!(ColorChoice::parse("auto"), ColorChoice::Auto);
        assert_eq!(ColorChoice::parse("invalid"), ColorChoice::Auto);
    }

    #[test]
    fn test_output_format_default() {
        log_test_start("test_output_format_default");
        let config = OutputConfig::default();
        assert_eq!(config.format, OutputFormat::Json);
    }

    #[test]
    fn test_json_mode_json_output() {
        log_test_start("test_json_mode_json_output");
        let config = OutputConfig {
            json: true,
            ..Default::default()
        };
        let (ctx, stdout_buf, _) = make_test_context(config);

        assert!(ctx.is_json());

        #[derive(Serialize)]
        struct TestData {
            value: i32,
        }
        ctx.json(&TestData { value: 42 }).unwrap();

        let output = stdout_buf.to_string_lossy();
        assert!(output.contains("42"));
        assert!(output.contains("value"));
    }

    #[test]
    fn test_machine_mode_toon_output() {
        log_test_start("test_machine_mode_toon_output");
        let config = OutputConfig {
            json: true,
            format: OutputFormat::Toon,
            ..Default::default()
        };
        let (ctx, stdout_buf, _) = make_test_context(config);

        #[derive(Serialize)]
        struct TestData {
            name: String,
            count: i32,
        }
        let value = TestData {
            name: "alpha".to_string(),
            count: 7,
        };
        ctx.json(&value).unwrap();

        let output = stdout_buf.to_string_lossy();
        let output_json = toon_rust::toon_to_json(&output).unwrap();
        let actual_json: serde_json::Value = serde_json::from_str(&output_json).unwrap();
        let expected = serde_json::to_value(&value).unwrap();
        assert!(
            json_values_loose_eq(&actual_json, &expected),
            "TOON output did not match expected JSON"
        );
    }

    #[test]
    fn toon_jobs_keep_large_identity_digits_through_nested_reports() {
        let (ctx, _, _) = make_test_context(OutputConfig {
            json: true,
            format: OutputFormat::Toon,
            ..Default::default()
        });
        let boundary = 1_u64 << 53;
        // A loose comparison alone would accept the wrong admission.
        assert!(json_values_loose_eq(
            &boundary.into(),
            &(boundary + 1).into()
        ));
        for id in [
            42,
            boundary - 1,
            boundary,
            boundary + 1,
            30_154_070_756_951_248,
            30_154_070_756_951_249,
            30_154_070_756_951_250,
            (1_u64 << 63) - 1,
        ] {
            let data = serde_json::json!({
                "jobs": [{"lease": {"identity": {"remote_build_id": id}}}],
                "retained_evidence": [{"lease": {"recovery": {"build_id": id}}}],
                "record": {"id": id},
                "admission": {"remote_build_id": id.to_string()},
                "duration_ms": id,
                "identity": {"local_wrapper_id": "unadmitted"},
            });
            let report = rch_common::ApiResponse::ok("jobs", &data);
            let text = ctx.encode_machine(&report, false).unwrap();
            let digits = id.to_string();
            let expected = if id >= boundary {
                format!("\"{digits}\"")
            } else {
                digits.clone()
            };
            assert!(text.contains(&format!("build_id: {expected}\n")), "{text}");
            let json = toon_rust::toon_to_json(&text).unwrap();
            let doc: Value = serde_json::from_str(&json).unwrap();
            let actual = &doc["data"];
            for value in [
                &actual["jobs"][0]["lease"]["identity"]["remote_build_id"],
                &actual["retained_evidence"][0]["lease"]["recovery"]["build_id"],
                &actual["record"]["id"],
            ] {
                if id >= boundary {
                    assert_eq!(value.as_str(), Some(digits.as_str()), "{text}");
                } else {
                    assert!(value.is_number());
                    assert_eq!(value.as_f64().unwrap().to_string(), digits);
                }
            }
            assert!(actual["duration_ms"].is_number());
            assert!(actual["identity"].get("remote_build_id").is_none());
            assert_eq!(actual["admission"]["remote_build_id"], digits);
            assert_eq!(data["jobs"][0]["lease"]["identity"]["remote_build_id"], id);
            let other = rch_common::ApiResponse::ok("status", &data);
            let text = ctx.encode_machine(&other, false).unwrap();
            let json = toon_rust::toon_to_json(&text).unwrap();
            let doc: Value = serde_json::from_str(&json).unwrap();
            assert!(doc["data"]["record"]["id"].is_number());
            assert!(doc["data"]["jobs"][0]["lease"]["identity"]["remote_build_id"].is_number());
        }
    }

    #[test]
    fn test_json_mode_suppresses_human_output() {
        log_test_start("test_json_mode_suppresses_human_output");
        let config = OutputConfig {
            json: true,
            ..Default::default()
        };
        let (ctx, stdout_buf, stderr_buf) = make_test_context(config);

        ctx.header("Test");
        ctx.print("Should not appear");
        ctx.success("Also should not appear");

        assert!(stdout_buf.to_string_lossy().is_empty());
        assert!(stderr_buf.to_string_lossy().is_empty());
    }

    #[test]
    fn test_verbose_and_json_both_work() {
        log_test_start("test_verbose_and_json_both_work");
        let config = OutputConfig {
            json: true,
            verbose: true,
            ..Default::default()
        };
        let (ctx, stdout_buf, stderr_buf) = make_test_context(config);

        assert!(ctx.is_json());
        assert!(ctx.is_verbose());

        #[derive(Serialize)]
        struct TestData {
            mode: &'static str,
        }

        ctx.debug("hidden debug detail");
        let json_result = ctx.json(&TestData {
            mode: "verbose-json",
        });
        assert!(json_result.is_ok());

        let output = stdout_buf.to_string_lossy();
        let parsed_result = serde_json::from_str::<serde_json::Value>(&output);
        assert!(
            parsed_result.is_ok(),
            "verbose JSON output should be valid JSON: {output}"
        );
        let parsed = parsed_result.unwrap_or(serde_json::Value::Null);
        assert_eq!(parsed["mode"], "verbose-json");
        assert!(stderr_buf.to_string_lossy().is_empty());
    }

    #[test]
    fn test_verbose_and_quiet_conflict_handling() {
        log_test_start("test_verbose_and_quiet_conflict_handling");
        let config = OutputConfig {
            verbose: true,
            quiet: true,
            ..Default::default()
        };
        let (ctx, _, stderr_buf) = make_test_context(config);

        assert!(ctx.is_quiet());
        assert!(!ctx.is_verbose());

        ctx.debug("hidden debug detail");
        ctx.info("hidden info detail");
        assert!(stderr_buf.to_string_lossy().is_empty());

        ctx.error("visible error detail");
        let output = stderr_buf.to_string_lossy();
        assert!(output.contains("visible error detail"));
    }

    #[test]
    fn test_quiet_mode_suppresses_info() {
        log_test_start("test_quiet_mode_suppresses_info");
        let config = OutputConfig {
            quiet: true,
            ..Default::default()
        };
        let (ctx, _, stderr_buf) = make_test_context(config);

        ctx.info("Should not appear");
        ctx.success("Also hidden");

        assert!(stderr_buf.to_string_lossy().is_empty());
    }

    #[test]
    fn test_error_always_shows() {
        log_test_start("test_error_always_shows");
        let config = OutputConfig {
            quiet: true,
            ..Default::default()
        };
        let (ctx, _, stderr_buf) = make_test_context(config);

        ctx.error("This should appear");

        let output = stderr_buf.to_string_lossy();
        assert!(output.contains("This should appear"));
    }

    #[test]
    fn test_verbose_debug_messages() {
        log_test_start("test_verbose_debug_messages");
        let config = OutputConfig {
            verbose: true,
            ..Default::default()
        };
        let (ctx, _, stderr_buf) = make_test_context(config);

        ctx.debug("Debug info");

        let output = stderr_buf.to_string_lossy();
        assert!(output.contains("Debug info"));
    }

    #[test]
    fn test_non_verbose_hides_debug() {
        log_test_start("test_non_verbose_hides_debug");
        let config = OutputConfig::default();
        let (ctx, _, stderr_buf) = make_test_context(config);

        ctx.debug("Should not appear");

        assert!(stderr_buf.to_string_lossy().is_empty());
    }

    #[test]
    fn test_table_output() {
        log_test_start("test_table_output");
        let config = OutputConfig::default();
        let (ctx, stdout_buf, _) = make_test_context(config);

        ctx.table(
            &["Name", "Status"],
            &[
                vec!["worker-1".to_string(), "healthy".to_string()],
                vec!["worker-2".to_string(), "degraded".to_string()],
            ],
        );

        let output = stdout_buf.to_string_lossy();
        assert!(output.contains("Name"));
        assert!(output.contains("Status"));
        assert!(output.contains("worker-1"));
        assert!(output.contains("healthy"));
    }

    #[test]
    fn test_terminal_caps_defaults() {
        log_test_start("test_terminal_caps_defaults");
        let caps = TerminalCaps::default();
        assert_eq!(caps.width, 80);
        assert_eq!(caps.height, 24);
        assert!(!caps.supports_color);
        assert!(!caps.supports_unicode);
        assert_eq!(caps.color_level, ColorLevel::Ansi16);
        assert!(!caps.supports_hyperlinks);
        assert_eq!(caps.background, Background::Dark);
    }

    #[test]
    fn test_context_background_methods() {
        log_test_start("test_context_background_methods");
        let config = OutputConfig::default();
        let (ctx, _, _) = make_test_context(config);

        // Default background is dark
        let bg = ctx.background();
        // Either light or dark is valid, just ensure the methods are consistent
        if bg == Background::Light {
            assert!(ctx.is_light_background());
            assert!(!ctx.is_dark_background());
        } else {
            assert!(!ctx.is_light_background());
            assert!(ctx.is_dark_background());
        }
    }

    #[test]
    fn test_context_color_level() {
        log_test_start("test_context_color_level");
        let config = OutputConfig::default();
        let (ctx, _, _) = make_test_context(config);

        // Color level should be a valid level
        let level = ctx.color_level();
        assert!(
            level == ColorLevel::None
                || level == ColorLevel::Ansi16
                || level == ColorLevel::Ansi256
                || level == ColorLevel::TrueColor
        );
    }

    #[test]
    fn test_context_color_level_plain_mode() {
        log_test_start("test_context_color_level_plain_mode");
        let config = OutputConfig {
            force_mode: Some(OutputMode::Plain),
            ..Default::default()
        };
        let (ctx, _, _) = make_test_context(config);

        // Plain mode should return None color level regardless of terminal
        assert_eq!(ctx.color_level(), ColorLevel::None);
    }

    #[test]
    fn test_context_resolve_color() {
        log_test_start("test_context_resolve_color");
        use crate::ui::adaptive::palette;

        let config = OutputConfig::default();
        let (ctx, _, _) = make_test_context(config);

        // Resolve should return a valid color
        let color = ctx.resolve_color(&palette::SUCCESS);
        // Just verify we get a color (the exact value depends on background)
        let _ = color;
    }

    #[test]
    fn test_context_supports_hyperlinks_human_mode() {
        log_test_start("test_context_supports_hyperlinks_human_mode");
        let config = OutputConfig {
            force_mode: Some(OutputMode::Human),
            ..Default::default()
        };
        let (ctx, _, _) = make_test_context(config);

        // Result depends on environment, just verify it doesn't panic
        let _ = ctx.supports_hyperlinks();
    }

    #[test]
    fn test_context_supports_hyperlinks_plain_mode() {
        log_test_start("test_context_supports_hyperlinks_plain_mode");
        let config = OutputConfig {
            force_mode: Some(OutputMode::Plain),
            ..Default::default()
        };
        let (ctx, _, _) = make_test_context(config);

        // Plain mode should never support hyperlinks
        assert!(!ctx.supports_hyperlinks());
    }
}
