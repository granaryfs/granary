// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! Writer for the Prometheus 0.0.4 text format.

use std::fmt;

/// A write exceeded the byte, line or series limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimit;

impl fmt::Display for OutputLimit {
    /// Writes the fixed limit error message.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("metrics output limit exceeded")
    }
}

impl std::error::Error for OutputLimit {}

/// Buffered text exposition with caller-supplied limits.
///
/// Supply metric names, types, label names and numeric values that are valid
/// in the text format. Discard the writer if a write fails.
#[derive(Debug)]
pub struct Text {
    output: String,
    series: usize,
    bytes_cap: usize,
    line_cap: usize,
    series_cap: usize,
}

impl Text {
    /// Constructs an empty writer. Byte and line limits include newlines, and
    /// the series limit counts sample lines.
    #[must_use]
    pub const fn new(bytes_cap: usize, line_cap: usize, series_cap: usize) -> Self {
        Self {
            output: String::new(),
            series: 0,
            bytes_cap,
            line_cap,
            series_cap,
        }
    }

    /// Consumes the writer and returns its text.
    #[must_use]
    pub fn into_string(self) -> String {
        self.output
    }

    /// Appends an entire line if it fits all applicable limits.
    fn line(&mut self, line: &str, sample: bool) -> Result<(), OutputLimit> {
        if line.len().saturating_add(1) > self.line_cap
            || self
                .output
                .len()
                .saturating_add(line.len())
                .saturating_add(1)
                > self.bytes_cap
            || (sample && self.series >= self.series_cap)
        {
            return Err(OutputLimit);
        }
        self.output.push_str(line);
        self.output.push('\n');
        self.series += usize::from(sample);
        Ok(())
    }

    /// Writes the HELP and TYPE lines for a metric family.
    ///
    /// # Errors
    /// Returns [`OutputLimit`] if either line exceeds a limit.
    pub fn write_metadata(
        &mut self,
        name: &str,
        help: &str,
        kind: &str,
    ) -> Result<(), OutputLimit> {
        self.line(&format!("# HELP {name} {}", escape_help(help)), false)?;
        self.line(&format!("# TYPE {name} {kind}"), false)
    }

    /// Writes a sample, escaping label values and preserving their order.
    ///
    /// # Errors
    /// Returns [`OutputLimit`] if the sample exceeds a limit.
    ///
    /// # Panics
    /// Panics if formatting `value` returns an error.
    pub fn write_sample(
        &mut self,
        name: &str,
        labels: &[(&str, &str)],
        value: impl fmt::Display,
    ) -> Result<(), OutputLimit> {
        let mut line = name.to_owned();
        if !labels.is_empty() {
            line.push('{');
            for (index, (key, value)) in labels.iter().enumerate() {
                if index != 0 {
                    line.push(',');
                }
                line.push_str(key);
                line.push_str("=\"");
                if value.contains(['\\', '\n', '"']) {
                    line.push_str(&escape_help(value).replace('"', "\\\""));
                } else {
                    line.push_str(value);
                }
                line.push('"');
            }
            line.push('}');
        }
        self.line(&format!("{line} {value}"), true)
    }

    /// Writes a histogram's cumulative buckets, sum and count with one series label.
    ///
    /// Supply per-bucket counts in increasing bound order, including `+Inf`,
    /// and use a series label other than `le`.
    /// The caller supplies the sum in the metric's units. Counts saturate at `u64::MAX`.
    ///
    /// # Errors
    /// Returns [`OutputLimit`] if any sample exceeds a limit.
    ///
    /// # Panics
    /// Panics if formatting `sum` returns an error.
    pub fn write_histogram<'a>(
        &mut self,
        name: &str,
        label: (&str, &str),
        buckets: impl Iterator<Item = (&'a str, u64)>,
        sum: impl fmt::Display,
    ) -> Result<(), OutputLimit> {
        let mut cumulative = 0_u64;
        let bucket_name = format!("{name}_bucket");
        for (bound, count) in buckets {
            cumulative = cumulative.saturating_add(count);
            self.write_sample(&bucket_name, &[label, ("le", bound)], cumulative)?;
        }
        self.write_sample(&format!("{name}_sum"), &[label], sum)?;
        self.write_sample(&format!("{name}_count"), &[label], cumulative)
    }
}

/// Escapes the backslashes and newlines required in both HELP text and label values.
fn escape_help(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n")
}

#[cfg(test)]
mod tests;
