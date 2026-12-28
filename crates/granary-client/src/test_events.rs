// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

//! A shared writer for inspecting the events rendered by a test subscriber.

use std::sync::{Arc, Mutex};

use crate::observability_fixtures::has_identity;

#[derive(Debug, Clone, Default)]
pub(crate) struct Events(pub(crate) Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Events {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Events {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}
impl Events {
    pub(crate) fn guard(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(self.subscriber())
    }

    pub(crate) fn subscriber(&self) -> Box<dyn tracing::Subscriber + Send + Sync> {
        self.formatted(crate::LogFormat::Json)
    }
    pub(crate) fn formatted(
        &self,
        format: crate::LogFormat,
    ) -> Box<dyn tracing::Subscriber + Send + Sync> {
        crate::subscriber(
            format,
            tracing_subscriber::EnvFilter::new("trace"),
            self.clone(),
        )
    }

    /// Returns every line written so far.
    pub(crate) fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Returns the JSON lines of `event`.
    pub(crate) fn lines_of(&self, event: &str) -> Vec<String> {
        let mut lines = self.lines();
        lines.retain(|line| line.starts_with('{') && has_identity(line, event));
        lines
    }
}
