// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

pub(crate) fn publication_report(
    volume: &str,
    outcome: &str,
    seq: u64,
    root: &str,
    manifest_root: &str,
) -> String {
    format!(
        "{{\"schema_version\":1,\"volume\":\"{volume}\",\"outcome\":\"{outcome}\",\"completion\":{{\"seq\":{seq},\"id\":\"{root}\",\"manifest_root\":\"{manifest_root}\"}}}}\n"
    )
}
