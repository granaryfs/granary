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

/// The publication in every report of this module that names one.
pub(crate) const PUBLICATION_ID: &str = "2177c7630c5b4044c8565ef5d88c841d";

/// The landed report of the authority route. `replaced` is `none` or a root id.
pub(crate) fn authority_report(
    volume: &str,
    seq: u64,
    root: &str,
    manifest_root: &str,
    replaced: &str,
) -> String {
    format!(
        "{{\"schema_version\":1,\"route\":\"authority\",\"volume\":\"{volume}\",\"publication_id\":\"{PUBLICATION_ID}\",\"outcome\":\"landed\",\"uncertain\":false,\"completion\":{{\"seq\":{seq},\"id\":\"{root}\",\"manifest_root\":\"{manifest_root}\",\"replaced\":\"{replaced}\"}}}}\n"
    )
}

/// The report of a publication without a confirmed landing, and without its ID.
/// The server answered the question about its status. `answer` is the token with
/// which it refused the publication, if it did.
pub(crate) fn unlanded_report(
    volume: &str,
    outcome: &str,
    answer: Option<(u16, &str)>,
    diagnostic: Option<&str>,
    uncertain: bool,
) -> String {
    let response = answer.map_or_else(
        || "null".to_owned(),
        |(status, token)| {
            format!("{{\"status\":{status},\"token\":\"{token}\",\"kind\":\"refused\"}}")
        },
    );
    let diagnostic = diagnostic.map_or_else(|| "null".to_owned(), |text| format!("\"{text}\""));
    format!(
        "{{\"schema_version\":1,\"route\":\"authority\",\"volume\":\"{volume}\",\"publication_id\":null,\"outcome\":\"{outcome}\",\"retention\":\"none\",\"uncertain\":{uncertain},\"routing_evidence\":{{\"status\":200,\"token\":null,\"kind\":\"observed\"}},\"response\":{response},\"diagnostic\":{diagnostic},\"completion\":null}}\n"
    )
}
