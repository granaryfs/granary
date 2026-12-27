// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: Apache-2.0

use super::{OutputLimit, Text};

/// Counts UTF-8 bytes and newlines in every line, and only samples as series.
#[test]
fn output_limits_fail_the_whole_response() {
    let render = |bytes, line, series| {
        let mut text = Text::new(bytes, line, series);
        text.write_metadata("work", "café!", "gauge")?;
        text.write_sample("work", &[], 1)?;
        Ok(text.into_string())
    };
    let expected = "# HELP work café!\n# TYPE work gauge\nwork 1\n";
    let bytes = expected.len();
    let longest = expected.lines().map(|line| line.len() + 1).max().unwrap();
    assert_eq!(render(bytes, longest, 1), Ok(expected.to_owned()));
    assert_eq!(render(bytes - 1, longest, 1), Err(OutputLimit));
    assert_eq!(render(bytes, longest - 1, 1), Err(OutputLimit));
    assert_eq!(render(bytes, longest, 0), Err(OutputLimit));
    assert_eq!(OutputLimit.to_string(), "metrics output limit exceeded");
}

/// Backslashes and newlines are escaped everywhere, quotes only in labels.
#[test]
fn help_and_label_values_are_escaped() {
    let mut text = Text::new(512, 512, 1);
    text.write_metadata("work", "a\\b\nc\"", "gauge").unwrap();
    text.write_sample("work", &[("path", "a\\b\nc\""), ("kind", "x")], 1)
        .unwrap();
    assert_eq!(
        text.into_string(),
        concat!(
            "# HELP work a\\\\b\\nc\"\n",
            "# TYPE work gauge\n",
            "work{path=\"a\\\\b\\nc\\\"\",kind=\"x\"} 1\n",
        )
    );
}

/// Buckets hold the sum of all counts up to their bound, and stop at the maximum.
#[test]
fn histogram_buckets_accumulate_and_saturate() {
    let mut text = Text::new(512, 512, 5);
    let buckets = [("1", 2), ("5", u64::MAX), ("+Inf", 1)];
    text.write_histogram("wait", ("op", "a\"b"), buckets.into_iter(), "7.5")
        .unwrap();
    assert_eq!(
        text.into_string(),
        concat!(
            "wait_bucket{op=\"a\\\"b\",le=\"1\"} 2\n",
            "wait_bucket{op=\"a\\\"b\",le=\"5\"} 18446744073709551615\n",
            "wait_bucket{op=\"a\\\"b\",le=\"+Inf\"} 18446744073709551615\n",
            "wait_sum{op=\"a\\\"b\"} 7.5\n",
            "wait_count{op=\"a\\\"b\"} 18446744073709551615\n",
        )
    );
}
