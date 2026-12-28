// SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::process::ChildGuard;
use super::{Duration, EXIT_BOUND, EXIT_DRAINED, Fixture, Peer, Process, publisher, sign_root};
use granary_core::{
    hash::GrainId,
    root::decode_root,
    sheaf::{SheafDoc, encode_sheaf},
};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Measures a mixed authority workload through the release server named by the driver.
#[tokio::test]
#[ignore = "Linux release measurement driven by scripts/measure-authority.py --row metrics"]
async fn shipped_authority_metrics_benchmark() {
    let mode = std::env::var("GRANARY_MEASURE_METRICS").unwrap();
    assert!(
        matches!(mode.as_str(), "off" | "unscraped" | "active" | "stalled"),
        "GRANARY_MEASURE_METRICS must be off, unscraped, active, or stalled"
    );
    let seconds: u64 = std::env::var("GRANARY_MEASURE_SECONDS")
        .unwrap()
        .parse()
        .unwrap();
    let interval = Duration::from_micros(
        std::env::var("GRANARY_MEASURE_INTERVAL_US")
            .unwrap()
            .parse()
            .unwrap(),
    );
    let fixture = Fixture::new(0);
    let (command, exporter) = if mode == "off" {
        (fixture.command(), None)
    } else {
        let (command, addr, cert) = fixture.metrics_command();
        (command, Some((addr, cert)))
    };
    let mut command = with_server(
        &command,
        &std::env::var_os("GRANARY_MEASURE_SERVER").unwrap(),
    );
    let candidate = fixture.candidate().await;
    let mut process = Process::spawn(&mut command);
    let addr = process.ready().await;
    let mut writer = fixture.connect(addr, Some(&fixture.peer)).await;
    candidate.seed(&mut writer).await;
    let mut sheaf = candidate.sheaf().await;
    let mut reader = fixture.connect(addr, Some(&fixture.other)).await;
    let log = fixture.dir.join("scrapes.jsonl");
    let monitor = exporter.filter(|_| matches!(mode.as_str(), "active" | "stalled"));
    let mut monitor = if let Some((addr, cert)) = monitor {
        Some(
            start_scraper(
                addr,
                cert.parent().unwrap(),
                &log,
                seconds,
                mode == "stalled",
            )
            .await,
        )
    } else {
        None
    };
    let pid = process.child.id();
    let stat = format!("/proc/{pid}/stat");
    let mut root = decode_root(&candidate.root).unwrap();
    let cpu_before = std::fs::read_to_string(&stat).unwrap();
    let now = Instant::now();
    let mut rows = Vec::new();
    while now.elapsed() < Duration::from_secs(seconds) {
        let started = Instant::now();
        let row = mixed_cycle(&mut writer, &mut reader, &mut root, &mut sheaf).await;
        rows.push(row);
        let delay = interval.saturating_sub(started.elapsed());
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    let elapsed = now.elapsed();
    let cpu_after = std::fs::read_to_string(&stat).unwrap();
    let memory = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    drop((reader, writer));
    if mode == "active" {
        finish_scraper(monitor.take().unwrap(), &log).await;
    }
    if let Some(monitor) = &mut monitor {
        let holding = r#"{"scrape_load": "holding"}"#;
        let before = std::fs::read_to_string(&log)
            .unwrap()
            .matches(holding)
            .count();
        wait_for_scraper(monitor, &log, |output| {
            output.matches(holding).count() > before
        })
        .await;
    }
    let signal = Instant::now();
    process.signal("TERM");
    let delivered = signal.elapsed();
    process.exit(EXIT_DRAINED, EXIT_BOUND).await;
    let shutdown = signal.elapsed();
    if let Some(monitor) = monitor {
        finish_scraper(monitor, &log).await;
    }
    report(
        &mode,
        interval,
        elapsed,
        &rows,
        (&cpu_before, &cpu_after, &memory),
        (delivered, shutdown),
    );
}

/// Runs the fixture's command with the measured server and without its submission limit.
fn with_server(fixture: &Command, server: &OsStr) -> Command {
    let mut command = Command::new(server);
    command.env_clear().args(fixture.get_args());
    command.envs(
        fixture
            .get_envs()
            .filter_map(|(key, value)| Some((key, value?))),
    );
    // The default admits 46 submissions a second; the row would measure that limit.
    command.env(
        "GRANARY_AUTHORITY_CONTROLS",
        "1000000,1000000,33554432,268435456,4",
    );
    command
}

/// Starts the scraper and waits for a verified scrape or the first authorized hold.
async fn start_scraper(
    addr: SocketAddr,
    directory: &Path,
    log: &Path,
    seconds: u64,
    stalled: bool,
) -> ChildGuard {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/fleet-loadgen.py");
    let mut driver = Command::new("python3");
    driver
        .arg(script)
        .arg("scrape-load")
        .args([
            "--endpoint",
            &format!("https://{addr}"),
            "--credentials-dir",
        ])
        .arg(directory)
        .args([
            "--duration-s",
            &seconds.checked_add(12).unwrap().to_string(),
        ])
        .stdout(std::fs::File::create(log).unwrap());
    if stalled {
        driver.arg("--stalled");
    }
    let mut monitor = ChildGuard(driver.spawn().unwrap());
    wait_for_scraper(&mut monitor, log, |output| {
        output
            .lines()
            .any(|line| line == r#"{"scrape_load": "ready"}"#)
    })
    .await;
    monitor
}

/// Waits for a scraper log condition while requiring the driver to stay alive.
async fn wait_for_scraper(monitor: &mut ChildGuard, log: &Path, reached: impl Fn(&str) -> bool) {
    let ready = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            assert!(
                monitor.0.try_wait().unwrap().is_none(),
                "scrape-load exited before its expected event"
            );
            let output = std::fs::read_to_string(log).unwrap();
            if reached(&output) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        ready.is_ok(),
        "scrape-load did not report its expected event"
    );
}

/// Waits for the scraper to finish and preserves its raw observations.
async fn finish_scraper(mut monitor: ChildGuard, log: &Path) {
    let status = tokio::task::spawn_blocking(move || monitor.wait_within(Duration::from_secs(20)))
        .await
        .unwrap()
        .unwrap();
    print!("{}", std::fs::read_to_string(log).unwrap());
    assert!(
        status.is_some_and(|status| status.success()),
        "scrape-load failed"
    );
}

/// Uploads the next change record, publishes and reads back a release, and advances
/// both parents only after visibility.
async fn mixed_cycle(
    writer: &mut Peer,
    reader: &mut Peer,
    root: &mut granary_core::root::RootDoc,
    sheaf: &mut SheafDoc,
) -> (u16, u128, u128, u128) {
    let started = Instant::now();
    if sheaf.parent.is_some() {
        let bytes = encode_sheaf(sheaf).unwrap();
        root.sheaf_head = GrainId::of(&bytes);
        let path = format!("/volume/alpha/meta/{}", root.sheaf_head);
        let uploaded = writer.request("PUT", &path, &[], &bytes).await;
        assert_eq!(uploaded.status, 201, "{uploaded:?}");
    }
    let bytes = sign_root(root.clone(), &publisher());
    let identity = format!("{:016x}", root.seq);
    let publication_started = Instant::now();
    let submit = writer
        .request(
            "POST",
            "/volume/alpha/publish",
            &[
                ("granary-epoch", super::EPOCH.as_bytes()),
                ("granary-operation", identity.as_bytes()),
            ],
            &bytes,
        )
        .await;
    let publication = publication_started.elapsed().as_nanos();
    assert!(matches!(submit.status, 200 | 202), "{submit:?}");
    let read_started = Instant::now();
    let readback = reader
        .request("GET", "/volume/alpha/status", &[], &[])
        .await;
    let read_latency = read_started.elapsed().as_nanos();
    assert_eq!(readback.status, 200, "{readback:?}");
    if matches!(submit.status, 200 | 202) {
        let path = format!("/volume/alpha/root/{:020}", root.seq);
        tokio::time::timeout(super::WAIT, async {
            loop {
                let seen = reader.request("GET", &path, &[], &[]).await;
                if seen.status == 200 {
                    root.parent = Some(GrainId::of(&seen.body));
                    root.seq += 1;
                    sheaf.parent = Some(root.sheaf_head);
                    break;
                }
                assert_eq!(seen.status, 404, "{seen:?}");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }
    (
        submit.status,
        publication,
        read_latency,
        started.elapsed().as_nanos(),
    )
}

/// Writes raw observations and a summary after the timed portion is over.
fn report(
    mode: &str,
    interval: Duration,
    elapsed: Duration,
    rows: &[(u16, u128, u128, u128)],
    (cpu_before, cpu_after, memory): (&str, &str, &str),
    (delivery, shutdown): (Duration, Duration),
) {
    let mut published = 0;
    let mut reads = Vec::new();
    let mut publications = Vec::new();
    for (status, publication, readback, cycle) in rows.iter().copied() {
        println!("metrics-cycle {status} {publication} {readback} {cycle}");
        if matches!(status, 200 | 202) {
            published += 1;
            publications.push(publication);
        }
        reads.push(readback);
    }
    assert!(published > 0, "the workload must commit publications");
    let percentiles =
        |samples: &[u128]| [50, 95, 99].map(|p| granary_server::quantile(samples, p).unwrap());
    let runtime = elapsed.as_secs_f64();
    let cycles = f64::from(u32::try_from(rows.len()).unwrap());
    let memory = memory
        .lines()
        .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
        .collect::<Vec<_>>()
        .join("\n");
    println!(
        concat!(
            "metrics-benchmark {{\"mode\":{},\"interval_us\":{},\"seconds\":{},",
            "\"cycles_per_s\":{},\"publications_per_s\":{},\"error_share\":{},",
            "\"publication_ns_p50_p95_p99\":{:?},\"readback_ns_p50_p95_p99\":{:?},",
            "\"signal_command_ms\":{},\"signal_to_exit_ms\":{},",
            "\"proc_stat_before\":{},\"proc_stat_after\":{},\"proc_memory\":{}}}"
        ),
        granary_server::json_string(mode),
        interval.as_micros(),
        runtime,
        cycles / runtime,
        f64::from(published) / runtime,
        1.0 - f64::from(published) / cycles,
        percentiles(&publications),
        percentiles(&reads),
        delivery.as_millis(),
        shutdown.as_millis(),
        granary_server::json_string(cpu_before.trim_end()),
        granary_server::json_string(cpu_after.trim_end()),
        granary_server::json_string(&memory),
    );
}
