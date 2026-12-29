//! Samples a process over time to tell steady growth from a one-off value.

use anyhow::{Result, bail};
use serde::Serialize;
use std::time::Duration;

const TARGET_SAMPLES: u32 = 30;
const MIN_INTERVAL: Duration = Duration::from_millis(200);
const MIN_DURATION: Duration = Duration::from_secs(2);
const MAX_DURATION: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Metric {
    Memory,
    Descriptors,
    Threads,
}

impl Metric {
    pub fn label(self) -> &'static str {
        match self {
            Metric::Memory => "Memory",
            Metric::Descriptors => "Open FDs",
            Metric::Threads => "Threads",
        }
    }

    /// Growth smaller than this is noise: an absolute amount and a share of the start value.
    fn min_growth(self, start: f64) -> f64 {
        match self {
            Metric::Memory => (1024.0 * 1024.0_f64).max(start * 0.01),
            Metric::Descriptors | Metric::Threads => 5.0_f64.max(start * 0.01),
        }
    }

    pub fn format(self, value: f64) -> String {
        match self {
            Metric::Memory => crate::io::format_bytes(value.max(0.0) as u64),
            Metric::Descriptors | Metric::Threads => format!("{:.0}", value),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sample {
    pub memory_bytes: u64,
    pub descriptors: Option<u64>,
    pub threads: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Trend {
    pub metric: Metric,
    pub start: f64,
    pub end: f64,
    pub per_hour: f64,
    /// Rose by a meaningful amount, and kept rising throughout.
    pub growing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WatchReport {
    pub seconds: f64,
    pub samples: usize,
    pub trends: Vec<Trend>,
}

/// Parses `45`, `30s`, `5m` or `1h`.
pub fn parse_duration(input: &str) -> Result<Duration> {
    let (number, unit) = match input.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => input.split_at(i),
        None => (input, "s"),
    };
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => bail!("use a number with s, m or h, such as 30s or 5m"),
    };
    let Some(seconds) = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
    else {
        bail!("use a number with s, m or h, such as 30s or 5m");
    };
    let duration = Duration::from_secs(seconds);
    if !(MIN_DURATION..=MAX_DURATION).contains(&duration) {
        bail!("must be between 2s and 24h");
    }
    Ok(duration)
}

pub fn sample_interval(duration: Duration) -> Duration {
    (duration / TARGET_SAMPLES).max(MIN_INTERVAL)
}

/// `samples` are evenly spaced over `elapsed`.
pub fn analyze(samples: &[Sample], elapsed: Duration) -> WatchReport {
    let seconds = elapsed.as_secs_f64();
    let series = [
        (
            Metric::Memory,
            samples.iter().map(|s| Some(s.memory_bytes)).collect(),
        ),
        (
            Metric::Descriptors,
            samples.iter().map(|s| s.descriptors).collect(),
        ),
        (
            Metric::Threads,
            samples
                .iter()
                .map(|s| s.threads)
                .collect::<Option<Vec<_>>>(),
        ),
    ];
    WatchReport {
        seconds,
        samples: samples.len(),
        trends: series
            .into_iter()
            .filter_map(|(metric, values)| trend(metric, &values?, seconds))
            .collect(),
    }
}

fn trend(metric: Metric, values: &[u64], seconds: f64) -> Option<Trend> {
    if values.len() < 6 || seconds <= 0.0 {
        return None;
    }
    // Medians of the first and last third ignore single spikes
    let third = values.len() / 3;
    let first = median(&values[..third]);
    let last = median(&values[values.len() - third..]);
    let steps_between = (values.len() - third) as f64;
    let seconds_between = seconds * steps_between / (values.len() - 1) as f64;

    Some(Trend {
        metric,
        start: values[0] as f64,
        end: values[values.len() - 1] as f64,
        per_hour: (last - first) / seconds_between * 3600.0,
        growing: last - first >= metric.min_growth(first) && monotonicity(values) >= 0.6,
    })
}

fn median(values: &[u64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] + sorted[mid]) as f64 / 2.0
    } else {
        sorted[mid] as f64
    }
}

/// Rising pairs minus falling pairs, as a share of all pairs (Mann-Kendall).
/// 1 is a constant rise; a sawtooth or a single jump scores low.
fn monotonicity(values: &[u64]) -> f64 {
    let mut score = 0i64;
    let mut pairs = 0i64;
    for (i, a) in values.iter().enumerate() {
        for b in &values[i + 1..] {
            score += (b > a) as i64 - (b < a) as i64;
            pairs += 1;
        }
    }
    score as f64 / pairs.max(1) as f64
}

/// The number of threads in a process.
#[cfg(target_os = "linux")]
pub fn get_thread_count(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Threads:"))?;
    line.trim().parse().ok()
}

#[cfg(not(target_os = "linux"))]
pub fn get_thread_count(_pid: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1024 * 1024;

    fn memory_trend(values: impl Iterator<Item = u64>) -> Trend {
        let samples: Vec<_> = values
            .map(|memory_bytes| Sample {
                memory_bytes,
                ..Default::default()
            })
            .collect();
        let report = analyze(&samples, Duration::from_secs(30));
        assert_eq!(report.trends.len(), 1, "unknown metrics are left out");
        report.trends[0].clone()
    }

    #[test]
    fn test_parse_duration() {
        for (input, seconds) in [("45", 45), ("30s", 30), ("5m", 300), ("1h", 3600)] {
            assert_eq!(parse_duration(input).unwrap().as_secs(), seconds);
        }
        for input in [
            "",
            "s",
            "1s",
            "25h",
            "5x",
            "-5s",
            "1.5m",
            "99999999999999999999h",
        ] {
            assert!(parse_duration(input).is_err(), "{input}");
        }
    }

    #[test]
    fn test_steady_growth_is_detected_with_its_rate() {
        let t = memory_trend((0..31).map(|i| (100 + i) * MB));
        assert!(t.growing);
        // 1 MB per second
        assert!(
            (t.per_hour / MB as f64 - 3600.0).abs() < 200.0,
            "{}",
            t.per_hour
        );
    }

    #[test]
    fn test_patterns_that_are_not_growth() {
        let flat = memory_trend((0..30).map(|_| 100 * MB));
        let sawtooth = memory_trend((0..30).map(|i| (100 + (i % 6) * 10) * MB));
        let one_jump = memory_trend((0..30).map(|i| if i < 15 { 100 * MB } else { 150 * MB }));
        let shrinking = memory_trend((0..30).map(|i| (100 - i) * MB));
        let tiny = memory_trend((0..30).map(|i| 100 * MB + i * 1000));
        let settling = memory_trend((0..30).map(|i| (100 + i.min(3) * 20) * MB));
        for t in [flat, sawtooth, one_jump, shrinking, tiny, settling] {
            assert!(!t.growing, "{t:?}");
        }
    }

    #[test]
    fn test_descriptor_steps() {
        let samples: Vec<_> = (0..30)
            .map(|i| Sample {
                descriptors: Some(20 + i / 3),
                threads: Some(4),
                ..Default::default()
            })
            .collect();
        let report = analyze(&samples, Duration::from_secs(30));
        let growing: Vec<_> = report
            .trends
            .iter()
            .filter(|t| t.growing)
            .map(|t| t.metric)
            .collect();
        assert_eq!(growing, [Metric::Descriptors]);
    }

    #[test]
    fn test_too_few_samples_give_no_trend() {
        assert!(
            analyze(&[Sample::default(); 5], Duration::from_secs(5))
                .trends
                .is_empty()
        );
    }
}
