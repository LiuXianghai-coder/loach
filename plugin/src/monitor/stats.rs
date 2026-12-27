//! 链路监测统计与格式化。

use std::{
    fmt::{Display, Formatter},
    time::Duration,
};

/// 单轮链路监测结果。
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MonitorReport {
    pub timestamp_unix: u64,
    pub rtt_min_ms: f64,
    pub rtt_avg_ms: f64,
    pub rtt_max_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub upload_mbps: Option<f64>,
    pub download_mbps: Option<f64>,
    pub server_uptime_secs: Option<u64>,
}

impl MonitorReport {
    /// 根据 Ping 采样与吞吐结果构造报告。
    pub fn from_samples(
        timestamp_unix: u64,
        samples: &[Option<Duration>],
        upload_mbps: Option<f64>,
        download_mbps: Option<f64>,
        server_uptime_secs: Option<u64>,
    ) -> Self {
        let mut rtt_values: Vec<f64> = Vec::new();
        let total = samples.len();
        for duration in samples.iter().flatten() {
            rtt_values.push(duration.as_secs_f64() * 1000.0);
        }
        let loss_pct = if total == 0 {
            100.0
        } else {
            (total - rtt_values.len()) as f64 / total as f64 * 100.0
        };
        let min = rtt_values.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtt_values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let avg = if rtt_values.is_empty() {
            0.0
        } else {
            rtt_values.iter().sum::<f64>() / rtt_values.len() as f64
        };
        let jitter = if rtt_values.len() < 2 {
            0.0
        } else {
            let mut sum = 0.0;
            let mut count = 0usize;
            let mut previous = rtt_values[0];
            for value in &rtt_values[1..] {
                sum += (value - previous).abs();
                count += 1;
                previous = *value;
            }
            sum / count as f64
        };
        Self {
            timestamp_unix,
            rtt_min_ms: if rtt_values.is_empty() { 0.0 } else { min },
            rtt_avg_ms: avg,
            rtt_max_ms: if rtt_values.is_empty() { 0.0 } else { max },
            jitter_ms: jitter,
            loss_pct,
            upload_mbps,
            download_mbps,
            server_uptime_secs,
        }
    }

    /// 序列化为 JSON（用于本地 `/metrics` 接口）。
    pub fn to_json(&self) -> String {
        fn number(value: f64) -> String {
            if value.is_finite() {
                format!("{value:.3}")
            } else {
                "null".to_owned()
            }
        }
        fn option(value: Option<f64>) -> String {
            value.map(number).unwrap_or_else(|| "null".to_owned())
        }
        let uptime = self
            .server_uptime_secs
            .map(|value| value.to_string())
            .unwrap_or_else(|| "null".to_owned());
        format!(
            "{{\"timestamp_unix\":{},\"rtt_min_ms\":{},\"rtt_avg_ms\":{},\"rtt_max_ms\":{},\"jitter_ms\":{},\"loss_pct\":{},\"upload_mbps\":{},\"download_mbps\":{},\"server_uptime_secs\":{}}}",
            self.timestamp_unix,
            number(self.rtt_min_ms),
            number(self.rtt_avg_ms),
            number(self.rtt_max_ms),
            number(self.jitter_ms),
            number(self.loss_pct),
            option(self.upload_mbps),
            option(self.download_mbps),
            uptime
        )
    }
}

impl Display for MonitorReport {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        fn mbps(value: Option<f64>) -> String {
            value
                .map(|value| format!("{value:.1}Mbps"))
                .unwrap_or_else(|| "-".to_owned())
        }
        write!(
            f,
            "rtt_min={:.1}ms rtt_avg={:.1}ms rtt_max={:.1}ms jitter={:.1}ms loss={:.1}% upload={} download={}",
            self.rtt_min_ms,
            self.rtt_avg_ms,
            self.rtt_max_ms,
            self.jitter_ms,
            self.loss_pct,
            mbps(self.upload_mbps),
            mbps(self.download_mbps)
        )
    }
}

/// 计算吞吐（Mbps）。
pub fn throughput_mbps(bytes: u64, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / seconds / 1_000_000.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_latency_metrics() {
        let samples = vec![
            Some(Duration::from_millis(10)),
            None,
            Some(Duration::from_millis(20)),
            Some(Duration::from_millis(14)),
        ];
        let report = MonitorReport::from_samples(1, &samples, Some(12.5), None, Some(99));
        assert_eq!(report.rtt_min_ms, 10.0);
        assert_eq!(report.rtt_max_ms, 20.0);
        assert!((report.rtt_avg_ms - 44.0 / 3.0).abs() < 1e-9);
        assert!((report.jitter_ms - 8.0).abs() < 1e-9);
        assert_eq!(report.loss_pct, 25.0);
        assert_eq!(report.upload_mbps, Some(12.5));
        assert_eq!(report.download_mbps, None);
        assert_eq!(report.server_uptime_secs, Some(99));
    }

    #[test]
    fn handles_all_lost_samples() {
        let report = MonitorReport::from_samples(1, &[None, None], None, None, None);
        assert_eq!(report.loss_pct, 100.0);
        assert_eq!(report.rtt_min_ms, 0.0);
        assert_eq!(report.rtt_avg_ms, 0.0);
        assert_eq!(report.jitter_ms, 0.0);
    }

    #[test]
    fn formats_report_and_json() {
        let report = MonitorReport::from_samples(
            1_700_000_000,
            &[Some(Duration::from_millis(25))],
            Some(12.34),
            None,
            Some(10),
        );
        let text = report.to_string();
        assert!(text.contains("rtt_avg=25.0ms"));
        assert!(text.contains("upload=12.3Mbps"));
        assert!(text.contains("download=-"));
        let json = report.to_json();
        assert!(json.contains("\"rtt_avg_ms\":25.000"));
        assert!(json.contains("\"download_mbps\":null"));
        assert!(json.contains("\"server_uptime_secs\":10"));
    }

    #[test]
    fn computes_throughput() {
        assert!((throughput_mbps(1_000_000, Duration::from_secs(1)) - 8.0).abs() < 1e-9);
        assert_eq!(throughput_mbps(100, Duration::ZERO), 0.0);
    }
}
