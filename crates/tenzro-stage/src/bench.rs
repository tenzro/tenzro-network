//! Reporting for the decode benchmark: per-step lines and the summary that
//! replaces the assumed memory bandwidth in the distributed-serving
//! simulation.

use std::fmt::Write as _;
use std::time::Duration;

use crate::chain::StepTiming;

/// Dense weights read per layer and token (attention, shared expert, norms), bytes.
pub const DENSE_BYTES_PER_LAYER: f64 = 0.57e9;
/// Routed-expert weights read per layer and token, bytes.
pub const EXPERT_BYTES_PER_LAYER: f64 = 157e6;

/// The measured steps of one run, warm-up removed, with the run's shape.
#[derive(Debug, Clone)]
pub struct BenchReport {
    /// What was measured (cache setting, layers).
    pub label: String,
    /// Layers in the stages together.
    pub layers: u32,
    /// Warm-up steps dropped.
    pub warmup: usize,
    /// The steps that count.
    pub steps: Vec<StepTiming>,
}

/// The `q` quantile (0..=1) of `values` by nearest rank.
pub fn quantile(values: &[f64], q: f64) -> f64 {
    if values.is_empty() {
        return f64::NAN;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let rank = (q * (v.len() as f64 - 1.0)).round() as usize;
    v[rank.min(v.len() - 1)]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

impl BenchReport {
    /// All steps as measured, the first `warmup` of them set aside.
    pub fn new(label: &str, layers: u32, warmup: usize, all: Vec<StepTiming>) -> Self {
        let steps = all.into_iter().skip(warmup).collect();
        Self {
            label: label.to_string(),
            layers,
            warmup,
            steps,
        }
    }

    /// Compute time per step, milliseconds.
    pub fn compute_ms(&self) -> Vec<f64> {
        self.steps.iter().map(|s| ms(s.compute)).collect()
    }

    /// Bytes of weights a step touches, estimated from the layer count.
    pub fn bytes_per_step(&self) -> f64 {
        f64::from(self.layers) * (DENSE_BYTES_PER_LAYER + EXPERT_BYTES_PER_LAYER)
    }

    /// The text report: one line per step, then the summary.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "bench {} layers {} warmup {} steps {}",
            self.label,
            self.layers,
            self.warmup,
            self.steps.len()
        );
        for (i, s) in self.steps.iter().enumerate() {
            let _ = writeln!(
                out,
                "step {i} round_trip_ms {:.2} compute_ms {:.2} overhead_ms {:.2}",
                ms(s.round_trip),
                ms(s.compute),
                ms(s.round_trip) - ms(s.compute)
            );
        }
        let c = self.compute_ms();
        let (p10, med, p90) = (quantile(&c, 0.1), quantile(&c, 0.5), quantile(&c, 0.9));
        let layers = f64::from(self.layers);
        let _ = writeln!(
            out,
            "summary {} compute_ms median {:.2} p10 {:.2} p90 {:.2}",
            self.label, med, p10, p90
        );
        let _ = writeln!(
            out,
            "summary {} per_layer_ms median {:.3} p10 {:.3} p90 {:.3}",
            self.label,
            med / layers,
            p10 / layers,
            p90 / layers
        );
        let _ = writeln!(
            out,
            "summary {} effective_GBps median {:.1} (bytes per step {:.2} GB = {} layers x (0.57 GB dense + 157 MB experts))",
            self.label,
            self.bytes_per_step() / (med / 1e3) / 1e9,
            self.bytes_per_step() / 1e9,
            self.layers
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(rt: u64, c: u64) -> StepTiming {
        StepTiming {
            round_trip: Duration::from_millis(rt),
            compute: Duration::from_millis(c),
        }
    }

    #[test]
    fn quantiles_use_nearest_rank() {
        let v = [5.0, 1.0, 3.0, 2.0, 4.0];
        assert_eq!(quantile(&v, 0.0), 1.0);
        assert_eq!(quantile(&v, 0.5), 3.0);
        assert_eq!(quantile(&v, 1.0), 5.0);
        assert!(quantile(&[], 0.5).is_nan());
    }

    #[test]
    fn the_report_drops_warmup_and_computes_per_layer_and_bandwidth() {
        // Two warm-up steps (slow), then ten steps of 100 ms compute.
        let mut all = vec![step(900, 800), step(500, 400)];
        all.extend((0..10).map(|_| step(104, 100)));
        let r = BenchReport::new("big-cache", 8, 2, all);
        assert_eq!(r.steps.len(), 10);
        let text = r.render();
        assert!(text.contains("step 0 round_trip_ms 104.00 compute_ms 100.00 overhead_ms 4.00"));
        assert!(text.contains("compute_ms median 100.00 p10 100.00 p90 100.00"));
        assert!(text.contains("per_layer_ms median 12.500"));
        // 8 layers x 0.727 GB in 0.1 s.
        assert!(text.contains("effective_GBps median 58.2"), "{text}");
        assert!(!text.contains("800"));
    }
}
