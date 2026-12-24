//! Nominal UTC alignment for timestamp buckets in saved runtime logs.
use super::{ClockBinding, Manifest, input_error, io, ticks};
use serde::{Deserialize, Serialize};

pub(super) fn classify(
    binding: Option<&ClockBinding>,
    base: &Manifest,
) -> io::Result<&'static str> {
    let Some(clock) = binding else {
        return Ok("missing_binding");
    };
    if clock.domain.len() > 110
        || !clock
            .domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-:".contains(&b))
        || !clock.frequency_hz.bytes().all(|b| b.is_ascii_digit())
        || ticks(&clock.frequency_hz)? <= 0
    {
        return Err(input_error("invalid runtime clock declaration"));
    }
    Ok(if !clock.same_boot {
        "boot_not_attested"
    } else if clock.domain != base.qpc_clock_domain {
        "domain_mismatch"
    } else if clock.frequency_hz != base.frequency_hz {
        "frequency_mismatch"
    } else {
        "caller_attested_qpc"
    })
}

const UNIX_OFFSET: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_MS: i128 = 10_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(in crate::evidence) struct Window {
    pub start_epoch_ms: f64,
    pub end_epoch_ms_exclusive: f64,
}

#[derive(Debug, Serialize, Deserialize)]
pub(in crate::evidence) struct Report {
    pub anchor_residual_ms: Option<f64>,
    pub anchor_tolerance_ms: u32,
    pub max_anchor_span_ms: Option<f64>,
    /// Counts timestamp buckets intersecting the nominal window before the
    /// residual check and process matching. A gap inside the envelope can span it.
    pub overlapping_buckets: Option<usize>,
    /// Nominal overlap of the capture and the envelope of all observed UTC buckets.
    pub time_overlap: Option<bool>,
    /// Shortest distance between the windows, in milliseconds. Zero includes adjacency.
    pub window_delta_ms: Option<f64>,
    /// Estimated UTC window of the capture, in Unix milliseconds and half-open.
    pub capture_window: Option<Window>,
    /// Envelope of the observed buckets, in Unix milliseconds and half-open.
    pub source_window: Option<Window>,
}

pub(in crate::evidence) struct Calibration {
    mapping: Option<Mapping>,
    same_host: bool,
    tolerance_ms: u32,
    source_window: Option<(i128, i128)>,
    overlapping_buckets: usize,
}

impl Calibration {
    pub fn new(m: &Manifest, same_host: bool, tolerance_ms: u32) -> Self {
        Self {
            mapping: Mapping::new(m),
            same_host,
            tolerance_ms,
            source_window: None,
            overlapping_buckets: 0,
        }
    }

    pub fn state(&self) -> &'static str {
        match &self.mapping {
            _ if !self.same_host => "host_not_attested",
            None => "unsupported_anchors",
            Some(m) if !m.within_tolerance(self.tolerance_ms) => {
                "anchor_residual_exceeds_tolerance"
            }
            Some(_) => "utc_ms_estimate",
        }
    }

    pub fn observe(&mut self, ms: u64, width: u32) -> Option<(i64, i64)> {
        if width == 0 {
            return None;
        }
        let start = i128::from(ms) * FILETIME_TICKS_PER_MS;
        let end = start + i128::from(width) * FILETIME_TICKS_PER_MS;
        self.source_window = Some(
            self.source_window
                .map_or((start, end), |(lo, hi)| (lo.min(start), hi.max(end))),
        );
        let m = self.mapping.as_ref()?;
        if !self.same_host
            || UtcInstant::whole(start) >= m.capture_utc.1
            || UtcInstant::whole(end) <= m.capture_utc.0
        {
            return None;
        }
        self.overlapping_buckets += 1;
        m.within_tolerance(self.tolerance_ms)
            .then(|| m.interval(start, end))
    }

    pub fn report(&self) -> Report {
        let source_window = self
            .source_window
            .map(|(start, end)| (UtcInstant::whole(start), UtcInstant::whole(end)));
        let mut report = Report {
            anchor_residual_ms: None,
            anchor_tolerance_ms: self.tolerance_ms,
            max_anchor_span_ms: None,
            overlapping_buckets: None,
            time_overlap: None,
            window_delta_ms: None,
            capture_window: None,
            source_window: source_window.map(|(start, end)| display_window(start, end, 1)),
        };
        if let Some(m) = &self.mapping {
            let (capture_start, capture_end) = m.capture_utc;
            report.max_anchor_span_ms =
                Some(m.max_anchor_ticks as f64 * 1000.0 / m.frequency as f64);
            report.anchor_residual_ms =
                Some(m.residual_numerator as f64 / (m.frequency * FILETIME_TICKS_PER_MS) as f64);
            report.capture_window = Some(display_window(capture_start, capture_end, m.span_qpc));
            if let Some((start, end)) = source_window.filter(|_| self.same_host) {
                report.overlapping_buckets = Some(self.overlapping_buckets);
                report.time_overlap = Some(start < capture_end && capture_start < end);
                report.window_delta_ms = Some(if end <= capture_start {
                    capture_start.delta_ms(end, m.span_qpc)
                } else if capture_end <= start {
                    start.delta_ms(capture_end, m.span_qpc)
                } else {
                    0.0
                });
            }
        }
        report
    }
}

// A UTC instant in 100 ns units since the Unix epoch. Fractional parts are
// represented exactly over the mapping's QPC span. Source buckets use whole units.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct UtcInstant {
    quotient: i128,
    remainder: i128,
}

impl UtcInstant {
    fn whole(units: i128) -> Self {
        Self {
            quotient: units,
            remainder: 0,
        }
    }

    fn epoch_ms(self, denominator: i128) -> f64 {
        (self.quotient as f64 + self.remainder as f64 / denominator as f64)
            / FILETIME_TICKS_PER_MS as f64
    }

    fn delta_ms(self, earlier: Self, denominator: i128) -> f64 {
        // Subtract before converting to float so the epoch magnitude does not
        // erase the gap. Borrow a unit to keep the fractional remainder positive.
        let delta = self.remainder - earlier.remainder;
        let quotient = self.quotient - earlier.quotient + delta.div_euclid(denominator);
        let remainder = delta.rem_euclid(denominator);
        Self {
            quotient,
            remainder,
        }
        .epoch_ms(denominator)
    }
}

fn display_window(start: UtcInstant, end: UtcInstant, denominator: i128) -> Window {
    Window {
        start_epoch_ms: start.epoch_ms(denominator),
        end_epoch_ms_exclusive: end.epoch_ms(denominator),
    }
}

struct Mapping {
    first_qpc: i128,
    first_utc: i128,
    span_qpc: i128,
    span_utc: i128,
    frequency: i128,
    residual_numerator: i128,
    max_anchor_ticks: i128,
    capture_qpc: (i64, i64),
    capture_utc: (UtcInstant, UtcInstant),
}

impl Mapping {
    fn new(m: &Manifest) -> Option<Self> {
        let [first, last] = m.utc_anchors.as_slice() else {
            return None;
        };
        let frequency = i128::from(ticks(&m.frequency_hz).ok()?);
        if !(1..=10_000_000_000).contains(&frequency) {
            return None;
        }
        let parse = |s: &str| ticks(s).ok().filter(|&n| n >= 0);
        let anchor = |c: &crate::timebase::Clock| {
            let a = &c.utc_calibration;
            let before = i128::from(parse(&a.qpc_before)?);
            let after = i128::from(parse(&a.qpc_after)?);
            if after < before
                || (after - before) * 1000 > frequency
                || c.frequency_hz != m.frequency_hz
            {
                return None;
            }
            let utc = i128::from(parse(&a.filetime_100ns_since_1601_utc)?) - UNIX_OFFSET;
            Some(((before + after) / 2, utc, after - before))
        };
        let (first_qpc, first_utc, first_ticks) = anchor(first)?;
        let (last_qpc, last_utc, last_ticks) = anchor(last)?;
        let start = parse(&m.qpc_start)?;
        let end = parse(&m.qpc_end)?;
        let span_qpc = last_qpc - first_qpc;
        let span_utc = last_utc - first_utc;
        if start >= end
            || span_qpc <= 0
            || span_utc <= 0
            || first_qpc > i128::from(start)
            || last_qpc < i128::from(end)
        {
            return None;
        }

        let to_utc = |qpc| {
            // Both factors are bounded by i64::MAX. The capture is inside the anchors.
            let fraction = (i128::from(qpc) - first_qpc) * span_utc;
            UtcInstant {
                quotient: first_utc + fraction / span_qpc,
                remainder: fraction % span_qpc,
            }
        };
        Some(Self {
            first_qpc,
            first_utc,
            span_qpc,
            span_utc,
            frequency,
            max_anchor_ticks: first_ticks.max(last_ticks),
            residual_numerator: (span_qpc * FILETIME_TICKS_PER_SECOND - span_utc * frequency).abs(),
            capture_qpc: (start, end),
            capture_utc: (to_utc(start), to_utc(end)),
        })
    }

    fn within_tolerance(&self, tolerance_ms: u32) -> bool {
        self.residual_numerator <= i128::from(tolerance_ms) * FILETIME_TICKS_PER_MS * self.frequency
    }

    fn interval(&self, start: i128, end: i128) -> (i64, i64) {
        // The bucket overlaps the capture in exact UTC. Clip it to the anchor
        // span before converting, then round outwards and clip to the capture.
        let offset = |utc: i128| (utc - self.first_utc).clamp(0, self.span_utc) * self.span_qpc;
        let lo = self.first_qpc + offset(start) / self.span_utc;
        let hi = self.first_qpc - (-offset(end)).div_euclid(self.span_utc);
        // Both converted endpoints lie between two nonnegative i64 QPC anchors.
        (
            self.capture_qpc.0.max(lo as i64),
            self.capture_qpc.1.min(hi as i64),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evidence::Artifact, evidence::Source, storage::Backend, timebase::Clock};
    use serde_json::json;

    fn clock(qpc: i64, epoch_100ns: i128, frequency: i64) -> Clock {
        serde_json::from_value(json!({
            "source": "QueryPerformanceCounter",
            "frequency_hz": frequency.to_string(),
            "utc_calibration": {
                "source": "GetSystemTimePreciseAsFileTime",
                "qpc_before": qpc.to_string(),
                "qpc_after": qpc.to_string(),
                "filetime_100ns_since_1601_utc": (UNIX_OFFSET + epoch_100ns).to_string(),
            }
        }))
        .unwrap()
    }

    fn manifest(start: i64, end: i64, first: Clock, last: Clock) -> Manifest {
        Manifest {
            version: 1,
            capture_id: String::new(),
            backend: Backend::Sqlite,
            source: Source::EtwOwned,
            analysis_profile: String::new(),
            qpc_clock_domain: String::new(),
            frequency_hz: first.frequency_hz.clone(),
            utc_anchors: vec![first, last],
            qpc_start: start.to_string(),
            qpc_end: end.to_string(),
            coverage_complete: true,
            native_loss: None,
            rows: 0,
            raw: None,
            index: Artifact {
                filename: String::new(),
                sha256: String::new(),
                bytes: 0,
            },
            etw_receipt: None,
            retained_metadata: None,
        }
    }

    #[test]
    fn reports_nominal_overlap_even_if_residual_prevents_placement() {
        let m = manifest(
            1_000_000,
            2_000_000,
            clock(1_000_000, 100_000_000, 10_000_000),
            clock(2_000_000, 101_022_050, 10_000_000),
        );
        let mut conservative = Calibration::new(&m, true, 2);
        let mut permissive = Calibration::new(&m, true, 5);
        assert_eq!(conservative.state(), "anchor_residual_exceeds_tolerance");
        assert_eq!(permissive.state(), "utc_ms_estimate");
        for ms in (10_000..10_076).rev() {
            assert_eq!(conservative.observe(ms, 1), None);
            assert!(permissive.observe(ms, 1).is_some());
        }
        for calibration in [conservative, permissive] {
            let report = calibration.report();
            assert_eq!(report.anchor_residual_ms, Some(2.205));
            assert_eq!(report.overlapping_buckets, Some(76));
            assert_eq!(report.time_overlap, Some(true));
            assert_eq!(report.window_delta_ms, Some(0.0));
            assert_eq!(
                report.source_window,
                Some(Window {
                    start_epoch_ms: 10_000.0,
                    end_epoch_ms_exclusive: 10_076.0,
                })
            );
        }
    }

    #[test]
    fn uses_exact_inclusive_residual_tolerance() {
        for (last_utc, state) in [
            (1_020_000, "utc_ms_estimate"),
            (1_020_001, "anchor_residual_exceeds_tolerance"),
        ] {
            let m = manifest(
                0,
                1_000_000,
                clock(0, 0, 10_000_000),
                clock(1_000_000, last_utc, 10_000_000),
            );
            assert_eq!(Calibration::new(&m, true, 2).state(), state);
        }
    }

    #[test]
    fn reports_nearest_gap_on_either_side() {
        let m = manifest(
            0,
            1_000_000,
            clock(0, 30_000_000_000, 10_000_000),
            clock(1_000_000, 30_001_000_000, 10_000_000),
        );
        for ms in [1_009_742, 4_990_357] {
            let mut c = Calibration::new(&m, true, 0);
            assert_eq!(c.observe(ms, 1), None);
            let report = c.report();
            assert_eq!(report.time_overlap, Some(false));
            assert_eq!(report.window_delta_ms, Some(1_990_257.0));
        }
    }

    #[test]
    fn envelope_can_overlap_without_any_bucket_hit() {
        let m = manifest(0, 10, clock(0, 10_000, 10_000), clock(10, 20_000, 10_000));
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.observe(0, 1), None);
        assert_eq!(c.report().time_overlap, Some(false));
        assert_eq!(c.report().window_delta_ms, Some(0.0));
        assert_eq!(c.observe(2, 1), None);
        assert_eq!(c.report().time_overlap, Some(true));
        assert_eq!(c.report().window_delta_ms, Some(0.0));
        assert_eq!(c.report().overlapping_buckets, Some(0));
        assert_eq!(c.observe(1, 1), Some((0, 10)));
        assert_eq!(c.report().overlapping_buckets, Some(1));
    }

    #[test]
    fn rounds_outward_and_clips_to_the_capture() {
        let m = manifest(101, 108, clock(100, 5000, 3333), clock(110, 35000, 3333));
        let mut c = Calibration::new(&m, true, 1);
        assert_eq!(c.observe(0, 1), Some((101, 102)));
        assert_eq!(c.observe(1, 1), Some((101, 105)));
        assert_eq!(c.observe(2, 1), Some((105, 108)));
        assert_eq!(c.observe(3, 1), None);
        assert_eq!(
            c.report().capture_window,
            Some(Window {
                start_epoch_ms: 0.8,
                end_epoch_ms_exclusive: 2.9,
            })
        );
    }

    #[test]
    fn compares_fractional_capture_bounds_before_rounding() {
        let m = manifest(1, 2, clock(0, 9_999, 30), clock(3, 1_009_999, 30));
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.observe(34, 1), Some((1, 2)));
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.observe(33, 1), None);
        assert_eq!(c.report().time_overlap, Some(false));
        let delta = c.report().window_delta_ms.unwrap();
        assert!((delta - 0.333_233_333_333_333_3).abs() < 1e-12);
    }

    #[test]
    fn keeps_unknown_comparisons_distinct_from_disjoint_windows() {
        let mut m = manifest(0, 10, clock(0, 0, 10_000), clock(10, 10_000, 10_000));
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.observe(0, 0), None);
        assert!(c.report().source_window.is_none());
        assert!(c.report().time_overlap.is_none());
        assert!(c.report().window_delta_ms.is_none());

        let mut c = Calibration::new(&m, false, 0);
        assert_eq!(c.state(), "host_not_attested");
        assert_eq!(c.observe(0, 1), None);
        assert!(c.report().source_window.is_some());
        assert!(c.report().time_overlap.is_none());
        assert!(c.report().window_delta_ms.is_none());

        m.utc_anchors.pop();
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.state(), "unsupported_anchors");
        assert_eq!(c.observe(0, 1), None);
        let report = c.report();
        assert!(report.source_window.is_some());
        assert!(report.capture_window.is_none());
        assert!(report.anchor_residual_ms.is_none());
        assert!(report.time_overlap.is_none());
        assert!(report.window_delta_ms.is_none());
    }

    #[test]
    fn rejects_malformed_or_non_bracketing_anchors() {
        for m in [
            manifest(0, 10, clock(0, 1, 10_000), clock(10, 0, 10_000)),
            manifest(0, 10, clock(0, 0, 10_000), clock(9, 10_000, 10_000)),
            manifest(0, 0, clock(0, 0, 10_000), clock(10, 10_000, 10_000)),
            manifest(0, 10, clock(0, 0, 0), clock(10, 10_000, 0)),
            manifest(0, 10, clock(0, 0, 10_000), clock(10, 10_000, 20_000)),
        ] {
            assert_eq!(Calibration::new(&m, true, 0).state(), "unsupported_anchors");
        }
    }

    #[test]
    fn handles_extreme_timestamps_without_scaling_unbounded_deltas() {
        let m = manifest(
            1,
            i64::MAX - 1,
            clock(0, -UNIX_OFFSET, 10_000_000),
            clock(i64::MAX, i128::from(i64::MAX) - UNIX_OFFSET, 10_000_000),
        );
        let mut c = Calibration::new(&m, true, 0);
        assert_eq!(c.observe(u64::MAX, u32::MAX), None);
        assert_eq!(c.report().time_overlap, Some(false));
        assert!(c.report().window_delta_ms.unwrap().is_finite());
        assert_eq!(
            c.observe(0, 1),
            Some((UNIX_OFFSET as i64, UNIX_OFFSET as i64 + 10_000))
        );
    }
}
