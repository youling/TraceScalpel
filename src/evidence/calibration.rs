//! Project sampled instants, without modifying either seal or claiming event attribution.
use super::*;
#[derive(Deserialize)]
pub(crate) struct Request {
    capture_id: String,
    samples: Vec<String>,
    #[serde(flatten)]
    basis: Basis,
}
#[derive(Deserialize)]
#[serde(tag = "basis", rename_all = "snake_case", deny_unknown_fields)]
enum Basis {
    UtcMs {
        same_host: bool,
    },
    Source {
        source_seal_id: String,
        same_boot: bool,
        anchors: Option<[Pair; 2]>,
    },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    source_qpc: String,
    capture_qpc: String,
    uncertainty_ticks: String,
}

fn parse(s: &str) -> io::Result<i64> {
    let x = ticks(s)?;
    if x < 0 || x.to_string() != s {
        return Err(input_error("expected nonnegative canonical tick"));
    }
    Ok(x)
}
struct Fit {
    x: i64,
    y: i64,
    dx: i64,
    dy: i64,
    error: i64,
}
impl Fit {
    fn new(pairs: &[Pair; 2], source_hz: i64, hz: i64, lo: i64, hi: i64) -> io::Result<Self> {
        let [a, b] = pairs;
        let x = parse(&a.source_qpc)?;
        let y = parse(&a.capture_qpc)?;
        let dx = parse(&b.source_qpc)? - x;
        let dy = parse(&b.capture_qpc)? - y;
        let error = parse(&a.uncertainty_ticks)?.max(parse(&b.uncertainty_ticks)?);
        if !(1..=10_000_000_000).contains(&hz)
            || !(1..=10_000_000_000).contains(&source_hz)
            || dx <= 0
            || dy <= 0
            || y < lo
            || y + dy > hi
            || error > hz
            || error * 2 >= dy
        {
            return Err(input_error(
                "unordered, imprecise or out-of-range clock anchors",
            ));
        }
        let expected = i128::from(dx) * i128::from(hz);
        let observed = i128::from(dy) * i128::from(source_hz);
        // Reject rate disagreement above 1000 ppm plus the endpoint sampling spans.
        if (expected - observed).abs() * 1000
            > expected + 2000 * i128::from(error) * i128::from(source_hz)
        {
            return Err(input_error("clock rate mismatch"));
        }
        Ok(Self {
            x,
            y,
            dx,
            dy,
            error,
        })
    }
    fn map(&self, t: i64) -> Option<i64> {
        if !(self.x..=self.x + self.dx).contains(&t) {
            return None;
        }
        Some(self.y + (i128::from(t - self.x) * i128::from(self.dy) / i128::from(self.dx)) as i64)
    }
}
pub(crate) fn align(q: Request) -> io::Result<Value> {
    if !(1..=128).contains(&q.samples.len()) {
        return Err(input_error("expected 1 to 128 samples"));
    }
    let times = q
        .samples
        .iter()
        .map(|t| parse(t))
        .collect::<io::Result<Vec<_>>>()?;
    let dir = capture_path(&q.capture_id)?;
    let (m, hash) = manifest_with_digest(&dir, &q.capture_id)?;
    verify_sealed(&dir, &m)?;
    let (lo, hi) = (parse(&m.qpc_start)?, parse(&m.qpc_end)?);
    let hz = parse(&m.frequency_hz)?;
    if hz == 0 || lo >= hi {
        return Err(invalid_data("invalid capture clock"));
    }
    let mut result = json!({"schema":"trace_scalpel.clock_alignment.v1","capture_id":m.capture_id,
    "manifest_sha256":hash,"domain":m.qpc_clock_domain,"frequency_hz":m.frequency_hz,
    "utc_anchors":m.utc_anchors,"uncertainty_ticks":null,"true_error_bound_ticks":null,
    "event_membership_verified":false,"attribution_verified":false,"samples":[]});
    let mut output = Vec::new();
    match q.basis {
        Basis::UtcMs { same_host } => {
            let mut cal = runtime::Calibration::new(&m, same_host, 1);
            for (raw, t) in q.samples.iter().zip(times) {
                let bucket = cal
                    .observe(t as u64, 1)
                    .map(|(a, b)| [a.to_string(), b.to_string()]);
                output.push(json!({"input":raw,"qpc_interval":bucket}));
            }
            result["state"] = json!(if cal.state() == "utc_ms_estimate" {
                "estimated"
            } else {
                "unattested"
            });
            result["basis"] = json!(cal.state());
            result["sampling_bucket_ms"] = json!(1);
            result["calibration"] = json!(cal.report());
        }
        Basis::Source {
            source_seal_id,
            same_boot,
            anchors,
        } => {
            let (source, _) = runtime::source::receipt(&source_seal_id, None)?;
            let stream = &source["receipt"]["stream"];
            let frequency = stream["frequency_hz"]
                .as_str()
                .ok_or_else(|| invalid_data("missing frequency"))?;
            let native = same_boot
                && stream["clock_domain"] == m.qpc_clock_domain
                && frequency == m.frequency_hz;
            if same_boot && anchors.is_some() {
                return Err(input_error("choose a native declaration or paired samples"));
            }
            let fit = anchors
                .as_ref()
                .map(|p| Fit::new(p, parse(frequency)?, hz, lo, hi))
                .transpose()?;
            let (state, basis) = if let Some(ref fit) = fit {
                result["uncertainty_ticks"] = json!((fit.error + 1).to_string());
                ("calibrated", "caller_paired_samples_linear")
            } else if native {
                ("native", "caller_attested_same_boot")
            } else {
                ("unattested", "missing_or_incompatible_binding")
            };
            result["state"] = json!(state);
            result["basis"] = json!(basis);
            result["source_seal_id"] = json!(source_seal_id);
            result["source_clock_domain"] = stream["clock_domain"].clone();
            result["source_frequency_hz"] = json!(frequency);
            result["paired_samples"] = json!(anchors);
            for (raw, t) in q.samples.iter().zip(times) {
                let mapped = if native {
                    Some(t)
                } else {
                    fit.as_ref().and_then(|f| f.map(t))
                };
                output.push(json!({"input":raw,"capture_qpc":mapped.map(|n|n.to_string()),"in_capture":mapped.map(|n|(lo..hi).contains(&n))}));
            }
        }
    }
    result["samples"] = Value::Array(output);
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paired_clocks_never_extrapolate() {
        let pair = |x: i64, y: i64| Pair {
            source_qpc: x.to_string(),
            capture_qpc: y.to_string(),
            uncertainty_ticks: "1".to_string(),
        };
        let p = 9_007_199_254_740_993;
        let fit = Fit::new(&[pair(p, 12), pair(p + 1000, 2012)], 1000, 2000, 11, 2012).unwrap();
        assert_eq!(fit.map(p + 500), Some(1012));
        assert_eq!(fit.map(p - 1), None);
        assert_eq!(fit.map(p + 1001), None);
        assert!(Fit::new(&[pair(1, 12), pair(1, 22)], 10, 10, 0, 30).is_err());
        assert!(Fit::new(&[pair(1, 12), pair(5, 22)], 10, 10, 0, 30).is_err());
    }
}
