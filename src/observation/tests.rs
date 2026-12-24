use super::*;

fn segment(i: usize, cut: Cut) -> Segment {
    Segment {
        capture_id: format!("etw-{i}"),
        start_qpc: (10 * i + 1).to_string(),
        ready_qpc: (10 * i + 2).to_string(),
        stop_qpc: (10 * i + 7).to_string(),
        coverage_complete: true,
        cut,
    }
}

fn paused() -> State {
    let mut state = State::new();
    state.cut = Cut::Pause;
    state.segmented = true;
    state.stop_qpc = Some(7);
    state.ready_qpc = Some(2);
    state.finish(Ok(segment(0, Cut::Pause)));
    state.session_id = Some("first".into());
    state
}

fn marker(id: &str) -> MarkRequest {
    MarkRequest {
        observation_id: "obs".into(),
        marker_id: id.into(),
        label: None,
    }
}

#[test]
fn pause_retry_keeps_cutoff_and_resume_clears_only_current_window() {
    let mut s = paused();
    s.interrupt(Cut::Pause).unwrap();
    assert_eq!(s.stop_qpc, Some(7));
    assert_eq!(s.status("obs")["gaps"][0]["end_qpc"], Value::Null);
    assert!(s.mark(marker("paused")).is_err());
    s.resume().unwrap();
    assert!(s.resume().is_err());
    assert!(s.interrupt(Cut::Pause).is_err());
    assert!(s.interrupt(Cut::Stop).is_err());
    let status = s.status("obs");
    assert_eq!(status["state"], "starting");
    assert_eq!(status["session_id"], "first");
    assert_eq!(status["segment_index"], 1);
    assert_eq!(status["segments"][0]["capture_id"], "etw-0");
    for key in ["capture_id", "window", "ready_qpc", "stop_qpc"] {
        assert!(status[key].is_null());
    }
    s.finish(Ok(segment(1, Cut::Deadline)));
    assert_eq!(s.status("obs")["state"], "sealed");
    assert_eq!(
        s.status("obs")["gaps"],
        json!([{"start_qpc":"7","end_qpc":"12","reason":"pause_until_ready"}])
    );
    assert!(s.resume().is_err());
}

#[test]
fn restart_failure_preserves_seals_and_marker_durability() {
    let mut s = paused();
    s.markers.push(Marker {
        segment_index: 0,
        marker_id: "begin".into(),
        label: None,
        qpc: "3".into(),
    });
    s.resume().unwrap();
    let retry = s.mark(marker("begin")).unwrap();
    assert_eq!(retry["persistence"], "sealed");
    assert_eq!(retry["marker"]["qpc"], "3");
    s.phase = Phase::Recording;
    assert_eq!(
        s.mark(marker("second")).unwrap()["marker"]["segment_index"],
        1
    );
    s.finish(Err(io::Error::other("synthetic seal error")));
    assert_eq!(s.mark(marker("begin")).unwrap(), retry);
    assert_eq!(s.mark(marker("second")).unwrap()["persistence"], "unsealed");
    let status = s.status("obs");
    assert_eq!(status["state"], "failed");
    assert_eq!(status["session_id"], "first");
    assert_eq!(status["segments"][0]["capture_id"], "etw-0");
    assert!(s.resume().is_err());
}

#[test]
fn stop_during_pause_drain_or_seal_does_not_restart() {
    for phase in [Phase::Pausing, Phase::Sealing] {
        let mut s = State::new();
        s.phase = phase;
        s.cut = Cut::Pause;
        s.stop_qpc = Some(7);
        s.interrupt(Cut::Stop).unwrap();
        s.interrupt(Cut::Stop).unwrap();
        assert_eq!(s.stop_qpc, Some(7));
        s.finish(Ok(segment(0, Cut::Pause)));
        assert_eq!(s.status("obs")["state"], "sealed");
        assert!(s.resume().is_err());
    }
}

#[test]
fn eof_never_reopens_a_segment() {
    let mut s = paused();
    s.resume().unwrap();
    s.interrupt(Cut::Closed).unwrap();
    s.finish(Ok(segment(1, Cut::Closed)));
    assert_eq!(s.status("obs")["state"], "closed");
    assert!(!s.status("obs")["segments"][1]["capture_id"].is_null());
    assert!(s.resume().is_err());
}

#[test]
fn segment_limit_leaves_final_pause_stoppable() {
    let mut s = paused();
    for index in 1..MAX_SEGMENTS {
        s.resume().unwrap();
        s.cut = Cut::Pause;
        s.finish(Ok(segment(index, Cut::Pause)));
    }
    assert!(s.resume().is_err());
    assert_eq!(s.segments.len(), MAX_SEGMENTS);
    s.interrupt(Cut::Stop).unwrap();
    assert!(s.cut == Cut::Stop);
}

#[test]
fn publication_failure_keeps_previous_snapshot_and_current_capture() {
    let mut s = paused();
    s.resume().unwrap();
    s.finish(Ok(segment(1, Cut::Deadline)));
    // The configured evidence root is always absolute. This is rejected before any I/O.
    s.publish(Path::new(""), "observation-1");
    let status = s.status("obs");
    assert_eq!(status["state"], "failed");
    assert_eq!(status["session_id"], "first");
    assert_eq!(status["capture_id"], "etw-1");
    assert_eq!(status["segments"][0]["capture_id"], "etw-0");
    assert_eq!(status["segments"][1]["capture_id"], "etw-1");
}

#[test]
fn eof_during_restart_keeps_previous_seal() {
    let mut s = paused();
    s.resume().unwrap();
    s.interrupt(Cut::Closed).unwrap();
    s.finish(Err(io::Error::other("client closed during startup")));
    let status = s.status("obs");
    assert_eq!(status["state"], "closed");
    assert_eq!(status["session_id"], "first");
    assert_eq!(status["segments"][0]["capture_id"], "etw-0");
    assert_eq!(status["gaps"][0]["reason"], "closed");
}
