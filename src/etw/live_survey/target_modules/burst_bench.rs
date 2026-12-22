use super::*;
#[test]
#[ignore = "local synthetic callback and staging benchmark"]
fn staged_burst() {
    use std::time::Instant;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_HEADER_FLAG_CLASSIC_HEADER, TcpIpGuid,
    };
    if cfg!(debug_assertions) {
        panic!("use --release");
    }
    let mut data = [0u8; 20];
    data[0] = 14;
    let mut event = EVENT_RECORD::default();
    event.EventHeader.ProviderId = TcpIpGuid;
    event.EventHeader.Flags =
        (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER) as u16;
    event.EventHeader.EventDescriptor.Opcode = 10;
    event.EventHeader.EventDescriptor.Version = 2;
    event.UserData = data.as_mut_ptr().cast();
    event.UserDataLength = 20;
    println!();
    for mode in [Buffering::Memory, Buffering::Segmented] {
        for turn in 0..5 {
            let request = serde_json::from_value(json!({
                "processes":[{"pid":14,"creation_filetime":"134000000000000000"}],
                "seconds":1, "event_kinds":["tcp"],"max_rows":mode.rows(),"buffering":mode
            }))
            .unwrap();
            let path = std::env::temp_dir().join(crate::fixture::new_etw_capture_id().unwrap());
            let mut observer = Observer {
                request,
                selection: std::sync::Arc::new(Selection {
                    groups: Vec::new(),
                    by_pid: HashMap::from([(14, 0)]),
                    threads: HashMap::new(),
                }),
                retained: match mode {
                    Buffering::Memory => Retained::new(mode.rows()),
                    Buffering::Segmented => Retained::segmented(mode.rows(), &path).unwrap(),
                },
            };
            let started = Instant::now();
            for i in 1..=24576 {
                event.EventHeader.TimeStamp = i;
                observer.process(&event);
            }
            let elapsed = started.elapsed().as_micros();
            let Retained {
                rows,
                spool,
                counts,
                ..
            } = observer.retained;
            let mut sealed = Batches::finish(spool, rows, 24577).unwrap();
            let drained = started.elapsed().as_micros();
            let mut n = 0;
            sealed
                .visit(|batch| {
                    for row in batch {
                        n += 1;
                        assert_eq!(row.sequence, n);
                    }
                    Ok(())
                })
                .unwrap();
            assert_eq!(counts.retained, n as usize);
            assert_eq!(
                counts.received,
                n as u64
                    + counts.row_budget_dropped
                    + counts.byte_budget_dropped
                    + counts.queue_dropped
            );
            println!(
                "{}",
                json!({"mode":mode,"turn":turn,"counts":counts,"callback_us":elapsed,"drained_us":drained,"readback_us":started.elapsed().as_micros()})
            );
            drop(sealed);
            assert!(!path.exists());
        }
    }
}
