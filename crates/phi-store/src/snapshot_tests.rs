use super::*;
use std::sync::atomic::AtomicUsize;

#[test]
fn sqlite_progress_handler_interrupts_work_before_the_first_result_row() {
    let db = Connection::open_in_memory().unwrap();
    let control = Control::default();
    configure(&db, &control).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let function_calls = calls.clone();
    let function_control = control.clone();
    db.create_scalar_function(
        "cancel_during_query",
        1,
        FunctionFlags::SQLITE_UTF8,
        move |ctx| {
            if function_calls.fetch_add(1, Ordering::Relaxed) == 500 {
                function_control.cancel();
            }
            ctx.get::<i64>(0)
        },
    )
    .unwrap();
    let result=db.query_row("WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<100000) SELECT sum(cancel_during_query(n)) FROM numbers",[],|r| r.get::<_,i64>(0));
    assert!(matches!(
        Error::from(result.unwrap_err()),
        Error::Incomplete(Incomplete::Interrupted)
    ));
    assert!(calls.load(Ordering::Relaxed) < 100000);
    assert!(matches!(
        control.check(),
        Err(Error::Incomplete(Incomplete::Cancelled))
    ));
}

#[test]
fn cancellable_sink_refuses_completion_after_a_partial_large_asset() {
    struct CancelDuringAsset<'a> {
        control: &'a Control,
        bytes: usize,
    }
    impl Write for CancelDuringAsset<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let written = CancellableSink(self.control).write(bytes)?;
            self.bytes += written;
            if self.bytes > 64 * 1024 {
                self.control.cancel();
            }
            Ok(written)
        }
        fn flush(&mut self) -> io::Result<()> {
            CancellableSink(self.control).flush()
        }
    }
    let control = Control::default();
    let registry = Registry::new(
        1,
        vec![digest::Table {
            id: 1,
            columns: vec![
                digest::Column {
                    id: 1,
                    kind: ValueType::Integer,
                    nullable: false,
                },
                digest::Column {
                    id: 2,
                    kind: ValueType::Blob,
                    nullable: false,
                },
            ],
            primary_key: vec![1],
        }],
    )
    .unwrap();
    let mut sink = CancelDuringAsset {
        control: &control,
        bytes: 0,
    };
    let mut encoder = Encoder::new(&registry, &mut sink).unwrap();
    encoder.begin_table(1, 1).unwrap();
    let asset = vec![3; 1024 * 1024];
    assert!(matches!(
        encoder.row(&[Cell::Integer(1), Cell::Blob(&asset)]),
        Err(digest::Error::Io(_))
    ));
    assert!(matches!(encoder.finish(), Err(digest::Error::Failed)));
    assert!(sink.bytes > 64 * 1024 && sink.bytes < 128 * 1024);
}

#[test]
fn error_classification_never_promotes_transient_read_failure_to_corruption() {
    for code in [
        rusqlite::ffi::SQLITE_IOERR_READ,
        rusqlite::ffi::SQLITE_NOMEM,
        rusqlite::ffi::SQLITE_FULL,
        rusqlite::ffi::SQLITE_CANTOPEN,
    ] {
        let sqlite_error = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            Some("sensitive diagnostic".into()),
        );
        let error = Error::from(sqlite_error);
        assert!(matches!(error, Error::Incomplete(Incomplete::Read)));
        assert!(!format!("{error:?}").contains("sensitive diagnostic"));
    }
    let error = Error::from(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
        Some("unknown cause".into()),
    ));
    assert!(matches!(error, Error::Sqlite { .. }));
}

#[test]
fn configured_connection_refuses_writes_and_uses_file_sorting() {
    let db = Connection::open_in_memory().unwrap();
    configure(&db, &Control::default()).unwrap();
    let error = db
        .execute_batch("CREATE TABLE forbidden(id INTEGER) STRICT")
        .unwrap_err();
    assert_eq!(error.sqlite_error_code(), Some(ErrorCode::ReadOnly));
    assert_eq!(
        db.query_row("PRAGMA temp_store", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("PRAGMA trusted_schema", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("PRAGMA read_uncommitted", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}
