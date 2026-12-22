use lldap_domain_handlers::logging::{
    LogEvent, LogSink, NoopLogSink, set_log_sink, set_thread_log_sink,
};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

pub struct RecordingLog {
    events: Mutex<Vec<LogEvent>>,
    only: Option<ThreadId>,
}

impl RecordingLog {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            only: None,
        })
    }

    pub fn take_events(&self) -> Vec<LogEvent> {
        self.events.lock().expect("events").drain(..).collect()
    }
}

impl LogSink for RecordingLog {
    fn record(&self, event: LogEvent) {
        if self
            .only
            .is_some_and(|id| id != std::thread::current().id())
        {
            return;
        }
        self.events.lock().expect("events").push(event);
    }
}

pub struct LogGuard {
    rec: Arc<RecordingLog>,
    thread: bool,
}

impl LogGuard {
    /// Installs the recorder as the process-global sink; the test must be `#[serial]`.
    pub fn install() -> Self {
        let rec = RecordingLog::new();
        set_log_sink(rec.clone());
        Self { rec, thread: false }
    }

    /// This thread's events only, in a slot of this thread: the test needs no `#[serial]`.
    pub fn install_on_this_thread() -> Self {
        let rec = Arc::new(RecordingLog {
            events: Mutex::new(Vec::new()),
            only: Some(std::thread::current().id()),
        });
        set_thread_log_sink(Some(rec.clone()));
        Self { rec, thread: true }
    }

    pub fn recorder(&self) -> &RecordingLog {
        &self.rec
    }
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        match self.thread {
            true => set_thread_log_sink(None),
            false => set_log_sink(Arc::new(NoopLogSink)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_domain_handlers::logging::{LogKind, record};

    #[test]
    fn test_two_threads_with_a_guard_each_keep_only_their_own_events() {
        let logging = |target: &'static str| {
            std::thread::spawn(move || {
                let guard = LogGuard::install_on_this_thread();
                for _ in 0..50 {
                    record(LogKind::UserCreate, Some(target), None);
                    std::thread::yield_now();
                }
                let events = guard.recorder().take_events();
                events.into_iter().map(|e| e.target).collect::<Vec<_>>()
            })
        };
        let (a, b) = (logging("a"), logging("b"));
        assert_eq!(
            (a.join().unwrap(), b.join().unwrap()),
            (
                vec![Some("a".to_owned()); 50],
                vec![Some("b".to_owned()); 50]
            )
        );
    }
}
