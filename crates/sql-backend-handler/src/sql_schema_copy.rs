use lldap_schema::PublicSchema;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const SCHEMA_COPY_TTL: Duration = Duration::from_secs(5);

struct CopyState<T> {
    entry: Option<(T, Instant)>,
    generation: u64,
}

pub(crate) struct TtlCopy<T> {
    state: Mutex<CopyState<T>>,
}

pub(crate) type SchemaCopy = TtlCopy<PublicSchema>;
pub(crate) type AllowedOusCopy = TtlCopy<Vec<String>>;

impl<T: Clone> TtlCopy<T> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(CopyState {
                entry: None,
                generation: 0,
            }),
        }
    }

    pub(crate) fn invalidate(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entry = None;
        guard.generation = guard.generation.wrapping_add(1);
    }

    pub(crate) async fn get_or_load<E, F, Fut>(&self, load: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        self.get_or_load_at(Instant::now(), load).await
    }

    async fn get_or_load_at<E, F, Fut>(&self, now: Instant, load: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let gen_before = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((value, stored_at)) = &guard.entry
                && now.saturating_duration_since(*stored_at) < SCHEMA_COPY_TTL
            {
                return Ok(value.clone());
            }
            guard.generation
        };
        let loaded = load().await?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation == gen_before {
            guard.entry = Some((loaded.clone(), now));
        }
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn test_schema_copy_ttl_invalidation_and_error_handling() {
        let copy = SchemaCopy::new();
        let loads = AtomicUsize::new(0);
        let t0 = Instant::now();

        let err: Result<PublicSchema, &str> = copy
            .get_or_load_at(t0, || async {
                loads.fetch_add(1, Ordering::SeqCst);
                Err("db down")
            })
            .await;
        assert_eq!(err, Err("db down"));
        assert_eq!(loads.load(Ordering::SeqCst), 1);

        let load_ok = || async {
            loads.fetch_add(1, Ordering::SeqCst);
            Ok::<_, &str>(PublicSchema::get())
        };
        copy.get_or_load_at(t0, load_ok).await.unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        copy.get_or_load_at(t0 + Duration::from_secs(4), load_ok)
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 2);

        copy.get_or_load_at(t0 + SCHEMA_COPY_TTL, load_ok)
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 3);

        copy.invalidate();
        copy.get_or_load_at(t0 + SCHEMA_COPY_TTL + Duration::from_secs(1), load_ok)
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 4);

        // An invalidation during an in-flight load prevents storing the stale snapshot.
        copy.invalidate();
        copy.get_or_load_at(t0 + Duration::from_secs(7), || async {
            copy.invalidate();
            loads.fetch_add(1, Ordering::SeqCst);
            Ok::<_, &str>(PublicSchema::get())
        })
        .await
        .unwrap();
        copy.get_or_load_at(t0 + Duration::from_secs(7), load_ok)
            .await
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 6);
    }
}
