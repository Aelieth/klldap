use crate::instant::Timestamp;
use crate::logging::{
    LogActivity, LogBucket, LogCursor, LogDimension, LogFilter, LogKind, LogRecord,
};
use async_trait::async_trait;
use lldap_domain::types::UserId;
use lldap_domain_model::error::Result;

#[async_trait]
pub trait LogBackendHandler: Send + Sync {
    async fn list_log_events(
        &self,
        filter: LogFilter,
        limit: u32,
        cursor: LogCursor,
    ) -> Result<Vec<LogRecord>>;
    /// One bucket per distinct `group_by` combination, most frequent then newest; none: one total.
    async fn summarize_log_events(
        &self,
        filter: LogFilter,
        group_by: Vec<LogDimension>,
        limit: u32,
    ) -> Result<Vec<LogBucket>>;
    /// Last success and failure among `kinds` (bounded by `since`), and the failures after it.
    async fn log_activity(
        &self,
        actor: &UserId,
        kinds: Vec<LogKind>,
        since: Option<Timestamp>,
    ) -> Result<LogActivity>;
}
