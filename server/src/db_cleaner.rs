use crate::sql_tables::DbConnection;
use cron::Schedule;
use lldap_domain_model::model::{
    self, JwtRefreshStorageColumn, JwtStorageColumn, PasswordResetTokensColumn,
};
use lldap_kerberos::embedded::EmbeddedKerberos;
use lldap_sql_backend_handler::{LogRetention, enforce_log_retention};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use std::{str::FromStr, sync::Arc, time::Duration};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, instrument};

pub struct Scheduler {
    schedule: Schedule,
    sql_pool: DbConnection,
    log_retention: LogRetention,
    realm: Option<Arc<EmbeddedKerberos>>,
}

pub struct SchedulerHandle {
    task: JoinHandle<()>,
}

impl SchedulerHandle {
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

impl Scheduler {
    pub fn new(
        cron_expression: &str,
        sql_pool: DbConnection,
        log_retention: LogRetention,
        realm: Option<Arc<EmbeddedKerberos>>,
    ) -> Self {
        let schedule = Schedule::from_str(cron_expression).unwrap();
        Self {
            schedule,
            sql_pool,
            log_retention,
            realm,
        }
    }

    pub fn start(self, mut stop: watch::Receiver<bool>) -> SchedulerHandle {
        let task = tokio::spawn(async move {
            info!("DB Cleanup Cron started");
            loop {
                if *stop.borrow() {
                    break;
                }
                let wait = self.duration_until_next();
                tokio::select! {
                    biased;
                    stopping = async { stop.wait_for(|stopping| *stopping).await.is_ok() } => {
                        if stopping {
                            break;
                        }
                        tokio::time::sleep(wait).await;
                    }
                    () = tokio::time::sleep(wait) => {}
                }
                if *stop.borrow() {
                    break;
                }
                Self::cleanup_db(
                    self.sql_pool.clone(),
                    self.log_retention,
                    self.realm.clone(),
                )
                .await;
            }
            info!("DB Cleanup stopped");
        });
        SchedulerHandle { task }
    }

    #[instrument(skip_all)]
    async fn cleanup_db(
        sql_pool: DbConnection,
        log_retention: LogRetention,
        realm: Option<Arc<EmbeddedKerberos>>,
    ) {
        if let Err(e) = model::JwtRefreshStorage::delete_many()
            .filter(JwtRefreshStorageColumn::ExpiryDate.lt(chrono::Utc::now().naive_utc()))
            .exec(&sql_pool)
            .await
        {
            error!("DB error while cleaning up JWT refresh tokens: {}", e);
        }
        if let Err(e) = model::JwtStorage::delete_many()
            .filter(JwtStorageColumn::ExpiryDate.lt(chrono::Utc::now().naive_utc()))
            .exec(&sql_pool)
            .await
        {
            error!("DB error while cleaning up JWT storage: {}", e);
        };
        if let Err(e) = model::PasswordResetTokens::delete_many()
            .filter(PasswordResetTokensColumn::ExpiryDate.lt(chrono::Utc::now().naive_utc()))
            .exec(&sql_pool)
            .await
        {
            error!("DB error while cleaning up password reset tokens: {}", e);
        };
        if let Err(e) = enforce_log_retention(&sql_pool, log_retention).await {
            error!("DB error while trimming the logs table: {}", e);
        }
        if let Some(realm) = realm
            && let Err(e) = realm.purge_old_keys().await
        {
            error!("{e:#}");
        }
    }

    fn duration_until_next(&self) -> Duration {
        let now = chrono::Utc::now();
        let next = self.schedule.upcoming(chrono::Utc).next().unwrap();
        let duration_until = next.signed_duration_since(now);
        duration_until.to_std().unwrap_or(Duration::ZERO)
    }
}
