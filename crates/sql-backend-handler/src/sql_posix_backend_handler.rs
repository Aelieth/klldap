use crate::sql_backend_handler::SqlBackendHandler;
use crate::sql_group_backend_handler::POSIX_GROUP_ATTR_PREDICATE;
use crate::sql_migrations::PosixNumberMarks as Marks;
use crate::sql_user_backend_handler::POSIX_USER_ATTR_PREDICATE;
use async_trait::async_trait;
use lldap_domain::types::{
    Attribute, AttributeName, AttributeValue, Cardinality, GroupId, Serialized, UserId,
};
use lldap_domain_handlers::handler::{
    PosixBackendHandler, PosixSettings, SystemConfigBackendHandler,
};
use lldap_domain_handlers::kerberos::require_kdc_ready;
use lldap_domain_handlers::logging::{self, LogKind};
use lldap_domain_model::{
    error::{DomainError, Result},
    model::{self, system_config},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait, Query, query::OnConflict},
};
use tracing::instrument;

#[async_trait]
impl PosixBackendHandler for SqlBackendHandler {
    async fn get_posix_settings(&self) -> Result<PosixSettings> {
        let config = system_config::Entity::find()
            .filter(system_config::Column::Key.eq("posix_settings"))
            .one(&self.sql_pool)
            .await?;

        let json_str = config
            .map(|c| c.value)
            .unwrap_or_else(|| serde_json::to_string(&PosixSettings::default()).unwrap());

        serde_json::from_str(&json_str).map_err(|e| {
            DomainError::InternalError(format!("Failed to parse posix_settings JSON: {}", e))
        })
    }

    async fn set_posix_settings(&self, settings: PosixSettings) -> Result<()> {
        require_kdc_ready()?;
        let json = serde_json::to_string(&settings).map_err(|e| {
            DomainError::InternalError(format!("Failed to serialize posix_settings: {}", e))
        })?;
        self.set_system_config("posix_settings", json).await?;
        self.schema_copy.invalidate();
        Ok(())
    }

    async fn posix_settings_warnings(&self, settings: &PosixSettings) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        let gid = settings.user_gidnumber_start;
        let holder = model::GroupAttributes::find()
            .filter(Expr::cust(POSIX_GROUP_ATTR_PREDICATE))
            .filter(model::GroupAttributesColumn::AttributeName.eq("gidnumber"))
            .filter(model::GroupAttributesColumn::Value.eq(gid.to_string().into_bytes()))
            .find_also_related(model::Group)
            .one(&self.sql_pool)
            .await?;
        if settings.user_gidnumber_assign
            && let Some((_, Some(group))) = holder
        {
            let name = group.display_name;
            warnings.push(format!(
                "The users' default gidNumber {gid} belongs to group {name}"
            ));
        }
        let s = settings;
        for (assign, kind, start, max) in [
            (
                s.user_uidnumber_assign,
                UID_MARK,
                s.user_uidnumber_start,
                s.user_uidnumber_max,
            ),
            (
                s.group_gidnumber_assign,
                GID_MARK,
                s.group_gidnumber_start,
                s.group_gidnumber_max,
            ),
        ] {
            let next = Ord::max(
                read_mark(&self.sql_pool, kind).await?.unwrap_or(0) + 1,
                start,
            );
            if assign && next > max {
                warnings.push(format!(
                    "The next automatic {} would be {next}, above the maximum {max}: numbers once given are not given again",
                    label(kind)
                ));
            }
        }
        Ok(warnings)
    }

    #[instrument(skip(self), level = "info", err)]
    async fn reassign_gid_numbers(&self) -> Result<()> {
        require_kdc_ready()?;
        let settings = self.get_posix_settings().await?;
        self.sql_pool
            .transaction::<_, (), DomainError>(|transaction| {
                Box::pin(async move {
                    if settings.group_gidnumber_assign {
                        let groups = model::Group::find()
                            .order_by_asc(model::groups::Column::CreationDate)
                            .all(transaction)
                            .await?;
                        let mut last = None;
                        for (next_gid, group) in (settings.group_gidnumber_start..)
                            .filter(|n| *n != settings.user_gidnumber_start)
                            .zip(groups.into_iter())
                        {
                            last = Some(next_gid);
                            let gid_value = next_gid.to_string().into_bytes();
                            let attr = model::group_attributes::ActiveModel {
                                group_id: Set(group.group_id),
                                attribute_name: Set(AttributeName::from("gidnumber")),
                                value: Set(Serialized(gid_value)),
                            };
                            model::GroupAttributes::insert(attr)
                                .on_conflict(
                                    OnConflict::columns([
                                        model::group_attributes::Column::GroupId,
                                        model::group_attributes::Column::AttributeName,
                                    ])
                                    .update_column(model::group_attributes::Column::Value)
                                    .to_owned(),
                                )
                                .exec(transaction)
                                .await?;
                            let now = chrono::Utc::now().naive_utc();
                            let update = model::groups::ActiveModel {
                                group_id: Set(group.group_id),
                                modified_date: Set(now),
                                ..Default::default()
                            };
                            update.update(transaction).await?;
                        }
                        let range = (settings.group_gidnumber_start, settings.group_gidnumber_max);
                        if let Some(n) = last {
                            raise_mark(transaction, GID_MARK, Ord::min(n, range.1), range).await?;
                        }
                    } else {
                        model::GroupAttributes::delete_many()
                            .filter(model::group_attributes::Column::AttributeName.eq("gidnumber"))
                            .exec(transaction)
                            .await?;
                    }
                    Ok(())
                })
            })
            .await?;
        logging::record(
            LogKind::PosixChange,
            Some("group gidnumber"),
            Some("reassign"),
        );
        Ok(())
    }

    #[instrument(skip(self), level = "info", err)]
    async fn reassign_user_uid_numbers(&self) -> Result<()> {
        require_kdc_ready()?;
        let settings = self.get_posix_settings().await?;
        self.sql_pool
            .transaction::<_, (), DomainError>(|tx| {
                Box::pin(async move {
                    if settings.user_uidnumber_assign {
                        let users = model::User::find()
                            .order_by_asc(model::users::Column::CreationDate)
                            .all(tx)
                            .await?;
                        let mut last = None;
                        for (next, user) in (settings.user_uidnumber_start..).zip(users.into_iter())
                        {
                            last = Some(next);
                            posix_upsert_user_attribute(
                                tx,
                                user.user_id,
                                "uidnumber",
                                next.to_string().into_bytes(),
                            )
                            .await?;
                        }
                        let range = (settings.user_uidnumber_start, settings.user_uidnumber_max);
                        if let Some(n) = last {
                            raise_mark(tx, UID_MARK, Ord::min(n, range.1), range).await?;
                        }
                    } else {
                        posix_clear_user_attribute(tx, "uidnumber").await?;
                    }
                    Ok(())
                })
            })
            .await?;
        logging::record(
            LogKind::PosixChange,
            Some("user uidnumber"),
            Some("reassign"),
        );
        Ok(())
    }

    #[instrument(skip(self), level = "info", err)]
    async fn reassign_user_gid_numbers(&self) -> Result<()> {
        require_kdc_ready()?;
        let settings = self.get_posix_settings().await?;
        self.sql_pool
            .transaction::<_, (), DomainError>(|tx| {
                Box::pin(async move {
                    if settings.user_gidnumber_assign {
                        // Static assignment: every user gets the same gidNumber from config.
                        let users = model::User::find().all(tx).await?;
                        for user in users {
                            posix_upsert_user_attribute(
                                tx,
                                user.user_id,
                                "gidnumber",
                                settings.user_gidnumber_start.to_string().into_bytes(),
                            )
                            .await?;
                        }
                    } else {
                        posix_clear_user_attribute(tx, "gidnumber").await?;
                    }
                    Ok(())
                })
            })
            .await?;
        logging::record(
            LogKind::PosixChange,
            Some("user gidnumber"),
            Some("reassign"),
        );
        Ok(())
    }

    #[instrument(skip(self), level = "info", err)]
    async fn reassign_user_homedirectories(&self) -> Result<()> {
        require_kdc_ready()?;
        let settings = self.get_posix_settings().await?;
        self.sql_pool
            .transaction::<_, (), DomainError>(|tx| {
                Box::pin(async move {
                    if settings.user_homedirectory_assign {
                        let users = model::User::find().all(tx).await?;
                        for user in users {
                            let home =
                                format!("{}/{}", settings.user_homedirectory_prefix, user.user_id);
                            posix_upsert_user_attribute(
                                tx,
                                user.user_id,
                                "homedirectory",
                                home.into_bytes(),
                            )
                            .await?;
                        }
                    } else {
                        posix_clear_user_attribute(tx, "homedirectory").await?;
                    }
                    Ok(())
                })
            })
            .await?;
        logging::record(
            LogKind::PosixChange,
            Some("user homedirectory"),
            Some("reassign"),
        );
        Ok(())
    }

    #[instrument(skip(self), level = "info", err)]
    async fn reassign_user_loginshells(&self) -> Result<()> {
        require_kdc_ready()?;
        let settings = self.get_posix_settings().await?;
        self.sql_pool
            .transaction::<_, (), DomainError>(|tx| {
                Box::pin(async move {
                    if settings.user_loginshell_assign {
                        let users = model::User::find().all(tx).await?;
                        for user in users {
                            posix_upsert_user_attribute(
                                tx,
                                user.user_id,
                                "loginshell",
                                settings.user_loginshell_default.clone().into_bytes(),
                            )
                            .await?;
                        }
                    } else {
                        posix_clear_user_attribute(tx, "loginshell").await?;
                    }
                    Ok(())
                })
            })
            .await?;
        logging::record(
            LogKind::PosixChange,
            Some("user loginshell"),
            Some("reassign"),
        );
        Ok(())
    }
}

impl SqlBackendHandler {
    pub(crate) async fn get_posix_settings_with_transaction(
        transaction: &impl ConnectionTrait,
    ) -> Result<PosixSettings> {
        let config = system_config::Entity::find()
            .filter(system_config::Column::Key.eq("posix_settings"))
            .one(transaction)
            .await?;

        let json_str = config
            .map(|c| c.value)
            .unwrap_or_else(|| serde_json::to_string(&PosixSettings::default()).unwrap());

        serde_json::from_str(&json_str).map_err(|e| {
            DomainError::InternalError(format!("Failed to parse posix_settings JSON: {}", e))
        })
    }

    pub(crate) async fn next_available_uid_number(
        transaction: &DatabaseTransaction,
        start: i64,
        max: i64,
    ) -> Result<i64> {
        loop {
            let uid = take_above_mark(transaction, UID_MARK, start, max).await?;
            if !Self::is_uidnumber_taken(transaction, uid, None).await? {
                return Ok(uid);
            }
        }
    }

    /// Never gives the users' default gidNumber or a number a user holds as its own.
    pub(crate) async fn next_available_gid_number(
        transaction: &DatabaseTransaction,
        settings: &PosixSettings,
    ) -> Result<i64> {
        let (start, max) = (settings.group_gidnumber_start, settings.group_gidnumber_max);
        loop {
            let gid = take_above_mark(transaction, GID_MARK, start, max).await?;
            let held_by_a_user = model::UserAttributes::find()
                .filter(Expr::cust(POSIX_USER_ATTR_PREDICATE))
                .filter(model::UserAttributesColumn::AttributeName.eq("gidnumber"))
                .filter(model::UserAttributesColumn::Value.eq(gid.to_string().into_bytes()))
                .select_only()
                .column(model::UserAttributesColumn::UserId)
                .into_tuple::<UserId>()
                .one(transaction)
                .await?
                .is_some();
            if gid != settings.user_gidnumber_start
                && !held_by_a_user
                && !Self::is_gidnumber_taken(transaction, gid, None).await?
            {
                return Ok(gid);
            }
        }
    }

    pub(crate) async fn is_uidnumber_taken(
        transaction: &DatabaseTransaction,
        uid: i64,
        except_user: Option<&UserId>,
    ) -> Result<bool> {
        let mut taken = model::UserAttributes::find()
            .filter(Expr::cust(POSIX_USER_ATTR_PREDICATE))
            .filter(model::UserAttributesColumn::AttributeName.eq("uidnumber"))
            .filter(model::UserAttributesColumn::Value.eq(uid.to_string().into_bytes()));
        if let Some(user_id) = except_user {
            taken = taken.filter(model::UserAttributesColumn::UserId.ne(user_id.clone()));
        }
        Ok(taken
            .select_only()
            .column(model::UserAttributesColumn::UserId)
            .into_tuple::<UserId>()
            .one(transaction)
            .await?
            .is_some())
    }

    pub(crate) async fn is_gidnumber_taken(
        transaction: &DatabaseTransaction,
        gid: i64,
        except_group: Option<GroupId>,
    ) -> Result<bool> {
        let mut taken = model::GroupAttributes::find()
            .filter(Expr::cust(POSIX_GROUP_ATTR_PREDICATE))
            .filter(model::GroupAttributesColumn::AttributeName.eq("gidnumber"))
            .filter(model::GroupAttributesColumn::Value.eq(gid.to_string().into_bytes()));
        if let Some(group_id) = except_group {
            taken = taken.filter(model::GroupAttributesColumn::GroupId.ne(group_id));
        }
        Ok(taken
            .select_only()
            .column(model::GroupAttributesColumn::GroupId)
            .into_tuple::<GroupId>()
            .one(transaction)
            .await?
            .is_some())
    }

    /// Rejects group gidNumbers outside 3000..=60000 or held by another group.
    pub(crate) async fn validate_group_posix_numbers(
        transaction: &DatabaseTransaction,
        numbers: &[(String, i64)],
        except_group: Option<GroupId>,
    ) -> Result<()> {
        for (name, value) in numbers.iter().filter(|(name, _)| name == "gidnumber") {
            if *value == 0 {
                return Err(DomainError::Refused(
                    "0 is reserved for root; choose another number.".to_owned(),
                ));
            }
            if !(3000..=60000).contains(value) {
                return Err(DomainError::Refused(format!(
                    "{} must be between 3000 and 60000.",
                    shown_number_name(name)
                )));
            }
            if Self::is_gidnumber_taken(transaction, *value, except_group).await? {
                return Err(DomainError::Refused(format!(
                    "Number {value} is already assigned to another user or group."
                )));
            }
            let s = Self::get_posix_settings_with_transaction(transaction).await?;
            let range = (s.group_gidnumber_start, s.group_gidnumber_max);
            raise_mark(transaction, GID_MARK, *value, range).await?;
        }
        Ok(())
    }

    /// Rejects POSIX ids outside 3000..=60000 and uidNumbers held by another user;
    /// gidNumbers on users may repeat.
    pub(crate) async fn validate_posix_numbers(
        transaction: &DatabaseTransaction,
        numbers: &[(String, i64)],
        except_user: Option<&UserId>,
    ) -> Result<()> {
        for (name, value) in numbers {
            if name != "uidnumber" && name != "gidnumber" {
                continue;
            }
            if *value == 0 {
                return Err(DomainError::Refused(
                    "0 is reserved for root; choose another number.".to_owned(),
                ));
            }
            if !(3000..=60000).contains(value) {
                return Err(DomainError::Refused(format!(
                    "{} must be between 3000 and 60000.",
                    shown_number_name(name)
                )));
            }
            if name == "uidnumber" {
                if Self::is_uidnumber_taken(transaction, *value, except_user).await? {
                    return Err(DomainError::Refused(format!(
                        "Number {value} is already assigned to another user or group."
                    )));
                }
                let s = Self::get_posix_settings_with_transaction(transaction).await?;
                let range = (s.user_uidnumber_start, s.user_uidnumber_max);
                raise_mark(transaction, UID_MARK, *value, range).await?;
            }
        }
        Ok(())
    }

    /// Fills in whichever POSIX attributes the settings auto-assign and the request left out.
    pub(crate) async fn assign_posix_defaults(
        transaction: &DatabaseTransaction,
        settings: &PosixSettings,
        user_id: &UserId,
        attributes: &mut Vec<Attribute>,
    ) -> Result<()> {
        let has = |name: &str| attributes.iter().any(|a| a.name.as_str() == name);
        let mut defaults = Vec::new();
        if settings.user_uidnumber_assign && !has("uidnumber") {
            let next_uid = Self::next_available_uid_number(
                transaction,
                settings.user_uidnumber_start,
                settings.user_uidnumber_max,
            )
            .await?;
            defaults.push(Attribute {
                name: "uidnumber".into(),
                value: AttributeValue::Integer(Cardinality::Singleton(next_uid)),
            });
        }
        if settings.user_gidnumber_assign && !has("gidnumber") {
            defaults.push(Attribute {
                name: "gidnumber".into(),
                value: AttributeValue::Integer(Cardinality::Singleton(
                    settings.user_gidnumber_start,
                )),
            });
        }
        if settings.user_loginshell_assign && !has("loginshell") {
            defaults.push(Attribute {
                name: "loginshell".into(),
                value: AttributeValue::String(Cardinality::Singleton(
                    settings.user_loginshell_default.clone(),
                )),
            });
        }
        if settings.user_homedirectory_assign && !has("homedirectory") {
            defaults.push(Attribute {
                name: "homedirectory".into(),
                value: AttributeValue::String(Cardinality::Singleton(format!(
                    "{}/{}",
                    settings.user_homedirectory_prefix, user_id
                ))),
            });
        }
        attributes.extend(defaults);
        Ok(())
    }
}

pub(crate) fn retired(attributes: &[Attribute], name: &str) -> Vec<String> {
    let number = |a: &Attribute| match a.value {
        AttributeValue::Integer(Cardinality::Singleton(n)) => Some(format!("{name} {n}")),
        _ => None,
    };
    attributes
        .iter()
        .filter(|a| a.name.as_str().eq_ignore_ascii_case(name))
        .filter_map(number)
        .collect()
}

const UID_MARK: &str = "uidnumber";
const GID_MARK: &str = "gidnumber";

/// Raises `kind`'s mark to `n` when `n` is inside the range; a mark never moves down.
async fn raise_mark(
    db: &impl ConnectionTrait,
    kind: &str,
    n: i64,
    (start, max): (i64, i64),
) -> Result<()> {
    if !(start..=max).contains(&n) {
        return Ok(());
    }
    let raise = Query::update()
        .table(Marks::Table)
        .value(Marks::High, n)
        .and_where(Expr::col(Marks::Name).eq(kind))
        .and_where(Expr::col(Marks::High).lt(n))
        .to_owned();
    db.execute_raw(db.get_database_backend().build(&raise))
        .await?;
    Ok(())
}

async fn read_mark(db: &impl ConnectionTrait, kind: &str) -> Result<Option<i64>> {
    let read = Query::select()
        .column(Marks::High)
        .from(Marks::Table)
        .and_where(Expr::col(Marks::Name).eq(kind))
        .to_owned();
    let row = db
        .query_one_raw(db.get_database_backend().build(&read))
        .await?;
    Ok(row.map(|row| row.try_get_by_index(0)).transpose()?)
}

/// Moves the mark first and reads it after, so two servers never take one number.
fn shown_number_name(name: &str) -> &str {
    match name {
        "uidnumber" => "uidNumber",
        "gidnumber" => "gidNumber",
        other => other,
    }
}

fn label(kind: &str) -> &'static str {
    match kind {
        UID_MARK => "uidNumber",
        _ => "gidNumber",
    }
}

pub(crate) async fn take_above_mark(
    transaction: &DatabaseTransaction,
    kind: &str,
    start: i64,
    max: i64,
) -> Result<i64> {
    let label = label(kind);
    if start > max {
        return Err(DomainError::InternalError(format!(
            "{label} start ({start}) > max ({max})"
        )));
    }
    let backend = transaction.get_database_backend();
    let next = Expr::col(Marks::High).add(1);
    let take = Query::update()
        .table(Marks::Table)
        .value(
            Marks::High,
            Expr::case(Expr::expr(next.clone()).lt(start), start).finally(next),
        )
        .and_where(Expr::col(Marks::Name).eq(kind))
        .to_owned();
    transaction.execute_raw(backend.build(&take)).await?;
    let Some(n) = read_mark(transaction, kind).await? else {
        return Err(DomainError::InternalError(format!(
            "No {kind} mark is stored; restart the server to write it"
        )));
    };
    if n > max {
        return Err(DomainError::Refused(format!(
            "No {label} is free in the range. Raise the maximum in the POSIX settings."
        )));
    }
    Ok(n)
}

/// Raises each mark to the highest number in use inside its range; a new mark starts at 0.
pub(crate) async fn seed_number_marks(transaction: &DatabaseTransaction) -> Result<()> {
    let settings = SqlBackendHandler::get_posix_settings_with_transaction(transaction).await?;
    let uids: Vec<Serialized> = model::UserAttributes::find()
        .filter(model::UserAttributesColumn::AttributeName.eq(UID_MARK))
        .all(transaction)
        .await?
        .into_iter()
        .map(|a| a.value)
        .collect();
    let gids: Vec<Serialized> = model::GroupAttributes::find()
        .filter(model::GroupAttributesColumn::AttributeName.eq(GID_MARK))
        .all(transaction)
        .await?
        .into_iter()
        .map(|a| a.value)
        .collect();
    let backend = transaction.get_database_backend();
    let uid_range = (settings.user_uidnumber_start, settings.user_uidnumber_max);
    let gid_range = (settings.group_gidnumber_start, settings.group_gidnumber_max);
    for (kind, values, (start, max)) in [(UID_MARK, uids, uid_range), (GID_MARK, gids, gid_range)] {
        let new = Query::insert()
            .into_table(Marks::Table)
            .columns([Marks::Name, Marks::High])
            .values_panic([kind.into(), 0i64.into()])
            .on_conflict(
                OnConflict::column(Marks::Name)
                    .do_nothing_on([Marks::Name])
                    .to_owned(),
            )
            .to_owned();
        transaction.execute_raw(backend.build(&new)).await?;
        let highest = values
            .iter()
            .filter_map(|v| std::str::from_utf8(&v.0).ok()?.parse::<i64>().ok())
            .filter(|n| (start..=max).contains(n))
            .max();
        if let Some(n) = highest {
            raise_mark(transaction, kind, n, (start, max)).await?;
        }
    }
    Ok(())
}

async fn posix_upsert_user_attribute(
    tx: &DatabaseTransaction,
    user_id: UserId,
    attribute: &str,
    value: Vec<u8>,
) -> Result<()> {
    let attr = model::user_attributes::ActiveModel {
        user_id: Set(user_id.clone()),
        attribute_name: Set(AttributeName::from(attribute)),
        value: Set(Serialized(value)),
    };
    model::UserAttributes::insert(attr)
        .on_conflict(
            OnConflict::columns([
                model::user_attributes::Column::UserId,
                model::user_attributes::Column::AttributeName,
            ])
            .update_column(model::user_attributes::Column::Value)
            .to_owned(),
        )
        .exec(tx)
        .await?;
    model::users::ActiveModel {
        user_id: Set(user_id),
        modified_date: Set(chrono::Utc::now().naive_utc()),
        ..Default::default()
    }
    .update(tx)
    .await?;
    Ok(())
}

async fn posix_clear_user_attribute(tx: &DatabaseTransaction, attribute: &str) -> Result<()> {
    model::UserAttributes::delete_many()
        .filter(model::user_attributes::Column::AttributeName.eq(attribute))
        .exec(tx)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_backend_handler::tests::TestFixture;
    use lldap_domain::requests::{
        CreateGroupRequest, CreateUserRequest, UpdateGroupRequest, UpdateUserRequest,
    };
    use lldap_domain::types::GroupId;
    use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
    use pretty_assertions::assert_eq;

    fn integer(name: &str, value: i64) -> Attribute {
        Attribute {
            name: name.into(),
            value: AttributeValue::Integer(Cardinality::Singleton(value)),
        }
    }

    fn set_attribute(user_id: &str, attribute: Attribute) -> UpdateUserRequest {
        UpdateUserRequest {
            user_id: UserId::new(user_id),
            email: None,
            display_name: None,
            delete_attributes: Vec::new(),
            insert_attributes: vec![attribute],
        }
    }

    async fn attribute_value(fixture: &TestFixture, user_id: &str, name: &str) -> AttributeValue {
        fixture
            .handler
            .get_user_details(&UserId::new(user_id))
            .await
            .unwrap()
            .attributes
            .into_iter()
            .find(|a| a.name.as_str() == name)
            .unwrap_or_else(|| panic!("{user_id} has no {name}"))
            .value
    }

    #[tokio::test]
    async fn test_user_uidnumber_is_unique_ranged_and_resubmittable() {
        let fixture = TestFixture::new().await;
        for _ in 0..2 {
            fixture
                .handler
                .update_user(set_attribute("bob", integer("uidnumber", 3005)))
                .await
                .unwrap();
        }
        assert_eq!(
            attribute_value(&fixture, "bob", "uidnumber").await,
            AttributeValue::Integer(Cardinality::Singleton(3005))
        );
        let err = fixture
            .handler
            .update_user(set_attribute("patrick", integer("uidnumber", 3005)))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already assigned"), "{err}");
        let err = fixture
            .handler
            .update_user(set_attribute("patrick", integer("uidnumber", 70000)))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("between 3000 and 60000"), "{err}");
        let err = fixture
            .handler
            .update_user(set_attribute("patrick", integer("uidnumber", 0)))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("reserved for root"), "{err}");
    }

    #[tokio::test]
    async fn test_a_removed_uidnumber_is_not_given_again_but_may_be_set_by_hand() {
        let fixture = TestFixture::new().await;
        let handler = &fixture.handler;
        let settings = PosixSettings {
            user_uidnumber_assign: true,
            user_uidnumber_start: 3000,
            user_uidnumber_max: 60000,
            ..PosixSettings::default()
        };
        handler.set_posix_settings(settings).await.unwrap();
        let set = set_attribute("bob", integer("uidnumber", 3005));
        handler.update_user(set).await.unwrap();
        let removal = UpdateUserRequest {
            user_id: UserId::new("bob"),
            delete_attributes: vec!["uidnumber".into()],
            ..Default::default()
        };
        handler.update_user(removal).await.unwrap();
        let carol = CreateUserRequest {
            user_id: UserId::new("carol"),
            email: "carol@example.com".into(),
            ..Default::default()
        };
        handler.create_user(carol).await.unwrap();
        let given = attribute_value(&fixture, "carol", "uidnumber").await;
        let above = matches!(given, AttributeValue::Integer(Cardinality::Singleton(n)) if n > 3005);
        assert!(above, "{given:?}");
        let set = set_attribute("patrick", integer("uidnumber", 3005));
        handler.update_user(set).await.unwrap();
        assert_eq!(
            attribute_value(&fixture, "patrick", "uidnumber").await,
            AttributeValue::Integer(Cardinality::Singleton(3005))
        );
    }

    fn set_group_attribute(group_id: GroupId, attribute: Attribute) -> UpdateGroupRequest {
        UpdateGroupRequest {
            group_id,
            display_name: None,
            delete_attributes: Vec::new(),
            insert_attributes: vec![attribute],
        }
    }

    async fn group_gid(fixture: &TestFixture, group_id: GroupId) -> Option<AttributeValue> {
        fixture
            .handler
            .get_group_details(group_id)
            .await
            .unwrap()
            .attributes
            .into_iter()
            .find(|a| a.name.as_str() == "gidnumber")
            .map(|a| a.value)
    }

    #[tokio::test]
    async fn test_group_gidnumber_is_unique_and_ranged_but_may_be_resubmitted() {
        let fixture = TestFixture::new().await;
        for _ in 0..2 {
            fixture
                .handler
                .update_group(set_group_attribute(
                    fixture.groups[0],
                    integer("gidnumber", 45000),
                ))
                .await
                .unwrap();
        }
        assert_eq!(
            group_gid(&fixture, fixture.groups[0]).await,
            Some(AttributeValue::Integer(Cardinality::Singleton(45000)))
        );
        let err = fixture
            .handler
            .update_group(set_group_attribute(
                fixture.groups[1],
                integer("gidnumber", 45000),
            ))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already assigned"), "{err}");
        let err = fixture
            .handler
            .create_group(CreateGroupRequest {
                display_name: "posix".into(),
                attributes: vec![integer("gidnumber", 45000)],
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already assigned"), "{err}");
        let err = fixture
            .handler
            .create_group(CreateGroupRequest {
                display_name: "posix".into(),
                attributes: vec![integer("gidnumber", 70000)],
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("between 3000 and 60000"), "{err}");
    }

    #[tokio::test]
    async fn test_a_number_once_given_is_not_given_again() {
        let fixture = TestFixture::new().await;
        let handler = &fixture.handler;
        let first = PosixSettings {
            user_uidnumber_assign: true,
            user_uidnumber_start: 9990,
            user_uidnumber_max: 10100,
            user_gidnumber_start: 4000,
            group_gidnumber_assign: true,
            group_gidnumber_start: 4000,
            group_gidnumber_max: 4100,
            ..PosixSettings::default()
        };
        handler.set_posix_settings(first.clone()).await.unwrap();
        // Numbers written behind the mark's back, as a server without it would.
        let tx = handler.sql_pool.begin().await.unwrap();
        for (user, uid) in [("bob", "20000"), ("patrick", "10000")] {
            let uid = uid.as_bytes().to_vec();
            posix_upsert_user_attribute(&tx, UserId::new(user), "uidnumber", uid)
                .await
                .unwrap();
        }
        seed_number_marks(&tx).await.unwrap();
        seed_number_marks(&tx).await.unwrap();
        tx.commit().await.unwrap();
        let patrick = UserId::new("patrick");
        let gone = handler.delete_user_outcome(&patrick, false, true).await;
        let create = |id: &str| CreateUserRequest {
            user_id: UserId::new(id),
            email: format!("{id}@example.com").into(),
            ..Default::default()
        };
        handler.create_user(create("u1")).await.unwrap();
        let set = set_attribute("bob", integer("uidnumber", 10050));
        handler.update_user(set).await.unwrap();
        handler.create_user(create("u2")).await.unwrap();
        let set = set_attribute("bob", integer("uidnumber", 20000));
        handler.update_user(set).await.unwrap();
        let set = set_attribute("bob", integer("gidnumber", 4001));
        handler.update_user(set).await.unwrap();
        let group = |name: &str| CreateGroupRequest {
            display_name: name.into(),
            attributes: Vec::new(),
        };
        let g1 = handler.create_group(group("g1")).await.unwrap();
        let sudo = handler.create_group(group("lldap_sudohost")).await.unwrap();
        let held = PosixSettings {
            user_gidnumber_assign: true,
            user_gidnumber_start: 4002,
            group_gidnumber_max: 4002,
            ..first.clone()
        };
        handler.set_posix_settings(held.clone()).await.unwrap();
        let n = |v| AttributeValue::Integer(Cardinality::Singleton(v));
        assert_eq!(
            (
                attribute_value(&fixture, "u1", "uidnumber").await,
                attribute_value(&fixture, "u2", "uidnumber").await,
                group_gid(&fixture, g1).await,
                group_gid(&fixture, sudo).await,
                gone.unwrap().retired,
                handler.posix_settings_warnings(&held).await.unwrap(),
                handler.posix_settings_warnings(&first).await.unwrap(),
                handler.get_posix_settings().await.unwrap(),
            ),
            (
                n(10001),
                n(10051),
                Some(n(4002)),
                None,
                vec!["uidNumber 10000".to_owned()],
                vec![
                    "The users' default gidNumber 4002 belongs to group g1".to_owned(),
                    "The next automatic gidNumber would be 4003, above the maximum 4002: numbers once given are not given again".to_owned(),
                ],
                Vec::new(),
                held,
            )
        );
    }

    #[tokio::test]
    async fn test_create_assigns_the_configured_posix_defaults() {
        let fixture = TestFixture::new().await;
        fixture
            .handler
            .set_posix_settings(PosixSettings {
                user_uidnumber_assign: true,
                user_uidnumber_start: 3000,
                user_uidnumber_max: 3010,
                user_gidnumber_assign: true,
                user_gidnumber_start: 4000,
                user_loginshell_assign: true,
                user_loginshell_default: "/bin/zsh".to_owned(),
                user_homedirectory_assign: true,
                user_homedirectory_prefix: "/home".to_owned(),
                ..PosixSettings::default()
            })
            .await
            .unwrap();
        fixture
            .handler
            .update_user(set_attribute("bob", integer("uidnumber", 3000)))
            .await
            .unwrap();
        fixture
            .handler
            .create_user(CreateUserRequest {
                user_id: UserId::new("posix"),
                email: "posix@example.com".into(),
                display_name: None,
                attributes: vec![integer("gidnumber", 4242)],
            })
            .await
            .unwrap();
        assert_eq!(
            attribute_value(&fixture, "posix", "uidnumber").await,
            AttributeValue::Integer(Cardinality::Singleton(3001))
        );
        assert_eq!(
            attribute_value(&fixture, "posix", "gidnumber").await,
            AttributeValue::Integer(Cardinality::Singleton(4242))
        );
        assert_eq!(
            attribute_value(&fixture, "posix", "loginshell").await,
            AttributeValue::String(Cardinality::Singleton("/bin/zsh".to_owned()))
        );
        assert_eq!(
            attribute_value(&fixture, "posix", "homedirectory").await,
            AttributeValue::String(Cardinality::Singleton("/home/posix".to_owned()))
        );
    }
}
