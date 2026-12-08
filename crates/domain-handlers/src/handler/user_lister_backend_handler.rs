use super::{ListedUser, ReadSchemaBackendHandler, UserRequestFilter};
use async_trait::async_trait;
use lldap_domain::types::{UserAndGroups, UserId};
use lldap_domain_model::error::Result;

#[async_trait]
pub trait UserListerBackendHandler: ReadSchemaBackendHandler {
    async fn list_users(
        &self,
        filters: Option<UserRequestFilter>,
        get_groups: bool,
    ) -> Result<Vec<UserAndGroups>>;

    /// In user-id order; a page shorter than `limit` is the last. Without paging: all, per page.
    async fn list_users_after(
        &self,
        after: Option<&UserId>,
        limit: usize,
    ) -> Result<Vec<ListedUser>> {
        let mut users = self.list_users(None, true).await?;
        users.sort_by_key(|entry| entry.user.user_id.clone());
        let later = |entry: &UserAndGroups| after.is_none_or(|after| entry.user.user_id > *after);
        let page = users.iter().filter(|entry| later(entry)).take(limit);
        let listed = |entry: &UserAndGroups| {
            let groups = entry.groups.iter().flatten();
            ListedUser::of(&entry.user, groups.map(|group| &group.display_name))
        };
        Ok(page.map(listed).collect())
    }
}
