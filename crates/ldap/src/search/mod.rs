pub mod asq;
pub mod compiler;
mod date;
pub mod filters;
pub mod handler;
pub mod results;
pub mod root_dse;
pub mod scope;
pub mod subschema;
pub mod sudo;

pub use handler::{do_asq_search, do_search};
pub use results::{convert_groups_to_ldap_op, convert_users_to_ldap_op};
pub use root_dse::{is_root_dse_request, is_subschema_entry_request, root_dse_response};
pub use scope::{build_ou_entries, get_search_scope, make_ou_entry};
pub use subschema::make_ldap_subschema_entry;

use ldap3_proto::{
    LdapFilter, LdapPartialAttribute, LdapResultCode, LdapSearchScope,
    proto::{LdapDerefAliases, LdapOp, LdapResult, LdapSearchRequest},
};

pub(crate) fn retain_requested_attrs(
    attributes: &mut Vec<LdapPartialAttribute>,
    requested: &[String],
    is_operational: impl Fn(&str) -> bool,
) {
    let has_star = requested.is_empty() || requested.iter().any(|a| a == "*");
    let has_plus = requested.iter().any(|a| a == "+");
    attributes.retain(|attr| {
        requested
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&attr.atype))
            || if is_operational(&attr.atype) {
                has_plus
            } else {
                has_star
            }
    });
}

pub fn make_search_request<S: Into<String>>(
    base: &str,
    filter: LdapFilter,
    attrs: Vec<S>,
) -> LdapSearchRequest {
    LdapSearchRequest {
        base: base.to_string(),
        scope: LdapSearchScope::Subtree,
        aliases: LdapDerefAliases::Never,
        sizelimit: 0,
        timelimit: 0,
        typesonly: false,
        filter,
        attrs: attrs.into_iter().map(Into::into).collect(),
    }
}

pub fn make_search_success() -> LdapOp {
    make_search_error(LdapResultCode::Success, "".to_string())
}

pub fn make_search_error(code: LdapResultCode, message: String) -> LdapOp {
    LdapOp::SearchResultDone(LdapResult {
        code,
        matcheddn: "".to_string(),
        message,
        referral: vec![],
    })
}
