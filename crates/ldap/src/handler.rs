use crate::{
    compare,
    core::{
        error::{LdapError, LdapResult},
        utils::LdapInfo,
    },
    create, delete,
    dn::internal_ou_to_ldap_rdn_chain,
    modify,
    password::{self, do_password_modification},
    registry::{self, Extension, Refusal},
    search::{
        asq::{AsqDecision, asq_response_control, parse_asq},
        is_root_dse_request, is_subschema_entry_request, make_ldap_subschema_entry,
        make_search_error, make_search_request, make_search_success, root_dse_response,
    },
};
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{
    LdapAddRequest, LdapBindCred, LdapBindRequest, LdapBindResponse, LdapCompareRequest,
    LdapExtendedRequest, LdapExtendedResponse, LdapFilter, LdapModifyRequest, LdapMsg, LdapOp,
    LdapPartialAttribute, LdapPasswordModifyRequest, LdapResult as LdapResultOp, LdapResultCode,
    LdapSearchRequest, OID_PASSWORD_MODIFY,
};
use lldap_access_control::AccessControlledBackendHandler;
use lldap_auth::access_control::ValidationResults;
use lldap_domain::types::UserId;
use lldap_domain_handlers::enforcement::door_read;
use lldap_domain_handlers::handler::{BackendHandler, LoginHandler, SessionRefusal, SessionUse};
use lldap_domain_handlers::logging::{self, LogKind, NO_PASSWORD, RequestMeta, with_request};
use lldap_mfa::without_password;
use lldap_opaque_handler::OpaqueHandler;
use lldap_schema::PublicSchema;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use tracing::{debug, instrument};
use zeroize::Zeroize;

use super::delete::make_del_response;

const MAX_PAGED_SEARCHES: usize = 4;
const MAX_PAGED_ENTRIES: usize = 10_000;
const REBIND_PASSWORD_CHANGED: &str = "Password has changed; bind again";
const REBIND_ACCOUNT_DISABLED: &str = "Account disabled; bind again";
const REBIND_USER_GONE: &str = "User no longer exists; bind again";
const REBIND_REQUIRED_NOTICE: &str = "Re-authentication required; closing connection";

enum BindState {
    Anonymous,
    Bound {
        user: UserId,
        bound_at: chrono::NaiveDateTime,
    },
    RebindRequired(UserId),
}

struct PagedSearch {
    remaining: VecDeque<LdapOp>,
    total: i64,
    final_code: LdapResultCode,
    final_message: String,
    owner: Option<(UserId, bool)>,
    asq: bool,
}

pub(crate) fn make_add_response(code: LdapResultCode, message: String) -> LdapOp {
    LdapOp::AddResponse(LdapResultOp {
        code,
        matcheddn: "".to_string(),
        message,
        referral: vec![],
    })
}

pub(crate) fn make_extended_response(code: LdapResultCode, message: String) -> LdapOp {
    LdapOp::ExtendedResponse(LdapExtendedResponse {
        res: LdapResultOp {
            code,
            matcheddn: "".to_string(),
            message,
            referral: vec![],
        },
        name: None,
        value: None,
    })
}

pub(crate) fn make_modify_response(code: LdapResultCode, message: String) -> LdapOp {
    LdapOp::ModifyResponse(LdapResultOp {
        code,
        matcheddn: "".to_string(),
        message,
        referral: vec![],
    })
}

pub struct LdapHandler<Backend> {
    state: BindState,
    backend_handler: AccessControlledBackendHandler<Backend>,
    ldap_info: &'static LdapInfo,
    session_uuid: uuid::Uuid,
    peer: Option<IpAddr>,
    secure: bool,
    tls_required: bool,
    paged: HashMap<Vec<u8>, PagedSearch>,
    next_cookie: u64,
}

impl<Backend> LdapHandler<Backend> {
    pub fn session_uuid(&self) -> &uuid::Uuid {
        &self.session_uuid
    }

    /// Whether the connection is TLS, and whether a bind or a password write needs TLS here.
    pub fn set_transport(&mut self, secure: bool, tls_required: bool) {
        self.secure = secure;
        self.tls_required = tls_required;
    }

    pub fn is_secure(&self) -> bool {
        self.secure
    }

    pub fn rebind_required(&self) -> bool {
        matches!(self.state, BindState::RebindRequired(_))
    }

    fn actor(&self) -> Option<UserId> {
        match &self.state {
            BindState::Bound { user, .. } | BindState::RebindRequired(user) => Some(user.clone()),
            BindState::Anonymous => None,
        }
    }

    fn bound_credentials(&self) -> Option<(&UserId, chrono::NaiveDateTime)> {
        match &self.state {
            BindState::Bound { user, bound_at } => Some((user, *bound_at)),
            BindState::Anonymous | BindState::RebindRequired(_) => None,
        }
    }

    /// After StartTLS the session is secure and anonymous (RFC 4513 4).
    pub fn upgraded(&mut self) {
        self.state = BindState::Anonymous;
        self.paged.clear();
        self.secure = true;
    }
}

impl<Backend: LoginHandler> LdapHandler<Backend> {
    pub fn get_login_handler(&self) -> &(impl LoginHandler + use<Backend>) {
        self.backend_handler.unsafe_get_handler()
    }
}

impl<Backend: OpaqueHandler> LdapHandler<Backend> {
    pub fn get_opaque_handler(&self) -> &(impl OpaqueHandler + use<Backend>) {
        self.backend_handler.unsafe_get_handler()
    }
}

enum Credentials<'s> {
    Bound(&'s UserId, chrono::NaiveDateTime),
    Unbound(Vec<LdapOp>),
}

impl<Backend: BackendHandler + LoginHandler + OpaqueHandler> LdapHandler<Backend> {
    pub fn new(
        backend_handler: AccessControlledBackendHandler<Backend>,
        ldap_info: &'static LdapInfo,
        session_uuid: uuid::Uuid,
        peer: Option<IpAddr>,
    ) -> Self {
        Self {
            state: BindState::Anonymous,
            backend_handler,
            ldap_info,
            session_uuid,
            peer,
            secure: false,
            tls_required: false,
            paged: HashMap::new(),
            next_cookie: 0,
        }
    }

    #[cfg(test)]
    pub fn new_for_tests(backend_handler: Backend, ldap_base_dn: &str) -> Self {
        Self::new(
            AccessControlledBackendHandler::new(backend_handler),
            Box::leak(Box::new(
                LdapInfo::new(ldap_base_dn, Vec::new(), Vec::new()).unwrap(),
            )),
            uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            Some(std::net::Ipv4Addr::LOCALHOST.into()),
        )
    }

    fn get_credentials(&self) -> Credentials<'_> {
        match self.bound_credentials() {
            Some((user, bound_at)) => Credentials::Bound(user, bound_at),
            None => Credentials::Unbound(vec![make_extended_response(
                LdapResultCode::InsufficentAccessRights,
                "No user currently bound".to_string(),
            )]),
        }
    }

    /// The bound user's rights now, from the one authoriser: read at each operation, never kept.
    async fn rights(
        &self,
        user: &UserId,
        bound_at: chrono::NaiveDateTime,
    ) -> LdapResult<ValidationResults> {
        let refused = |refusal: SessionRefusal| {
            let (code, message) = match &refusal {
                SessionRefusal::PasswordChanged => {
                    logging::record_failure(LogKind::AccessDenied, None, refusal.detail());
                    (
                        LdapResultCode::StrongerAuthRequired,
                        REBIND_PASSWORD_CHANGED.to_owned(),
                    )
                }
                SessionRefusal::Disabled => {
                    logging::record_failure(LogKind::AccessDenied, None, refusal.detail());
                    (
                        LdapResultCode::StrongerAuthRequired,
                        REBIND_ACCOUNT_DISABLED.to_owned(),
                    )
                }
                SessionRefusal::Gone => {
                    logging::record_failure(LogKind::AccessDenied, None, refusal.detail());
                    (
                        LdapResultCode::StrongerAuthRequired,
                        REBIND_USER_GONE.to_owned(),
                    )
                }
                SessionRefusal::Unreadable(_) => {
                    (LdapResultCode::Unavailable, refusal.detail().to_owned())
                }
                SessionRefusal::Ended => (
                    LdapResultCode::InsufficentAccessRights,
                    refusal.detail().to_owned(),
                ),
            };
            LdapError { code, message }
        };
        let session = SessionUse {
            made: Some(bound_at),
            token: None,
        };
        let found = self.backend_handler.authorise(user, session).await;
        found.map(|(_, rights)| rights).map_err(refused)
    }

    async fn bound_rights(&self) -> LdapResult<ValidationResults> {
        let (user, bound_at) = self.bound_credentials().ok_or_else(|| LdapError {
            code: LdapResultCode::InsufficentAccessRights,
            message: "No user currently bound".to_string(),
        })?;
        self.rights(user, bound_at).await
    }

    pub async fn do_search_or_dse(&self, request: &LdapSearchRequest) -> LdapResult<Vec<LdapOp>> {
        let (ops, _) = self.do_search_or_dse_with_owner(request, false).await?;
        Ok(ops)
    }

    async fn do_search_or_dse_with_owner(
        &self,
        request: &LdapSearchRequest,
        asq: bool,
    ) -> LdapResult<(Vec<LdapOp>, Option<(UserId, bool)>)> {
        if !asq && is_root_dse_request(request) {
            debug!("rootDSE request");
            return Ok((
                vec![
                    root_dse_response(&self.ldap_info.base_dn_str, self.ldap_info.starttls),
                    make_search_success(),
                ],
                None,
            ));
        } else if !asq && is_subschema_entry_request(request) {
            debug!("Schema request");
            let rights = self.bound_rights().await?;
            let read_all = rights.can_read_all();
            return Ok((
                vec![
                    make_ldap_subschema_entry(
                        crate::schema::get_schema_manager(),
                        &self.ldap_info.base_dn_str,
                    ),
                    make_search_success(),
                ],
                Some((rights.user, read_all)),
            ));
        }
        let rights = self.bound_rights().await?;
        let owner = (rights.user.clone(), rights.can_read_all());
        let ops = self.do_search_with_rights(&rights, request, asq).await?;
        Ok((ops, Some(owner)))
    }

    #[instrument(skip_all, level = "debug")]
    async fn do_search(&self, request: &LdapSearchRequest) -> LdapResult<Vec<LdapOp>> {
        let user_info = self.bound_rights().await?;
        self.do_search_with_rights(&user_info, request, false).await
    }

    async fn do_search_with_rights(
        &self,
        user_info: &ValidationResults,
        request: &LdapSearchRequest,
        asq: bool,
    ) -> LdapResult<Vec<LdapOp>> {
        let backend_handler = self
            .backend_handler
            .get_user_restricted_lister_handler(user_info);

        let allowed_ous = self
            .backend_handler
            .unsafe_get_handler()
            .get_allowed_ous()
            .await
            .unwrap_or_else(|_| vec!["people".to_string(), "groups".to_string()]);

        debug!(?request.base, ?request.scope, asq, "Handler calling search");
        if asq {
            crate::search::do_asq_search(&backend_handler, self.ldap_info, request, &allowed_ous)
                .await
        } else {
            crate::search::do_search(&backend_handler, self.ldap_info, request, &allowed_ous).await
        }
    }

    #[instrument(skip_all, level = "debug", fields(dn = %request.dn))]
    pub async fn do_bind(&mut self, request: &LdapBindRequest) -> Vec<LdapOp> {
        // RFC 4513 4: a Bind moves the session to anonymous; only a successful one leaves it.
        self.state = BindState::Anonymous;
        self.paged.clear();
        let started_at = chrono::Utc::now().naive_utc();
        let (code, message) = match self.authenticate(request).await {
            Ok(user_id) => {
                self.state = BindState::Bound {
                    user: user_id,
                    bound_at: started_at,
                };
                (LdapResultCode::Success, "".to_string())
            }
            Err(err) => (err.code, err.message),
        };
        vec![LdapOp::BindResponse(LdapBindResponse {
            res: LdapResultOp {
                code,
                matcheddn: "".to_string(),
                message,
                referral: vec![],
            },
            saslcreds: None,
        })]
    }

    // A known user bound under the wrong OU is refused before any password work, so the
    // login handler never records a success for a bind the server rejects.
    async fn authenticate(&self, request: &LdapBindRequest) -> LdapResult<UserId> {
        let (user_id, password) = password::parse_bind_request(self.ldap_info, request)
            .inspect_err(|err| {
                logging::record_as(
                    None,
                    LogKind::Bind,
                    (!request.dn.is_empty()).then_some(request.dn.as_str()),
                    false,
                    Some(&err.message),
                );
            })?;
        // RFC 4513 5.1.2: refused before the name is looked up, so every name gets one answer.
        if without_password(password) {
            logging::record_as(
                Some(&user_id),
                LogKind::Bind,
                None,
                false,
                Some(NO_PASSWORD),
            );
            return Err(LdapError {
                code: LdapResultCode::UnwillingToPerform,
                message: "a bind with a name needs a password".to_owned(),
            });
        }
        let inner = self.backend_handler.unsafe_get_handler();
        if let Ok(user) = door_read(inner.get_user_details(&user_id)).await {
            let stored_ou = crate::attributes::get_user_ou(&user);
            let provided_ou =
                match crate::dn::parse_distinguished_name(&request.dn.to_ascii_lowercase()) {
                    Ok(parts) => crate::dn::get_internal_ou_from_dn_parts(&parts),
                    Err(_) => String::new(),
                };
            if !provided_ou.eq_ignore_ascii_case(&stored_ou) {
                debug!(
                    "Bind rejected - OU mismatch: provided='{}', stored='{}'",
                    provided_ou, stored_ou
                );
                logging::record_as(
                    Some(&user_id),
                    LogKind::Bind,
                    None,
                    false,
                    Some("ou mismatch"),
                );
                return Err(LdapError {
                    code: LdapResultCode::InvalidCredentials,
                    message: "".to_string(),
                });
            }
        }
        // Wrong passwords and unknown users are recorded by the login handler itself.
        password::bind(self.get_login_handler(), user_id, password).await
    }

    #[instrument(skip_all, level = "debug")]
    async fn do_extended_request(&self, request: &LdapExtendedRequest) -> Vec<LdapOp> {
        match registry::extension(&request.name, self.ldap_info.starttls) {
            Some(Extension::PasswordModify) => match LdapPasswordModifyRequest::try_from(request)
                .map(password::PasswordModify::from)
            {
                Ok(password_request) => {
                    let credentials = match self.bound_rights().await {
                        Ok(rights) => rights,
                        Err(e) => return vec![make_extended_response(e.code, e.message)],
                    };
                    do_password_modification(
                        &credentials,
                        self.ldap_info,
                        &self.backend_handler,
                        self.get_opaque_handler(),
                        self.get_login_handler(),
                        password_request,
                    )
                    .await
                    .unwrap_or_else(|e: LdapError| vec![make_extended_response(e.code, e.message)])
                }
                Err(e) => vec![make_extended_response(
                    LdapResultCode::ProtocolError,
                    format!("Error while parsing password modify request: {e:#?}"),
                )],
            },
            Some(Extension::WhoAmI) => {
                let credentials = match self.bound_rights().await {
                    Ok(rights) => rights,
                    Err(e) => return vec![make_extended_response(e.code, e.message)],
                };
                let user_id = credentials.user.clone();

                let backend = self.backend_handler.unsafe_get_handler();

                let user_filter = LdapFilter::Equality("uid".to_string(), user_id.to_string());
                let users = crate::search::get_user_list(
                    self.ldap_info,
                    &user_filter,
                    false,
                    &self.ldap_info.base_dn_str,
                    backend,
                    PublicSchema::shared(),
                )
                .await
                .unwrap_or_default();

                let user_ou = if let Some(uag) = users.first() {
                    crate::attributes::get_user_ou(&uag.user)
                } else {
                    crate::dn::DEFAULT_PRIMARY_USER_OU.to_string()
                };

                let rdn_chain = internal_ou_to_ldap_rdn_chain(&user_ou);
                let ou_part: String = rdn_chain
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, v))
                    .collect::<Vec<_>>()
                    .join(",");

                let authz_id = if ou_part.is_empty() {
                    format!("dn:uid={},{}", user_id, self.ldap_info.base_dn_str)
                } else {
                    format!(
                        "dn:uid={},{},{}",
                        user_id, ou_part, self.ldap_info.base_dn_str
                    )
                };

                vec![make_extended_response(LdapResultCode::Success, authz_id)]
            }
            Some(Extension::StartTls) | None => {
                let (code, message) = Refusal::Extension(&request.name).answer();
                vec![make_extended_response(code, message)]
            }
        }
    }

    #[instrument(skip_all, level = "debug", fields(dn = %request.dn))]
    pub async fn do_modify_request(&self, request: &LdapModifyRequest) -> Vec<LdapOp> {
        let credentials = match self.get_credentials() {
            Credentials::Bound(user, bound_at) => match self.rights(user, bound_at).await {
                Ok(rights) => rights,
                Err(e) => return vec![make_modify_response(e.code, e.message)],
            },
            Credentials::Unbound(err) => return err,
        };
        modify::handle_modify_request(
            self.get_opaque_handler(),
            &self.backend_handler,
            self.ldap_info,
            &credentials,
            request,
        )
        .await
        .unwrap_or_else(|e: LdapError| vec![make_modify_response(e.code, e.message)])
    }

    pub(crate) async fn answer_and_wipe(&self, ldap_op: &mut LdapOp) -> Vec<LdapOp> {
        let ldap_op = WipePasswords(ldap_op);
        match &mut *ldap_op.0 {
            LdapOp::AddRequest(request) => self
                .create_user_or_group(request)
                .await
                .unwrap_or_else(|e: LdapError| vec![make_add_response(e.code, e.message)]),
            LdapOp::ModifyRequest(request) => self.do_modify_request(request).await,
            LdapOp::ExtendedRequest(request) => self.do_extended_request(request).await,
            op => unsupported(op),
        }
    }

    pub(crate) async fn bind_and_wipe(&mut self, ldap_op: &mut LdapOp) -> Vec<LdapOp> {
        let ldap_op = WipePasswords(ldap_op);
        match &*ldap_op.0 {
            LdapOp::BindRequest(request) => self.do_bind(request).await,
            op => unsupported(op),
        }
    }

    #[instrument(skip_all, level = "debug")]
    pub async fn create_user_or_group(
        &self,
        request: &mut LdapAddRequest,
    ) -> LdapResult<Vec<LdapOp>> {
        let rights = match self.bound_credentials() {
            Some((user, bound_at)) => Some(self.rights(user, bound_at).await?),
            None => None,
        };
        let backend_handler = rights
            .as_ref()
            .and_then(|u| self.backend_handler.get_admin_handler(u))
            .ok_or_else(|| LdapError {
                code: LdapResultCode::InsufficentAccessRights,
                message: "Unauthorized write".to_string(),
            })?;
        create::create_user_or_group(backend_handler, self.ldap_info, request).await
    }

    #[instrument(skip_all, level = "debug")]
    pub async fn delete_user_or_group(&self, request: String) -> LdapResult<Vec<LdapOp>> {
        let rights = match self.bound_credentials() {
            Some((user, bound_at)) => Some(self.rights(user, bound_at).await?),
            None => None,
        };
        let backend_handler = rights
            .as_ref()
            .and_then(|u| self.backend_handler.get_admin_handler(u))
            .ok_or_else(|| LdapError {
                code: LdapResultCode::InsufficentAccessRights,
                message: "Unauthorized write".to_string(),
            })?;
        delete::delete_user_or_group(backend_handler, self.ldap_info, request).await
    }

    #[instrument(skip_all, level = "debug")]
    pub async fn do_compare(&self, request: LdapCompareRequest) -> LdapResult<Vec<LdapOp>> {
        let req = make_search_request::<String>(
            &self.ldap_info.base_dn_str,
            LdapFilter::Equality("dn".to_string(), request.dn.to_string()),
            vec![request.atype.clone()],
        );
        compare::compare(
            request,
            self.do_search(&req).await?,
            &self.ldap_info.base_dn_str,
        )
    }

    pub async fn handle_ldap_message(&mut self, ldap_op: LdapOp) -> Option<Vec<LdapOp>> {
        self.handle_request(ldap_op, &[]).await
    }

    pub async fn handle_request(
        &mut self,
        ldap_op: LdapOp,
        critical: &[String],
    ) -> Option<Vec<LdapOp>> {
        self.answer_with_controls(ldap_op, &[], critical, None)
            .await
            .map(|(ops, _)| ops)
    }

    pub async fn handle_message(
        &mut self,
        mut msg: LdapMsg,
        critical: &[String],
    ) -> (Vec<LdapMsg>, bool) {
        let was_rebind = self.rebind_required();
        if was_rebind && !matches!(msg.op, LdapOp::BindRequest(_) | LdapOp::UnbindRequest) {
            drop(WipePasswords(&mut msg.op));
            self.state = BindState::Anonymous;
            self.paged.clear();
            return (
                vec![notice_of_disconnection(
                    LdapResultCode::StrongerAuthRequired,
                    REBIND_REQUIRED_NOTICE.to_owned(),
                )],
                true,
            );
        }
        let Some((ops, mut done_ctrl)) = self
            .answer_with_controls(msg.op, &msg.ctrl, critical, None)
            .await
        else {
            return (vec![], true);
        };
        let mut messages: Vec<LdapMsg> = ops
            .into_iter()
            .map(|op| {
                let ctrl = if matches!(op, LdapOp::SearchResultDone(_)) {
                    std::mem::take(&mut done_ctrl)
                } else {
                    vec![]
                };
                LdapMsg {
                    msgid: msg.msgid,
                    op,
                    ctrl,
                }
            })
            .collect();
        if was_rebind && !matches!(self.state, BindState::Bound { .. }) {
            messages.push(notice_of_disconnection(
                LdapResultCode::StrongerAuthRequired,
                REBIND_REQUIRED_NOTICE.to_owned(),
            ));
            return (messages, true);
        }
        (messages, false)
    }

    /// A bind whose version is not 3, read by the server's frame reader: refused with protocolError
    /// (RFC 4511 4.2.2) after the checks every request gets; the session is anonymous after it.
    pub async fn refuse_bind_version(
        &mut self,
        name: String,
        version: i64,
        critical: &[String],
    ) -> Vec<LdapOp> {
        let bind = LdapOp::BindRequest(LdapBindRequest {
            dn: name,
            cred: LdapBindCred::Simple(String::new()),
        });
        let refusal = Some(Refusal::Version(version).answer());
        self.answer_with_controls(bind, &[], critical, refusal)
            .await
            .map(|(ops, _)| ops)
            .unwrap_or_default()
    }

    fn next_cookie(&mut self) -> Vec<u8> {
        self.next_cookie = self.next_cookie.wrapping_add(1).max(1);
        self.next_cookie.to_be_bytes().to_vec()
    }

    async fn handle_search(
        &mut self,
        request: &LdapSearchRequest,
        controls: &[LdapControl],
    ) -> (Vec<LdapOp>, Vec<LdapControl>) {
        if request.sizelimit < 0 {
            return (
                vec![make_search_error(
                    LdapResultCode::ProtocolError,
                    "Negative size limit".to_owned(),
                )],
                vec![],
            );
        }
        let asq = match parse_asq(controls, &request.scope) {
            Ok(AsqDecision::Serve) => true,
            Ok(AsqDecision::None) => false,
            Err(e) => return (vec![make_search_error(e.code, e.message)], vec![]),
        };
        let Some((size, cookie)) = paged_control(controls) else {
            return match self.do_search_or_dse_with_owner(request, asq).await {
                Ok((raw_ops, _)) => {
                    let (mut ops, code, message) = apply_size_limit(raw_ops, request.sizelimit);
                    let ctrl = if matches!(
                        code,
                        LdapResultCode::Success | LdapResultCode::SizeLimitExceeded
                    ) {
                        done_controls(None, asq)
                    } else {
                        vec![]
                    };
                    ops.push(make_search_error(code, message));
                    (ops, ctrl)
                }
                Err(e) => (vec![make_search_error(e.code, e.message)], vec![]),
            };
        };
        if size < 0 {
            return (
                vec![make_search_error(
                    LdapResultCode::ProtocolError,
                    "Negative page size".to_owned(),
                )],
                vec![],
            );
        }
        if !cookie.is_empty() {
            let Some(mut state) = self.paged.remove(cookie) else {
                return (
                    vec![make_search_error(
                        LdapResultCode::UnwillingToPerform,
                        "Unknown or expired paged search cookie".to_owned(),
                    )],
                    vec![],
                );
            };
            if size == 0 {
                return (
                    vec![make_search_success()],
                    done_controls(Some(paged_done_control(0, vec![])), state.asq),
                );
            }
            if let Some((ref user, can_read_all)) = state.owner {
                match self.bound_rights().await {
                    Ok(rights)
                        if &rights.user == user && (!can_read_all || rights.can_read_all()) => {}
                    Ok(_) => {
                        return (
                            vec![make_search_error(
                                LdapResultCode::InsufficentAccessRights,
                                "Access rights changed; restart paged search".to_owned(),
                            )],
                            vec![],
                        );
                    }
                    Err(e) => return (vec![make_search_error(e.code, e.message)], vec![]),
                }
            }
            let take = usize::try_from(size)
                .unwrap_or(usize::MAX)
                .min(state.remaining.len());
            let mut ops: Vec<LdapOp> = state.remaining.drain(..take).collect();
            let state_asq = state.asq;
            if state.remaining.is_empty() {
                ops.push(make_search_error(state.final_code, state.final_message));
                return (
                    ops,
                    done_controls(Some(paged_done_control(0, vec![])), state_asq),
                );
            }
            let total = state.total;
            let next = self.next_cookie();
            self.paged.insert(next.clone(), state);
            ops.push(make_search_success());
            return (
                ops,
                done_controls(Some(paged_done_control(total, next)), state_asq),
            );
        }
        if size == 0 {
            if (!is_root_dse_request(request) || asq)
                && let Err(e) = self.bound_rights().await
            {
                return (vec![make_search_error(e.code, e.message)], vec![]);
            }
            return (
                vec![make_search_success()],
                done_controls(Some(paged_done_control(0, vec![])), asq),
            );
        }
        let (raw_ops, owner) = match self.do_search_or_dse_with_owner(request, asq).await {
            Ok(res) => res,
            Err(e) => return (vec![make_search_error(e.code, e.message)], vec![]),
        };
        let (entries, final_code, final_message) = apply_size_limit(raw_ops, request.sizelimit);
        if !matches!(
            final_code,
            LdapResultCode::Success | LdapResultCode::SizeLimitExceeded
        ) {
            return (vec![make_search_error(final_code, final_message)], vec![]);
        }
        let total = i64::try_from(entries.len()).unwrap_or(i64::MAX);
        let page_size = usize::try_from(size).unwrap_or(usize::MAX);
        if entries.len() <= page_size {
            let mut ops = entries;
            ops.push(make_search_error(final_code, final_message));
            return (
                ops,
                done_controls(Some(paged_done_control(total, vec![])), asq),
            );
        }
        if self.paged.len() >= MAX_PAGED_SEARCHES {
            return (
                vec![make_search_error(
                    LdapResultCode::UnwillingToPerform,
                    format!("Too many active paged searches (limit: {MAX_PAGED_SEARCHES})"),
                )],
                vec![],
            );
        }
        let held: usize = self.paged.values().map(|s| s.remaining.len()).sum();
        if held.saturating_add(entries.len() - page_size) > MAX_PAGED_ENTRIES {
            return (
                vec![make_search_error(
                    LdapResultCode::AdminLimitExceeded,
                    format!("Paged search entry limit exceeded (limit: {MAX_PAGED_ENTRIES})"),
                )],
                vec![],
            );
        }
        let mut remaining = VecDeque::from(entries);
        let mut ops: Vec<LdapOp> = remaining.drain(..page_size).collect();
        let next = self.next_cookie();
        self.paged.insert(
            next.clone(),
            PagedSearch {
                remaining,
                total,
                final_code,
                final_message,
                owner,
                asq,
            },
        );
        ops.push(make_search_success());
        (
            ops,
            done_controls(Some(paged_done_control(total, next)), asq),
        )
    }

    /// `otherwise`: the answer when no check refuses the request; with none, it is served.
    async fn answer_with_controls(
        &mut self,
        ldap_op: LdapOp,
        controls: &[LdapControl],
        critical: &[String],
        otherwise: Option<(LdapResultCode, String)>,
    ) -> Option<(Vec<LdapOp>, Vec<LdapControl>)> {
        let is_bind = matches!(ldap_op, LdapOp::BindRequest(_));
        let meta = RequestMeta::ldap(self.actor(), self.peer);
        let refused = match registry::refused_control(&ldap_op, critical) {
            Some(oid) => Some(Refusal::Control(oid).answer()),
            None if self.tls_required && !self.secure && needs_tls(&ldap_op) => Some((
                LdapResultCode::ConfidentialityRequired,
                "TLS is required for this operation".to_owned(),
            )),
            None => otherwise,
        };
        with_request(meta, async {
            let response = match refused {
                Some((code, message)) => Some((self.refuse(ldap_op, code, message), vec![])),
                None => self.dispatch(ldap_op, controls).await,
            };
            record_denial(response.as_ref().map(|(ops, _)| ops.as_slice()));
            if !is_bind
                && response
                    .as_ref()
                    .and_then(|(ops, _)| ops.last())
                    .and_then(result_of)
                    .is_some_and(|r| r.code == LdapResultCode::StrongerAuthRequired)
                && let BindState::Bound { user, .. } =
                    std::mem::replace(&mut self.state, BindState::Anonymous)
            {
                self.state = BindState::RebindRequired(user);
                self.paged.clear();
            }
            response
        })
        .await
    }

    /// A request not performed (RFC 4511 4.1.11, RFC 4513 6.3.3), answered in its own kind.
    fn refuse(
        &mut self,
        mut ldap_op: LdapOp,
        code: LdapResultCode,
        message: String,
    ) -> Vec<LdapOp> {
        let res = || LdapResultOp {
            code: code.clone(),
            matcheddn: String::new(),
            message: message.clone(),
            referral: vec![],
        };
        let wiped = WipePasswords(&mut ldap_op);
        match &*wiped.0 {
            LdapOp::BindRequest(request) => {
                // A password just sent in clear text where TLS is required: who, and from where.
                if code == LdapResultCode::ConfidentialityRequired {
                    let name = (!request.dn.is_empty()).then_some(request.dn.as_str());
                    logging::record_as(None, LogKind::Bind, name, false, Some(TLS_REQUIRED));
                }
                self.state = BindState::Anonymous;
                self.paged.clear();
                vec![LdapOp::BindResponse(LdapBindResponse {
                    res: res(),
                    saslcreds: None,
                })]
            }
            LdapOp::SearchRequest(_) => vec![LdapOp::SearchResultDone(res())],
            LdapOp::CompareRequest(_) => vec![LdapOp::CompareResult(res())],
            LdapOp::AddRequest(_) => vec![LdapOp::AddResponse(res())],
            LdapOp::ModifyRequest(_) => vec![LdapOp::ModifyResponse(res())],
            LdapOp::DelRequest(_) => vec![LdapOp::DelResponse(res())],
            LdapOp::ModifyDNRequest(_) => vec![LdapOp::ModifyDNResponse(res())],
            LdapOp::AbandonRequest(_) => vec![],
            _ => vec![LdapOp::ExtendedResponse(LdapExtendedResponse {
                res: res(),
                name: None,
                value: None,
            })],
        }
    }

    async fn dispatch(
        &mut self,
        mut ldap_op: LdapOp,
        controls: &[LdapControl],
    ) -> Option<(Vec<LdapOp>, Vec<LdapControl>)> {
        Some(match ldap_op {
            LdapOp::AddRequest(_) | LdapOp::ModifyRequest(_) | LdapOp::ExtendedRequest(_) => {
                (self.answer_and_wipe(&mut ldap_op).await, vec![])
            }
            LdapOp::BindRequest(_) => (self.bind_and_wipe(&mut ldap_op).await, vec![]),
            LdapOp::SearchRequest(request) => self.handle_search(&request, controls).await,
            LdapOp::UnbindRequest => {
                debug!(
                    "Unbind request for {}",
                    self.actor()
                        .as_ref()
                        .map(|u| u.as_str())
                        .unwrap_or("<not bound>"),
                );
                self.state = BindState::Anonymous;
                self.paged.clear();
                return None;
            }
            LdapOp::DelRequest(request) => (
                self.delete_user_or_group(request)
                    .await
                    .unwrap_or_else(|e: LdapError| vec![make_del_response(e.code, e.message)]),
                vec![],
            ),
            LdapOp::CompareRequest(request) => (
                self.do_compare(request)
                    .await
                    .unwrap_or_else(|e: LdapError| vec![make_search_error(e.code, e.message)]),
                vec![],
            ),
            LdapOp::AbandonRequest(_) => (vec![], vec![]),
            op => {
                let (code, message) = Refusal::Operation(operation_name(&op)).answer();
                (self.refuse(op, code, message), vec![])
            }
        })
    }
}

fn paged_control(controls: &[LdapControl]) -> Option<(i64, &[u8])> {
    controls.iter().find_map(|c| match c {
        LdapControl::SimplePagedResults { size, cookie } => Some((*size, cookie.as_slice())),
        _ => None,
    })
}

fn paged_done_control(size: i64, cookie: Vec<u8>) -> LdapControl {
    LdapControl::SimplePagedResults { size, cookie }
}

fn done_controls(paged: Option<LdapControl>, asq: bool) -> Vec<LdapControl> {
    let mut ctrl = Vec::new();
    if let Some(p) = paged {
        ctrl.push(p);
    }
    if asq {
        ctrl.push(asq_response_control());
    }
    ctrl
}

fn apply_size_limit(ops: Vec<LdapOp>, sizelimit: i32) -> (Vec<LdapOp>, LdapResultCode, String) {
    let mut entries = Vec::with_capacity(ops.len());
    let mut done = None;
    for op in ops {
        match op {
            LdapOp::SearchResultDone(res) => done = Some(res),
            other => entries.push(other),
        }
    }
    let done_message = match done {
        Some(res) if res.code != LdapResultCode::Success => return (vec![], res.code, res.message),
        Some(res) => res.message,
        None => String::new(),
    };
    if let Ok(limit) = usize::try_from(sizelimit)
        && limit > 0
        && entries.len() > limit
    {
        entries.truncate(limit);
        return (entries, LdapResultCode::SizeLimitExceeded, String::new());
    }
    (entries, LdapResultCode::Success, done_message)
}

/// The unsolicited notice that the server ends the session (RFC 4511 4.4.1).
pub fn notice_of_disconnection(code: LdapResultCode, message: String) -> LdapMsg {
    let res = LdapResultOp {
        code,
        matcheddn: String::new(),
        message,
        referral: vec![],
    };
    let name = Some(registry::OID_NOTICE_OF_DISCONNECTION.to_owned());
    let op = LdapOp::ExtendedResponse(LdapExtendedResponse {
        res,
        name,
        value: None,
    });
    LdapMsg {
        msgid: 0,
        op,
        ctrl: vec![],
    }
}

const TLS_REQUIRED: &str = "tls required";

/// What `require_tls_for_bind` covers: a bind, and a password set by Password Modify or in an Add
/// or a Modify.
fn needs_tls(op: &LdapOp) -> bool {
    let password = |name: &str| name.eq_ignore_ascii_case("userpassword");
    match op {
        LdapOp::BindRequest(_) => true,
        LdapOp::ExtendedRequest(request) => request.name == OID_PASSWORD_MODIFY,
        LdapOp::AddRequest(request) => request.attributes.iter().any(|a| password(&a.atype)),
        LdapOp::ModifyRequest(request) => {
            (request.changes.iter()).any(|c| password(&c.modification.atype))
        }
        _ => false,
    }
}

fn operation_name(op: &LdapOp) -> &'static str {
    match op {
        LdapOp::ModifyDNRequest(_) => "ModifyDN",
        _ => "not a request",
    }
}

fn unsupported(op: &LdapOp) -> Vec<LdapOp> {
    let (code, message) = Refusal::Operation(operation_name(op)).answer();
    vec![make_extended_response(code, message)]
}

/// Zeroes in place, when dropped, an Add's or a Modify's `userPassword` values, a
/// PasswordModify's value and a simple bind's password.
struct WipePasswords<'r>(&'r mut LdapOp);

impl Drop for WipePasswords<'_> {
    fn drop(&mut self) {
        match self.0 {
            LdapOp::AddRequest(request) => wipe_passwords(request.attributes.iter_mut()),
            LdapOp::ModifyRequest(request) => {
                wipe_passwords(request.changes.iter_mut().map(|c| &mut c.modification));
            }
            LdapOp::ExtendedRequest(request) if request.name == OID_PASSWORD_MODIFY => {
                request.value.iter_mut().for_each(wipe);
            }
            LdapOp::BindRequest(LdapBindRequest {
                cred: LdapBindCred::Simple(password),
                ..
            }) => wipe_text(password),
            _ => {}
        }
    }
}

fn wipe_passwords<'a>(attributes: impl Iterator<Item = &'a mut LdapPartialAttribute>) {
    let passwords = attributes.filter(|a| a.atype.eq_ignore_ascii_case("userpassword"));
    passwords.flat_map(|a| a.vals.iter_mut()).for_each(wipe);
}

fn wipe(value: &mut Vec<u8>) {
    value.as_mut_slice().zeroize();
    value.spare_capacity_mut().zeroize();
}

fn wipe_text(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    wipe(&mut bytes);
    *text = String::from_utf8(bytes).unwrap_or_default();
}

// Every denial ends in a result op with InsufficentAccessRights, so one look at the
// response covers all of them.
fn record_denial(response: Option<&[LdapOp]>) {
    let Some(result) = response.and_then(|ops| ops.last()).and_then(result_of) else {
        return;
    };
    if result.code == LdapResultCode::InsufficentAccessRights {
        logging::record_failure(LogKind::AccessDenied, None, &result.message);
    }
}

fn result_of(op: &LdapOp) -> Option<&LdapResultOp> {
    match op {
        LdapOp::BindResponse(response) => Some(&response.res),
        LdapOp::ExtendedResponse(response) => Some(&response.res),
        LdapOp::SearchResultDone(result)
        | LdapOp::ModifyResponse(result)
        | LdapOp::AddResponse(result)
        | LdapOp::DelResponse(result)
        | LdapOp::CompareResult(result)
        | LdapOp::ModifyDNResponse(result) => Some(result),
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ldap3_proto::proto::OID_WHOAMI;
    use lldap_domain::types::{GroupDetails, GroupId, UserId, Uuid};
    use lldap_domain_handlers::handler::SessionFacts;
    use lldap_domain_handlers::logging::Protocol;
    use lldap_domain_model::error::DomainError;
    use lldap_test_utils::{
        MockTestBackendHandler,
        recording_kerberos::{DEGRADED_CAUSE, DegradedGuard},
        recording_log::LogGuard,
        setup_default_ldap_mock,
    };
    use pretty_assertions::assert_eq;
    use serial_test::serial;

    // Non-serial tests record too; a private peer address keeps each test's events apart.
    fn events_from(guard: &LogGuard, peer: &str) -> Vec<lldap_domain_handlers::logging::LogEvent> {
        guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.peer.as_deref() == Some(peer))
            .collect()
    }

    pub fn facts_in(group: &str) -> SessionFacts {
        let date = chrono::DateTime::UNIX_EPOCH.naive_utc();
        let details = GroupDetails {
            group_id: GroupId(1),
            display_name: group.into(),
            creation_date: date,
            uuid: Uuid::from_name_and_date(group, &date),
            attributes: vec![],
            modified_date: date,
        };
        let groups = [details].into();
        SessionFacts {
            groups,
            ..Default::default()
        }
    }

    fn bind_at(h: &mut LdapHandler<MockTestBackendHandler>, s: i64) {
        let bound_at = chrono::DateTime::from_timestamp(s, 0).unwrap().naive_utc();
        h.state = BindState::Bound {
            user: UserId::new("test"),
            bound_at,
        };
    }

    pub async fn setup_bound_handler_with_group(
        mut mock: MockTestBackendHandler,
        group: &str,
    ) -> LdapHandler<MockTestBackendHandler> {
        let facts = facts_in(group);
        mock.expect_session_facts()
            .returning(move |_, _| Ok(facts.clone()));
        let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        bind_at(&mut handler, chrono::Utc::now().timestamp());
        handler
    }

    pub async fn setup_bound_admin_handler(
        mock: MockTestBackendHandler,
    ) -> LdapHandler<MockTestBackendHandler> {
        setup_bound_handler_with_group(mock, "lldap_admin").await
    }

    pub async fn setup_bound_password_manager_handler(
        mock: MockTestBackendHandler,
    ) -> LdapHandler<MockTestBackendHandler> {
        setup_bound_handler_with_group(mock, "lldap_password_manager").await
    }

    pub async fn setup_bound_readonly_handler(
        mock: MockTestBackendHandler,
    ) -> LdapHandler<MockTestBackendHandler> {
        setup_bound_handler_with_group(mock, "lldap_strict_readonly").await
    }

    #[tokio::test]
    #[serial]
    async fn test_a_bound_connection_is_answered_by_its_users_rights_at_each_operation() {
        use LdapResultCode::{
            InsufficentAccessRights as R, StrongerAuthRequired as S, Success as Ok0,
            Unavailable as U,
        };
        let _kdc = lldap_test_utils::recording_kerberos::RecordingGuard::install();
        let guard = LogGuard::install_on_this_thread();
        let mut stale = facts_in("lldap_admin");
        stale.password_set = chrono::DateTime::from_timestamp(5, 0).unwrap().naive_utc();
        let mut reads = [
            Ok(facts_in("lldap_admin")),
            Ok(facts_in("regular")),
            Err(DomainError::InternalError("down".into())),
            Ok(facts_in("lldap_disabled")),
            Err(DomainError::EntityNotFound("test".into())),
            Ok(stale),
        ]
        .into_iter();
        let mut mock = MockTestBackendHandler::new();
        mock.expect_session_facts()
            .returning(move |_, _| reads.next().unwrap());
        mock.expect_delete_user_outcome()
            .times(1)
            .returning(|_, _, _| Ok(Default::default()));
        setup_default_ldap_mock(&mut mock);
        let peer = "198.51.100.77";
        let mut h = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        h.peer = Some(peer.parse().unwrap());
        let del = || LdapMsg {
            msgid: 1,
            op: LdapOp::DelRequest("uid=bob,ou=people,dc=example,dc=com".into()),
            ctrl: vec![],
        };
        let (ad, ug, pc) = (
            REBIND_ACCOUNT_DISABLED,
            REBIND_USER_GONE,
            REBIND_PASSWORD_CHANGED,
        );
        let rows = [
            (true, Ok0, "", false, None),
            (
                false,
                R,
                "Unauthorized write",
                false,
                Some("Unauthorized write"),
            ),
            (false, U, "groups: unreadable", false, None),
            (false, S, ad, true, Some("Account disabled")),
            (true, S, ug, true, Some("user not found")),
            (true, S, pc, true, Some("session older than the password")),
        ];
        for (reset, code, msg, rb, log) in rows {
            if reset {
                bind_at(&mut h, 1);
            }
            let (msgs, close) = h.handle_message(del(), &[]).await;
            let r = result_of(&msgs[0].op).unwrap();
            let ev: Vec<_> = events_from(&guard, peer)
                .into_iter()
                .filter(|e| e.kind == LogKind::AccessDenied)
                .map(|e| e.detail)
                .collect();
            let want_ev: Vec<_> = log.into_iter().map(|s| Some(s.to_owned())).collect();
            let got = (&r.code, r.message.as_str(), h.rebind_required(), close, ev);
            assert_eq!(got, (&code, msg, rb, false, want_ev), "{msg}");
        }
        let n = notice_of_disconnection(S, REBIND_REQUIRED_NOTICE.into());
        let out = (
            h.handle_message(del(), &[]).await,
            events_from(&guard, peer).is_empty(),
        );
        assert_eq!(out, ((vec![n], true), true));
    }

    #[tokio::test]
    #[serial]
    async fn test_only_admins_bind_while_kerberos_is_unavailable() {
        use ldap3_proto::proto::LdapBindCred;
        let guard = LogGuard::install_on_this_thread();
        let _kdc = DegradedGuard::install();
        let rows = [
            ("lldap_admin", "pass", LdapResultCode::Success),
            ("lldap_admin", "wrong", LdapResultCode::InvalidCredentials),
            ("regular", "pass", LdapResultCode::Unavailable),
            ("regular", "wrong", LdapResultCode::InvalidCredentials),
            (
                "lldap_password_manager",
                "pass",
                LdapResultCode::Unavailable,
            ),
            ("lldap_strict_readonly", "pass", LdapResultCode::Unavailable),
        ];
        for (n, (group, password, code)) in rows.into_iter().enumerate() {
            let refused = code == LdapResultCode::Unavailable;
            let mut mock = MockTestBackendHandler::new();
            mock.expect_bind().times(1).returning(move |request| {
                match (request.password.as_str(), group) {
                    ("pass", "lldap_admin") => Ok(()),
                    ("pass", _) => Err(DomainError::KdcUnavailable(DEGRADED_CAUSE.to_owned())),
                    _ => Err(DomainError::AuthenticationError("bad".to_owned())),
                }
            });
            setup_default_ldap_mock(&mut mock);
            let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
            let peer = format!("198.51.100.{}", 10 + n);
            handler.peer = Some(peer.parse().unwrap());
            let response = handler
                .handle_ldap_message(LdapOp::BindRequest(LdapBindRequest {
                    dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
                    cred: LdapBindCred::Simple(password.to_string()),
                }))
                .await
                .unwrap();
            let Some(LdapOp::BindResponse(LdapBindResponse { res, .. })) = response.first() else {
                panic!("{response:?}");
            };
            let denied = events_from(&guard, &peer)
                .iter()
                .filter(|e| e.kind == LogKind::AccessDenied && !e.success)
                .count();
            assert_eq!(
                (
                    &res.code,
                    res.message.as_str(),
                    handler.bound_credentials().is_some(),
                    denied
                ),
                (
                    &code,
                    if refused { DEGRADED_CAUSE } else { "" },
                    code == LdapResultCode::Success,
                    0,
                ),
                "{group} {password}: the bind's row is the login handler's, none here"
            );
        }
    }

    #[tokio::test]
    async fn test_a_simple_binds_password_is_wiped_once_it_is_answered() {
        let mut mock = MockTestBackendHandler::new();
        mock.expect_bind()
            .times(1)
            .withf(|request| request.password.as_str() == "bob-pass-1")
            .returning(|_| Ok(()));
        setup_default_ldap_mock(&mut mock);
        let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        let mut op = LdapOp::BindRequest(LdapBindRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
            cred: LdapBindCred::Simple("bob-pass-1".to_string()),
        });
        let response = handler.bind_and_wipe(&mut op).await;
        let Some(LdapOp::BindResponse(LdapBindResponse { res, .. })) = response.first() else {
            panic!("{response:?}");
        };
        let LdapOp::BindRequest(LdapBindRequest {
            cred: LdapBindCred::Simple(left),
            ..
        }) = &op
        else {
            panic!("not a simple bind");
        };
        let zeroed = "\0".repeat(10);
        assert_eq!(
            (&res.code, left.as_str()),
            (&LdapResultCode::Success, zeroed.as_str())
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_an_ordinary_user_binds_while_the_last_write_is_unsettled() {
        use ldap3_proto::proto::LdapBindCred;
        use lldap_domain_handlers::kerberos::ANSWER_UNSETTLED;
        use lldap_test_utils::recording_kerberos::RecordingGuard;
        let guard = LogGuard::install_on_this_thread();
        let _kdc = RecordingGuard::install_unsettled(ANSWER_UNSETTLED);
        let mut mock = MockTestBackendHandler::new();
        mock.expect_bind().times(1).returning(|_| Ok(()));
        setup_default_ldap_mock(&mut mock);
        let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        let response = handler
            .handle_ldap_message(LdapOp::BindRequest(LdapBindRequest {
                dn: "uid=bob,ou=people,dc=example,dc=com".to_string(),
                cred: LdapBindCred::Simple("pass".to_string()),
            }))
            .await
            .unwrap();
        let Some(LdapOp::BindResponse(LdapBindResponse { res, .. })) = response.first() else {
            panic!("{response:?}");
        };
        let denied = guard
            .recorder()
            .take_events()
            .into_iter()
            .filter(|e| e.kind == LogKind::AccessDenied)
            .count();
        assert_eq!(
            (&res.code, handler.bound_credentials().is_some(), denied),
            (&LdapResultCode::Success, true, 0),
            "the realm is held: every user binds while its last write is unsettled"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_access_denied_events() {
        let guard = LogGuard::install_on_this_thread();
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        let mut bound = setup_bound_handler_with_group(mock, "regular").await;
        bound.peer = Some("198.51.100.1".parse().unwrap());
        let mut unbound =
            LdapHandler::new_for_tests(MockTestBackendHandler::new(), "dc=example,dc=com");
        unbound.peer = Some("198.51.100.2".parse().unwrap());

        let response = bound
            .handle_ldap_message(LdapOp::DelRequest(
                "uid=bob,ou=people,dc=example,dc=com".to_string(),
            ))
            .await;
        assert_eq!(
            response,
            Some(vec![make_del_response(
                LdapResultCode::InsufficentAccessRights,
                "Unauthorized write".to_string(),
            )])
        );
        let events = events_from(&guard, "198.51.100.1");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, LogKind::AccessDenied);
        assert!(!events[0].success);
        assert_eq!(events[0].actor.as_deref(), Some("test"));
        assert_eq!(events[0].protocol, Protocol::Ldap);
        assert_eq!(events[0].detail.as_deref(), Some("Unauthorized write"));

        unbound
            .handle_ldap_message(LdapOp::ExtendedRequest(LdapExtendedRequest {
                name: OID_WHOAMI.to_string(),
                value: None,
            }))
            .await;
        let request = crate::search::make_search_request(
            "cn=Subschema,dc=example,dc=com",
            ldap3_proto::LdapFilter::Present("objectClass".to_string()),
            vec!["*", "+"],
        );
        assert_eq!(
            unbound
                .handle_ldap_message(LdapOp::SearchRequest(request))
                .await,
            Some(vec![crate::search::make_search_error(
                LdapResultCode::InsufficentAccessRights,
                "No user currently bound".to_string(),
            )])
        );
        let events = events_from(&guard, "198.51.100.2");
        let summary: Vec<_> = events
            .iter()
            .map(|e| (e.kind, e.actor.as_deref(), e.detail.as_deref()))
            .collect();
        assert_eq!(
            summary,
            vec![(LogKind::AccessDenied, None, Some("No user currently bound")); 2]
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_ldap_layer_records_only_non_credential_bind_failures() {
        use ldap3_proto::proto::LdapBindCred;
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        mock.expect_bind()
            .returning(|_| Err(DomainError::AuthenticationError("nope".to_string())));
        let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        handler.peer = Some("198.51.100.3".parse().unwrap());
        let guard = LogGuard::install_on_this_thread();
        let mut codes = vec![];
        for (dn, cred) in [
            (
                "uid=bob,ou=people,dc=example,dc=com",
                LdapBindCred::Simple("wrong".to_string()),
            ),
            ("", LdapBindCred::Simple("wrong".to_string())),
            (
                "uid=bob,ou=people,dc=example,dc=com",
                LdapBindCred::SASL(ldap3_proto::proto::SaslCredentials {
                    mechanism: "GSSAPI".to_string(),
                    credentials: vec![],
                }),
            ),
            (
                "",
                LdapBindCred::SASL(ldap3_proto::proto::SaslCredentials {
                    mechanism: "GSSAPI".to_string(),
                    credentials: vec![],
                }),
            ),
            (
                "cn=bob,ou=people,dc=other,dc=com",
                LdapBindCred::Simple("wrong".to_string()),
            ),
        ] {
            let answer = handler
                .handle_ldap_message(LdapOp::BindRequest(LdapBindRequest {
                    dn: dn.to_string(),
                    cred,
                }))
                .await
                .unwrap();
            codes.push(result_of_op(&answer[0]).1);
        }
        use LdapResultCode::{
            AuthMethodNotSupported, InappropriateAuthentication, InvalidCredentials,
            NamingViolation,
        };
        let sasl = AuthMethodNotSupported;
        assert_eq!(
            codes,
            [
                InvalidCredentials,
                InappropriateAuthentication,
                sasl.clone(),
                sasl,
                NamingViolation
            ]
        );

        let events = events_from(&guard, "198.51.100.3");
        let summary: Vec<_> = events
            .iter()
            .map(|e| (e.kind, e.target.as_deref(), e.detail.as_deref()))
            .collect();
        // The wrong password is the login handler's row, not the LDAP layer's.
        assert_eq!(
            summary,
            vec![
                (LogKind::Bind, None, Some("Anonymous bind not allowed")),
                (
                    LogKind::Bind,
                    Some("uid=bob,ou=people,dc=example,dc=com"),
                    Some("SASL not supported")
                ),
                (LogKind::Bind, None, Some("SASL not supported")),
                (
                    LogKind::Bind,
                    Some("cn=bob,ou=people,dc=other,dc=com"),
                    Some("Not a subtree of the base tree")
                ),
            ]
        );
        assert!(events.iter().all(|e| !e.success && e.actor.is_none()));
    }

    #[tokio::test]
    #[serial]
    async fn test_ou_mismatch_bind_records_a_failure_for_the_user() {
        use ldap3_proto::proto::LdapBindCred;
        let mut mock = MockTestBackendHandler::new();
        setup_default_ldap_mock(&mut mock);
        // Refused before the password is checked: no login-handler success row.
        mock.expect_bind().times(0);
        let mut handler = LdapHandler::new_for_tests(mock, "dc=example,dc=com");
        handler.peer = Some("198.51.100.4".parse().unwrap());
        let guard = LogGuard::install_on_this_thread();

        let response = handler
            .handle_ldap_message(LdapOp::BindRequest(LdapBindRequest {
                dn: "uid=bob,ou=lab,dc=example,dc=com".to_string(),
                cred: LdapBindCred::Simple("pass".to_string()),
            }))
            .await;
        assert_eq!(
            response,
            Some(crate::password::tests::make_bind_result(
                LdapResultCode::InvalidCredentials,
                ""
            ))
        );

        let events = events_from(&guard, "198.51.100.4");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, LogKind::Bind);
        assert_eq!(events[0].actor.as_deref(), Some("bob"));
        assert_eq!(events[0].detail.as_deref(), Some("ou mismatch"));
    }

    fn whoami() -> LdapOp {
        LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: OID_WHOAMI.to_owned(),
            value: None,
        })
    }

    fn critical() -> Vec<String> {
        vec!["1.2.3.4".to_owned()]
    }

    fn result_of_op(op: &LdapOp) -> (&'static str, LdapResultCode, String) {
        let (kind, res) = match op {
            LdapOp::BindResponse(r) => ("bind", &r.res),
            LdapOp::SearchResultDone(r) => ("search", r),
            LdapOp::CompareResult(r) => ("compare", r),
            LdapOp::AddResponse(r) => ("add", r),
            LdapOp::ModifyResponse(r) => ("modify", r),
            LdapOp::DelResponse(r) => ("del", r),
            LdapOp::ExtendedResponse(r) => ("extended", &r.res),
            other => panic!("unexpected answer {other:?}"),
        };
        (kind, res.code.clone(), res.message.clone())
    }

    // #1552: an unapplied critical control leaves the request unperformed: no backend call.
    #[tokio::test]
    async fn test_a_request_with_an_unapplied_critical_control_is_refused_in_its_own_kind() {
        let dn = || "uid=bob,ou=people,dc=example,dc=com".to_owned();
        let search = make_search_request(&dn(), LdapFilter::Present("cn".into()), vec!["cn"]);
        let refused = |kind| {
            let message = "Unsupported critical control: 1.2.3.4".to_owned();
            vec![(kind, LdapResultCode::UnavailableCriticalExtension, message)]
        };
        let rows = [
            ("search", LdapOp::SearchRequest(search), refused("search")),
            (
                "compare",
                LdapOp::CompareRequest(LdapCompareRequest {
                    dn: dn(),
                    atype: "cn".to_owned(),
                    val: b"bob".to_vec(),
                }),
                refused("compare"),
            ),
            (
                "add",
                LdapOp::AddRequest(LdapAddRequest {
                    dn: dn(),
                    attributes: vec![],
                }),
                refused("add"),
            ),
            (
                "modify",
                LdapOp::ModifyRequest(LdapModifyRequest {
                    dn: dn(),
                    changes: vec![],
                }),
                refused("modify"),
            ),
            ("delete", LdapOp::DelRequest(dn()), refused("del")),
            ("whoami", whoami(), refused("extended")),
            ("abandon", LdapOp::AbandonRequest(1), vec![]),
        ];
        let a = [registry::OID_ASQ.to_owned()];
        for (label, op, want) in rows {
            let w = (label != "search").then_some(registry::OID_ASQ);
            assert_eq!(registry::refused_control(&op, &a), w);
            let mut handler = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
            let got = handler.handle_request(op, &critical()).await.expect(label);
            assert_eq!(
                got.iter().map(result_of_op).collect::<Vec<_>>(),
                want,
                "{label}"
            );
        }
        assert!(registry::refused_control(&LdapOp::UnbindRequest, &a).is_none());
        let mdn = LdapOp::ModifyDNRequest(ldap3_proto::proto::LdapModifyDNRequest {
            dn: dn(),
            newrdn: "".into(),
            deleteoldrdn: true,
            new_superior: None,
        });
        assert_eq!(registry::refused_control(&mdn, &a), Some(registry::OID_ASQ));
    }

    // A control marked critical is served only when the registry holds it.
    #[tokio::test]
    async fn test_a_critical_control_is_served_only_when_the_registry_holds_it() {
        let unbound = || {
            let code = LdapResultCode::InsufficentAccessRights;
            (code, "No user currently bound".to_owned())
        };
        let refused = |oid: &str| {
            let code = LdapResultCode::UnavailableCriticalExtension;
            (code, format!("Unsupported critical control: {oid}"))
        };
        let (sort, dirsync) = ("1.2.840.113556.1.4.473", "1.2.840.113556.1.4.841");
        let rows = [
            ("none", vec![], unbound()),
            ("paged", vec![registry::OID_PAGED_RESULTS], unbound()),
            ("ManageDsaIT", vec![registry::OID_MANAGE_DSA_IT], unbound()),
            ("sort", vec![sort], refused(sort)),
            (
                "dirsync after paged",
                vec![registry::OID_PAGED_RESULTS, dirsync],
                refused(dirsync),
            ),
        ];
        for (label, oids, want) in rows {
            let mut handler =
                LdapHandler::new_for_tests(MockTestBackendHandler::new(), "dc=example,dc=com");
            let critical: Vec<String> = oids.into_iter().map(str::to_owned).collect();
            let got = handler
                .handle_request(whoami(), &critical)
                .await
                .expect(label);
            let got: Vec<_> = got
                .iter()
                .map(result_of_op)
                .map(|(_, c, m)| (c, m))
                .collect();
            assert_eq!(got, vec![want], "{label}");
        }
    }

    // A refused Bind still ends the identity (#1548 with #1552); an Unbind's criticality is ignored.
    #[tokio::test]
    async fn test_a_refused_bind_leaves_the_connection_anonymous_and_an_unbind_is_performed() {
        let mut handler = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
        let bind = LdapOp::BindRequest(LdapBindRequest {
            dn: "uid=test,ou=people,dc=example,dc=com".to_owned(),
            cred: LdapBindCred::Simple("pass".to_owned()),
        });
        assert!(registry::refused_control(&bind, &[registry::OID_ASQ.into()]).is_some());
        let answered = handler.handle_request(bind, &critical()).await.unwrap();
        let after = handler.handle_ldap_message(whoami()).await.unwrap();
        let message = "Unsupported critical control: 1.2.3.4".to_owned();
        let unbound = "No user currently bound".to_owned();
        assert_eq!(
            (
                answered.iter().map(result_of_op).collect::<Vec<_>>(),
                after.iter().map(result_of_op).collect::<Vec<_>>()
            ),
            (
                vec![(
                    "bind",
                    LdapResultCode::UnavailableCriticalExtension,
                    message
                )],
                vec![("extended", LdapResultCode::InsufficentAccessRights, unbound)]
            )
        );
        let mut handler = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
        assert!(
            handler
                .handle_request(LdapOp::UnbindRequest, &critical())
                .await
                .is_none()
        );
        assert!(handler.bound_credentials().is_none());
    }

    // #1551 and #1553.
    #[tokio::test]
    async fn test_an_abandon_has_no_answer_and_an_unknown_extended_operation_is_a_protocol_error() {
        let mut handler = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
        let abandon = handler.handle_ldap_message(LdapOp::AbandonRequest(3)).await;
        let unknown = LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: "1.2.3.4".to_owned(),
            value: None,
        });
        let unknown = handler.handle_ldap_message(unknown).await.unwrap();
        let message = "Unsupported extended operation: 1.2.3.4".to_owned();
        assert_eq!(
            (
                abandon.map(|ops| ops.len()),
                unknown.iter().map(result_of_op).collect::<Vec<_>>()
            ),
            (
                Some(0),
                vec![("extended", LdapResultCode::ProtocolError, message)]
            )
        );
    }

    // F: with TLS required and not in use, a bind and the password writes answer 13; the bind
    // leaves the session anonymous and one row, "tls required"; elsewhere they are served.
    #[tokio::test]
    #[serial]
    async fn test_where_tls_is_required_a_bind_and_password_writes_need_it() {
        let password = |name: &str| LdapPartialAttribute {
            atype: name.to_owned(),
            vals: vec![b"secret".to_vec()],
        };
        let add = |name: &str| {
            LdapOp::AddRequest(LdapAddRequest {
                dn: "uid=new,ou=people,dc=example,dc=com".to_owned(),
                attributes: vec![password(name)],
            })
        };
        let change = LdapOp::ExtendedRequest(LdapExtendedRequest {
            name: OID_PASSWORD_MODIFY.to_owned(),
            value: None,
        });
        let bind = LdapOp::BindRequest(LdapBindRequest {
            dn: "uid=bob,ou=people,dc=example,dc=com".to_owned(),
            cred: LdapBindCred::Simple("secret".to_owned()),
        });
        let tls = LdapResultCode::ConfidentialityRequired;
        let rows = [
            ("a bind", bind, false, true, Some(tls.clone())),
            ("Password Modify", change, false, true, Some(tls.clone())),
            (
                "an Add with userPassword",
                add("userPassword"),
                false,
                true,
                Some(tls.clone()),
            ),
            ("an Add without", add("mail"), false, true, None),
            (
                "an Add with it, over TLS",
                add("userPassword"),
                true,
                true,
                None,
            ),
            (
                "an Add with it, not required",
                add("userPassword"),
                false,
                false,
                None,
            ),
        ];
        let guard = LogGuard::install_on_this_thread();
        for (label, op, secure, required, want) in rows {
            let is_bind = matches!(op, LdapOp::BindRequest(_));
            let mut handler = setup_bound_admin_handler(MockTestBackendHandler::new()).await;
            handler.peer = Some("198.51.100.71".parse().unwrap());
            handler.state = BindState::Anonymous;
            handler.set_transport(secure, required);
            let answer = handler.handle_request(op, &[]).await.expect(label);
            let code = match answer.as_slice() {
                [LdapOp::BindResponse(r)] => r.res.code.clone(),
                [LdapOp::ExtendedResponse(r)] => r.res.code.clone(),
                [LdapOp::AddResponse(r)] => r.code.clone(),
                other => panic!("{label}: {other:?}"),
            };
            let rows: Vec<_> = events_from(&guard, "198.51.100.71")
                .into_iter()
                .filter(|e| e.kind == LogKind::Bind)
                .map(|e| (e.kind, e.target, e.detail))
                .collect();
            let row = (is_bind && want.is_some()).then(|| {
                let name = Some("uid=bob,ou=people,dc=example,dc=com".to_owned());
                (LogKind::Bind, name, Some(TLS_REQUIRED.to_owned()))
            });
            assert_eq!(
                ((code == tls), rows, handler.bound_credentials().is_none()),
                (want.is_some(), Vec::from_iter(row), true),
                "{label}: refused for want of TLS, its rows, and anonymous after"
            );
        }
    }

    #[tokio::test]
    async fn test_search_sizelimit_and_paged_results() {
        use LdapResultCode::*;
        use lldap_domain::types::{User, UserAndGroups};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
        let (count, admin) = (
            Arc::new(AtomicUsize::new(5)),
            Arc::new(AtomicBool::new(true)),
        );
        let (c, a) = (count.clone(), admin.clone());
        let mut m = MockTestBackendHandler::new();
        m.expect_get_schema().returning(|| Ok(PublicSchema::get()));
        m.expect_get_allowed_ous()
            .returning(|| Ok(vec!["people".into()]));
        m.expect_list_groups().returning(|_| Ok(vec![]));
        m.expect_list_users().returning(move |_, _| {
            Ok((0..c.load(Relaxed))
                .map(|i| UserAndGroups {
                    user: User {
                        user_id: UserId::new(&format!("u{i}")),
                        ..Default::default()
                    },
                    groups: None,
                })
                .collect())
        });
        m.expect_session_facts().returning(move |_, _| {
            Ok(facts_in(if a.load(Relaxed) {
                "lldap_admin"
            } else {
                "regular"
            }))
        });
        let mut h = LdapHandler::new_for_tests(m, "dc=example,dc=com");
        bind_at(&mut h, chrono::Utc::now().timestamp());
        async fn step(
            h: &mut LdapHandler<MockTestBackendHandler>,
            lim: i32,
            pg: Option<(i64, Vec<u8>)>,
        ) -> (usize, LdapResultCode, Vec<u8>) {
            let mut s = make_search_request(
                "ou=people,dc=example,dc=com",
                LdapFilter::Present("objectClass".into()),
                vec!["uid"],
            );
            s.sizelimit = lim;
            let ctrl = pg.map(|(size, cookie)| LdapControl::SimplePagedResults { size, cookie });
            let msg = LdapMsg {
                msgid: 1,
                op: LdapOp::SearchRequest(s),
                ctrl: ctrl.into_iter().collect(),
            };
            let mut v = h.handle_message(msg, &[]).await.0;
            let d = v.pop().unwrap();
            let LdapOp::SearchResultDone(r) = d.op else {
                panic!()
            };
            let ck = d.ctrl.into_iter().find_map(|c| match c {
                LdapControl::SimplePagedResults { cookie, .. } => Some(cookie),
                _ => None,
            });
            (v.len(), r.code, ck.unwrap_or_default())
        }
        for (l, pg, wn, wc) in [
            (0, None, 5, Success),
            (2, None, 2, SizeLimitExceeded),
            (-1, None, 0, ProtocolError),
            (0, Some((-1, vec![])), 0, ProtocolError),
            (0, Some((1, vec![9])), 0, UnwillingToPerform),
        ] {
            let (n, c, _) = step(&mut h, l, pg).await;
            assert_eq!((n, c), (wn, wc));
        }
        for (l, wp, wc) in [
            (0, vec![2, 2, 1], Success),
            (3, vec![2, 1], SizeLimitExceeded),
        ] {
            let (mut ck, mut ps) = (vec![], vec![]);
            let lc = loop {
                let (n, c, nxt) = step(&mut h, l, Some((2, ck))).await;
                ps.push(n);
                if nxt.is_empty() {
                    break c;
                }
                ck = nxt;
            };
            assert_eq!((ps, lc), (wp, wc));
        }
        let ab = step(&mut h, 0, Some((1, vec![]))).await.2;
        assert_eq!(step(&mut h, 0, Some((0, ab))).await, (0, Success, vec![]));
        for i in 0..=MAX_PAGED_SEARCHES {
            let w = if i < MAX_PAGED_SEARCHES {
                Success
            } else {
                UnwillingToPerform
            };
            assert_eq!(step(&mut h, 0, Some((1, vec![]))).await.1, w);
        }
        h.upgraded();
        bind_at(&mut h, chrono::Utc::now().timestamp());
        count.store(MAX_PAGED_ENTRIES + 2, Relaxed);
        assert_eq!(
            step(&mut h, 0, Some((1, vec![]))).await.1,
            AdminLimitExceeded
        );
        count.store(5, Relaxed);
        let ck = step(&mut h, 0, Some((2, vec![]))).await.2;
        admin.store(false, Relaxed);
        assert_eq!(
            step(&mut h, 0, Some((2, ck))).await.1,
            InsufficentAccessRights
        );
    }
}
