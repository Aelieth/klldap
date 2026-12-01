use crate::api::{Context, FullHandler, field_error_callback};
use chrono::{DateTime, Utc};
use juniper::{FieldResult, GraphQLEnum, GraphQLObject};
use lldap_domain_handlers::admin_rights::{
    DiffLine, LineKind, RightsOp, RightsProblem, VERSION_MOVED, admin_rights_parser, built_in_line,
    line_diff,
};
use lldap_domain_handlers::handler::KerberosBackendHandler;
use lldap_domain_handlers::kerberos::kerberos_backend;
use tracing::{Instrument, debug_span};

#[derive(Clone, Copy, Debug, PartialEq, Eq, GraphQLEnum)]
#[graphql(name = "RightsOperation")]
pub enum GraphQLRightsOp {
    Create,
    Delete,
    Ktadd,
    ChangePassword,
    Inquire,
    Extract,
    Modify,
    SetKey,
    List,
}

impl From<GraphQLRightsOp> for RightsOp {
    fn from(op: GraphQLRightsOp) -> Self {
        match op {
            GraphQLRightsOp::Create => Self::Create,
            GraphQLRightsOp::Delete => Self::Delete,
            GraphQLRightsOp::Ktadd => Self::Ktadd,
            GraphQLRightsOp::ChangePassword => Self::ChangePassword,
            GraphQLRightsOp::Inquire => Self::Inquire,
            GraphQLRightsOp::Extract => Self::Extract,
            GraphQLRightsOp::Modify => Self::Modify,
            GraphQLRightsOp::SetKey => Self::SetKey,
            GraphQLRightsOp::List => Self::List,
        }
    }
}

#[derive(GraphQLObject)]
pub struct RightsSaved {
    pub version: i32,
    pub saved_by: String,
    pub saved_at: DateTime<Utc>,
}

#[derive(GraphQLObject)]
pub struct RightsLine {
    /// The line of the text as saved, from 1; 0: the text as a whole.
    pub line: i32,
    pub message: String,
}

#[derive(GraphQLObject)]
pub struct RightsDiffLine {
    /// "kept", "added" or "removed".
    pub change: String,
    pub text: String,
}

#[derive(GraphQLObject)]
pub struct KerberosAdminRights {
    /// "database" once saved here, "file" while kerberos_options.kadmin_acl serves, else "built-in".
    pub source: String,
    pub built_in_line: String,
    pub text: String,
    /// The newest saved version; 0: never saved.
    pub version: i32,
    pub in_effect_version: Option<i32>,
    pub holds_realm: bool,
    pub start_problem: Option<String>,
    pub history: Vec<RightsSaved>,
}

#[derive(GraphQLObject)]
pub struct RightsCheckResponse {
    pub errors: Vec<RightsLine>,
    pub warnings: Vec<RightsLine>,
    pub lines: Vec<RightsLineView>,
    pub diff: Vec<RightsDiffLine>,
}

#[derive(GraphQLObject)]
pub struct WhoMayResponse {
    /// What the ACL says; the directory's own rules and lockdown_keys still apply.
    pub allowed: bool,
    /// The line that decided, as kerber-rust's matcher finds it (0: the built-in line); none:
    /// no line matched.
    pub line: Option<i32>,
}

/// A line's fields as written: shown and edited, never used to match.
#[derive(GraphQLObject)]
pub struct RightsLineView {
    pub line: i32,
    /// "rule", "comment" or "blank".
    pub kind: String,
    pub client: String,
    pub letters: String,
    pub target: Option<String>,
    pub restrictions: String,
}

fn version(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn lines(problems: Vec<RightsProblem>) -> Vec<RightsLine> {
    problems
        .into_iter()
        .map(|p| RightsLine {
            line: i32::try_from(p.line).unwrap_or(i32::MAX),
            message: p.message,
        })
        .collect()
}

async fn current_text(handler: &impl KerberosBackendHandler) -> FieldResult<(i64, String)> {
    let saved = handler.list_admin_rights().await?;
    Ok(match saved.first() {
        Some(newest) => (newest.version, newest.text.clone()),
        None => (
            0,
            kerberos_backend()
                .facts()
                .and_then(|facts| facts.admin_rights_file_text)
                .unwrap_or_default(),
        ),
    })
}

pub(crate) async fn kerberos_admin_rights<Handler: FullHandler>(
    context: &Context<Handler>,
) -> FieldResult<KerberosAdminRights> {
    let span = debug_span!("[GraphQL query] kerberos_admin_rights");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to the admin rights",
        ))?;
    let saved = handler.list_admin_rights().instrument(span).await?;
    let backend = kerberos_backend();
    let facts = backend.facts();
    let holds_realm = facts.is_some() && backend.unavailable().is_none();
    let facts = facts.unwrap_or_default();
    let (source, text) = match (saved.first(), &facts.admin_rights_file_text) {
        (Some(newest), _) => ("database", newest.text.clone()),
        (None, Some(file)) => ("file", file.clone()),
        (None, None) => ("built-in", String::new()),
    };
    Ok(KerberosAdminRights {
        source: source.to_owned(),
        built_in_line: built_in_line(backend.realm()),
        text,
        version: saved.first().map_or(0, |newest| version(newest.version)),
        in_effect_version: facts.admin_rights_in_effect.map(version),
        holds_realm,
        start_problem: facts.admin_rights_problem,
        history: saved
            .into_iter()
            .map(|v| RightsSaved {
                version: version(v.version),
                saved_by: v.saved_by,
                saved_at: v.saved_at.and_utc(),
            })
            .collect(),
    })
}

pub(crate) async fn check_kerberos_admin_rights<Handler: FullHandler>(
    context: &Context<Handler>,
    text: String,
) -> FieldResult<RightsCheckResponse> {
    let span = debug_span!("[GraphQL query] check_kerberos_admin_rights");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to the admin rights",
        ))?;
    let (_, current) = current_text(handler).instrument(span).await?;
    let check = admin_rights_parser().check(&text, kerberos_backend().realm());
    let diff = line_diff(&current, &text)
        .into_iter()
        .map(|line| {
            let (change, text) = match line {
                DiffLine::Kept(text) => ("kept", text),
                DiffLine::Added(text) => ("added", text),
                DiffLine::Removed(text) => ("removed", text),
            };
            RightsDiffLine {
                change: change.to_owned(),
                text,
            }
        })
        .collect();
    let views = check
        .lines
        .into_iter()
        .map(|view| RightsLineView {
            line: i32::try_from(view.line).unwrap_or(i32::MAX),
            kind: match view.kind {
                LineKind::Rule => "rule",
                LineKind::Comment => "comment",
                LineKind::Blank => "blank",
            }
            .to_owned(),
            client: view.client,
            letters: view.letters,
            target: view.target,
            restrictions: view.restrictions,
        })
        .collect();
    Ok(RightsCheckResponse {
        errors: lines(check.errors),
        warnings: lines(check.warnings),
        lines: views,
        diff,
    })
}

pub(crate) async fn who_may_do_what<Handler: FullHandler>(
    context: &Context<Handler>,
    actor: String,
    operation: GraphQLRightsOp,
    target: Option<String>,
    text: Option<String>,
) -> FieldResult<WhoMayResponse> {
    let span = debug_span!("[GraphQL query] who_may_do_what");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized access to the admin rights",
        ))?;
    let text = match text {
        Some(text) => text,
        None => current_text(handler).instrument(span).await?.1,
    };
    let realm = kerberos_backend().realm().to_owned();
    let decision =
        admin_rights_parser().decide(&text, &realm, &actor, operation.into(), target.as_deref())?;
    Ok(WhoMayResponse {
        allowed: decision.allowed,
        line: decision
            .line
            .map(|line| i32::try_from(line).unwrap_or(i32::MAX)),
    })
}

pub(crate) async fn save_kerberos_admin_rights<Handler: FullHandler>(
    context: &Context<Handler>,
    text: String,
    expected_version: i32,
) -> FieldResult<RightsSaved> {
    let span = debug_span!("[GraphQL mutation] save_kerberos_admin_rights");
    let handler = context
        .get_admin_handler()
        .ok_or_else(field_error_callback(
            &span,
            "Unauthorized change of the admin rights",
        ))?;
    let check = admin_rights_parser().check(&text, kerberos_backend().realm());
    if let Some(error) = check.errors.first() {
        return Err(format!("line {}: {}", error.line, error.message).into());
    }
    let by = context.validation_result.user.to_string();
    let saved = handler
        .save_admin_rights(&text, i64::from(expected_version), &by)
        .instrument(span)
        .await?;
    let version = saved.ok_or(VERSION_MOVED)?;
    Ok(RightsSaved {
        version: self::version(version),
        saved_by: by,
        saved_at: Utc::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutation::Mutation;
    use crate::query::Query;
    use juniper::{EmptySubscription, RootNode, Variables, execute};
    use lldap_auth::access_control::{Permission, ValidationResults};
    use lldap_domain::types::UserId;
    use lldap_domain_handlers::admin_rights::{
        AdminRightsParser, Decision, RightsCheck, clear_admin_rights_parser,
        set_admin_rights_parser,
    };
    use lldap_test_utils::MockTestBackendHandler;
    use lldap_test_utils::recording_kerberos::RecordingGuard;
    use pretty_assertions::assert_eq;
    use serial_test::serial;
    use std::sync::Arc;

    struct Stub;

    impl AdminRightsParser for Stub {
        fn check(&self, text: &str, _: &str) -> RightsCheck {
            let errors = match text.contains("bad") {
                true => vec![RightsProblem {
                    line: 1,
                    message: "refused".to_owned(),
                }],
                false => Vec::new(),
            };
            RightsCheck {
                errors,
                ..Default::default()
            }
        }
        fn decide(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: RightsOp,
            _: Option<&str>,
        ) -> Result<Decision, String> {
            Ok(Decision {
                allowed: true,
                line: Some(1),
            })
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_a_save_checks_first_names_its_saver_and_refuses_a_moved_version() {
        let _backend = RecordingGuard::install();
        set_admin_rights_parser(Arc::new(Stub));
        let mut mock = MockTestBackendHandler::new();
        mock.expect_save_admin_rights()
            .times(2)
            .returning(|_, expected, by| {
                assert_eq!(by, "ann");
                Ok((expected == 3).then_some(4))
            });
        let actor = ValidationResults {
            user: UserId::new("ann"),
            permission: Permission::Admin,
        };
        let context = Context::new_for_tests(mock, actor);
        let schema = RootNode::new(
            Query::<MockTestBackendHandler>::new(),
            Mutation::<MockTestBackendHandler>::default(),
            EmptySubscription::new(),
        );
        let save = |text: &str, expected: i32| {
            format!(
                r#"mutation {{ saveKerberosAdminRights(text: "{text}", expectedVersion: {expected}) {{ version savedBy }} }}"#
            )
        };
        let mut got = Vec::new();
        for (text, expected) in [("bad l", 3), ("good l", 3), ("good l", 2)] {
            let (data, errors) = execute(
                &save(text, expected),
                None,
                &schema,
                &Variables::new(),
                &context,
            )
            .await
            .unwrap();
            let error = errors.first().map(|e| e.error().message().to_owned());
            let version = serde_json::to_value(&data)
                .ok()
                .and_then(|v| v.get("saveKerberosAdminRights")?.get("version")?.as_i64());
            got.push((version, error));
        }
        clear_admin_rights_parser();
        assert_eq!(
            got,
            [
                (None, Some("line 1: refused".to_owned())),
                (Some(4), None),
                (None, Some(VERSION_MOVED.to_owned())),
            ],
            "a text the check refuses never reaches the database; the saver is the session's user"
        );
    }
}
