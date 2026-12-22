#![no_main]

use libfuzzer_sys::fuzz_target;
use lldap_access_control::AccessControlledBackendHandler;
use lldap_domain::types::{
    Group, GroupDetails, GroupId, GroupMember, GroupRef, UserAndGroups, UserId, Uuid,
};
use lldap_domain_handlers::handler::{DeleteOutcome, SessionFacts};
use lldap_domain_handlers::mfa::{MfaPolicy, MfaRequirement};
use lldap_domain_model::error::DomainError;
use lldap_ldap::{Frame, FrameReader, LdapHandler, LdapInfo};
use lldap_test_utils::{MockTestBackendHandler, setup_default_ldap_mock, user_named};
use std::net::Ipv4Addr;
use std::sync::LazyLock;
use tokio::runtime::{Builder, Runtime};
use tokio_util::bytes::BytesMut;
use tokio_util::codec::Decoder;

const BASE_DN: &str = "dc=example,dc=com";
const ADMIN_USER: &str = "admin";
const ADMIN_GROUP: &str = "lldap_admin";

static RUNTIME: LazyLock<Runtime> = LazyLock::new(|| {
    Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("fuzz runtime")
});

static LDAP_INFO: LazyLock<LdapInfo> = LazyLock::new(|| {
    LdapInfo::new(BASE_DN, Vec::new(), Vec::new())
        .expect("ldap info")
        .with_starttls(true)
});

fn fixture_group(id: i32, name: &str) -> GroupDetails {
    let date = chrono::DateTime::UNIX_EPOCH.naive_utc();
    GroupDetails {
        group_id: GroupId(id),
        display_name: name.into(),
        creation_date: date,
        uuid: Uuid::from_name_and_date(name, &date),
        attributes: vec![],
        modified_date: date,
    }
}

fn fixture_backend() -> MockTestBackendHandler {
    let mut mock = MockTestBackendHandler::new();
    setup_default_ldap_mock(&mut mock);
    let admin_group = fixture_group(1, ADMIN_GROUP);
    let dev_group = fixture_group(2, "developers");
    let admin_user = user_named(&UserId::new(ADMIN_USER));
    let alice = user_named(&UserId::new("alice"));

    let facts = SessionFacts {
        groups: [admin_group.clone()].into(),
        ..Default::default()
    };
    mock.expect_session_facts()
        .returning(move |_, _| Ok(facts.clone()));
    mock.expect_get_user_groups_in_full()
        .returning(move |_| Ok(vec![admin_group.clone()]));
    let groups = vec![
        Group {
            id: GroupId(1),
            display_name: ADMIN_GROUP.into(),
            creation_date: chrono::DateTime::UNIX_EPOCH.naive_utc(),
            uuid: fixture_group(1, ADMIN_GROUP).uuid,
            users: vec![GroupMember {
                user_id: UserId::new(ADMIN_USER),
                ou: "people".to_owned(),
            }],
            attributes: vec![],
            modified_date: chrono::DateTime::UNIX_EPOCH.naive_utc(),
        },
        Group {
            id: GroupId(2),
            display_name: "developers".into(),
            creation_date: chrono::DateTime::UNIX_EPOCH.naive_utc(),
            uuid: dev_group.uuid,
            users: vec![GroupMember {
                user_id: UserId::new("alice"),
                ou: "people".to_owned(),
            }],
            attributes: vec![],
            modified_date: chrono::DateTime::UNIX_EPOCH.naive_utc(),
        },
    ];
    let users = vec![
        UserAndGroups {
            user: admin_user,
            groups: Some(vec![GroupRef::from(&groups[0])]),
        },
        UserAndGroups {
            user: alice,
            groups: Some(vec![GroupRef::from(&groups[1])]),
        },
    ];
    mock.expect_list_users()
        .returning(move |_, _| Ok(users.clone()));
    mock.expect_list_groups()
        .returning(move |_| Ok(groups.clone()));
    mock.expect_get_group_details().returning(move |id| {
        if id == GroupId(1) {
            Ok(fixture_group(1, ADMIN_GROUP))
        } else if id == GroupId(2) {
            Ok(fixture_group(2, "developers"))
        } else {
            Err(DomainError::EntityNotFound(format!("group {id:?}")))
        }
    });
    mock.expect_bind().returning(|_| Ok(()));
    mock.expect_check_password().returning(|_| Ok(()));
    mock.expect_reject_bind().returning(|_, _| Ok(()));
    mock.expect_create_user().returning(|_| Ok(()));
    mock.expect_update_user().returning(|_| Ok(()));
    mock.expect_update_user_with_password()
        .returning(|_, _| Ok(()));
    mock.expect_delete_user().returning(|_| Ok(()));
    mock.expect_delete_user_confirmed().returning(|_| Ok(None));
    mock.expect_delete_user_outcome()
        .returning(|_, _, _| Ok(DeleteOutcome::default()));
    mock.expect_create_group().returning(|_| Ok(GroupId(3)));
    mock.expect_update_group().returning(|_| Ok(()));
    mock.expect_delete_group().returning(|_| Ok(()));
    mock.expect_delete_group_outcome()
        .returning(|_, _| Ok(DeleteOutcome::default()));
    mock.expect_add_user_to_group().returning(|_, _| Ok(()));
    mock.expect_remove_user_from_group()
        .returning(|_, _| Ok(()));
    mock.expect_ensure_kerberos_principal_consistency()
        .returning(|_, _| Ok(()));
    mock.expect_mfa_requirement()
        .returning(|_| Ok(MfaRequirement::None));
    mock.expect_mfa_mode()
        .returning(|_| Ok(MfaPolicy::Disabled));
    mock.expect_enrollment_pending().returning(|_| Ok(false));
    mock.expect_bounded_policy_levels()
        .returning(|_| Ok(Vec::new()));
    mock.expect_get_policy_levels()
        .returning(|_| Ok(Vec::new()));
    mock.expect_registration_start()
        .returning(|_| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_registration_finish()
        .returning(|_| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_registration_start_by()
        .returning(|_, _, _| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_registration_claim()
        .returning(|_, _| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_login_start()
        .returning(|_| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_login_start_in_context()
        .returning(|_, _| Err(DomainError::InternalError("fuzz".to_owned())));
    mock.expect_login_finish()
        .returning(|_| Err(DomainError::InternalError("fuzz".to_owned())));
    mock
}

fn drive(data: &[u8], bound: bool) {
    let mut handler = LdapHandler::new(
        AccessControlledBackendHandler::new(fixture_backend()),
        &LDAP_INFO,
        uuid::Uuid::nil(),
        Some(Ipv4Addr::LOCALHOST.into()),
    );
    handler.set_transport(true, false);
    if bound {
        handler.bind_for_fuzz(UserId::new(ADMIN_USER));
    }
    let mut reader = FrameReader;
    let mut buf = BytesMut::from(data);
    RUNTIME.block_on(async {
        while let Ok(Some(frame)) = reader.decode(&mut buf) {
            match frame {
                Frame::Message(msg, critical) => {
                    let (_, close) = handler.handle_message(msg, &critical).await;
                    if close {
                        break;
                    }
                }
                Frame::OtherVersion {
                    name,
                    version,
                    critical,
                    ..
                } => {
                    let _ = handler.refuse_bind_version(name, version, &critical).await;
                }
                Frame::Refused(_) => break,
            }
        }
    });
}

fuzz_target!(|data: &[u8]| {
    drive(data, false);
    drive(data, true);
});
