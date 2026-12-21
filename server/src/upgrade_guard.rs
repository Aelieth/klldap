use anyhow::Result;
use lldap_kerberos::{KdcDirState, inspect_dir};
use lldap_sql_backend_handler::sql_tables::SchemaVersion;
use std::fmt;
use std::path::Path;

use crate::configuration::Configuration;

pub const UPGRADE_GUARD_EXIT_CODE: u8 = 78;

const SCHEMA_LLDAP_MAX: SchemaVersion = SchemaVersion(11);
const SCHEMA_OLD_KLLDAP_MAX: SchemaVersion = SchemaVersion(12);
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeHalt {
    pub message: String,
}

impl fmt::Display for UpgradeHalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpgradeHalt {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaltKind {
    Mit(Option<String>),
    NoRealm,
    Dump(String),
    Lldap(SchemaVersion),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    GoOn,
    Halt(HaltKind),
}

pub struct GuardInput<'a> {
    pub schema: Option<SchemaVersion>,
    pub kerberos_enabled: bool,
    pub kdc_state: &'a KdcDirState,
    pub lldap_force_flags: bool,
}

pub fn decide(input: &GuardInput<'_>) -> Decision {
    let Some(version) = input.schema else {
        return Decision::GoOn;
    };
    if version > SCHEMA_OLD_KLLDAP_MAX {
        return Decision::GoOn;
    }
    if version <= SCHEMA_LLDAP_MAX && matches!(input.kdc_state, KdcDirState::Empty) {
        return if input.lldap_force_flags {
            Decision::GoOn
        } else {
            Decision::Halt(HaltKind::Lldap(version))
        };
    }
    if !input.kerberos_enabled {
        return Decision::GoOn;
    }
    match input.kdc_state {
        KdcDirState::DumpReady => Decision::GoOn,
        KdcDirState::DumpProblem(reason) => Decision::Halt(HaltKind::Dump(reason.clone())),
        KdcDirState::MitOnly(realm) => Decision::Halt(HaltKind::Mit(realm.clone())),
        KdcDirState::Empty => Decision::Halt(HaltKind::NoRealm),
    }
}

pub fn format_halt(kind: &HaltKind, kdc_dir: &Path) -> String {
    let lead = format!(
        "KLLDAP {VERSION} stopped. It changed nothing in the database or the Kerberos files."
    );
    match kind {
        HaltKind::Mit(realm) => {
            let realm = realm.as_deref().unwrap_or("<REALM>");
            format!(
                "{lead}\n\
                 This data is from KLLDAP 0.7.2 or older. Its Kerberos realm must be moved by hand first.\n\
                 \n\
                 To stay on 0.7.2 for now: set the image to aelieth/klldap:0.7.2 and start it again.\n\
                 \n\
                 To upgrade:\n\
                 1. Stop this container so it does not restart.\n\
                 2. Back up the volumes at /data and /var/kerberos/krb5kdc into ./klldap-backup, and your MySQL, MariaDB or PostgreSQL database if you use one:\n   \
                 docker run --rm --entrypoint cp -v <volume at /data>:/b/data:ro -v <volume at /var/kerberos/krb5kdc>:/b/krb5kdc:ro -v \"$PWD/klldap-backup\":/out aelieth/klldap:latest -a /b/. /out/\n   \
                 (docker volume ls shows the volume names.)\n\
                 3. Write the realm's dump with the 0.7.2 image:\n   \
                 docker run --rm --entrypoint kdb5_util -v <volume at /var/kerberos/krb5kdc>:/var/kerberos/krb5kdc aelieth/klldap:0.7.2 -r {realm} dump /var/kerberos/krb5kdc/principal.dump\n\
                 4. In your compose file or run command: publish 88:1088 (tcp and udp) in place of 88:88, and remove 749:749.\n   \
                 Rename LLDAP_KERB_REALM_NAME to LLDAP_KERBEROS_OPTIONS__REALM, and LLDAP_KEYCLOAK_ADMIN_PASS to LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS.\n\
                 5. Set the image to aelieth/klldap:latest and start it. It logs \"Migrated the MIT realm\".\n\
                 All steps: https://github.com/Aelieth/klldap/blob/v{VERSION}/docs/kerberos.md#upgrading-from-072"
            )
        }
        HaltKind::NoRealm => {
            let dir = kdc_dir.display();
            format!(
                "{lead}\n\
                 This database is from KLLDAP 0.7.2 or older, but {dir} holds no 0.7.2 realm.\n\
                 - If 0.7.2 had a realm: mount its volume at {dir} and start again.\n\
                 - If you want no Kerberos: set LLDAP_KERBEROS_OPTIONS__ENABLED=false and start again.\n\
                 - To stay on 0.7.2: set the image to aelieth/klldap:0.7.2."
            )
        }
        HaltKind::Dump(reason) => format!(
            "{lead}\n\
             {reason}.\n\
             Fix that, then start again. All steps: https://github.com/Aelieth/klldap/blob/v{VERSION}/docs/kerberos.md#upgrading-from-072"
        ),
        HaltKind::Lldap(SchemaVersion(v)) => format!(
            "{lead}\n\
             This database is from stock LLDAP (schema v{v}). After the move, users set a new password.\n\
             To go on: set LLDAP_FORCE_UPDATE_PRIVATE_KEY=true and LLDAP_FORCE_LDAP_USER_PASS_RESET=true, and start again.\n\
             Guide: https://github.com/Aelieth/klldap/blob/v{VERSION}/docs/migration_guides/v0.7-from-lldap.md"
        ),
    }
}

pub fn check(schema: Option<SchemaVersion>, config: &Configuration) -> Result<()> {
    let Some(version) = schema else {
        return Ok(());
    };
    if version > SCHEMA_OLD_KLLDAP_MAX {
        return Ok(());
    }
    let kdc_dir = &config.kerberos_options.data_dir;
    let kdc_state = if config.kerberos_options.enabled || version <= SCHEMA_LLDAP_MAX {
        inspect_dir(kdc_dir, &config.kerberos_realm())?
    } else {
        KdcDirState::Empty
    };
    let input = GuardInput {
        schema: Some(version),
        kerberos_enabled: config.kerberos_options.enabled,
        kdc_state: &kdc_state,
        lldap_force_flags: config.force_update_private_key
            && config.force_ldap_user_pass_reset.is_positive(),
    };
    match decide(&input) {
        Decision::GoOn => Ok(()),
        Decision::Halt(kind) => Err(UpgradeHalt {
            message: format_halt(&kind, kdc_dir),
        }
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use {Decision::*, HaltKind::*, KdcDirState::*};

    #[test]
    fn test_guard_table() {
        let m1 = MitOnly(Some("R".into()));
        let m0 = MitOnly(None);
        let bad = DumpProblem("x".into());
        let hm1 = Halt(Mit(Some("R".into())));
        let hd = Halt(Dump("x".into()));
        let hl = Halt(Lldap(SchemaVersion(11)));
        let md = "v0.7-from-lldap.md";
        let rows = [
            (0, true, &Empty, false, GoOn, ""),
            (13, true, &m1, false, GoOn, ""),
            (12, true, &DumpReady, false, GoOn, ""),
            (12, true, &bad, false, hd, "x.\nFix that"),
            (12, true, &m1, false, hm1, "-r R dump"),
            (12, true, &m0, false, Halt(Mit(None)), "-r <REALM> dump"),
            (12, true, &Empty, false, Halt(NoRealm), "ENABLED=false"),
            (12, false, &m1, false, GoOn, ""),
            (11, true, &Empty, false, hl.clone(), md),
            (11, false, &Empty, false, hl, md),
            (11, true, &Empty, true, GoOn, ""),
        ];
        let lead = format!("KLLDAP {VERSION} stopped.");
        for (v, krb, kdc, fl, want, s) in rows {
            let got = decide(&GuardInput {
                schema: (v > 0).then_some(SchemaVersion(v)),
                kerberos_enabled: krb,
                kdc_state: kdc,
                lldap_force_flags: fl,
            });
            assert_eq!(got, want, "{v}");
            if let Halt(k) = got {
                let text = format_halt(&k, Path::new("/kdc"));
                assert!(text.starts_with(&lead) && text.contains(s), "{v}");
            }
        }
        let src = include_str!("main.rs");
        let prod = &src[..src.find("#[cfg(test)]").unwrap()];
        let at = |s| prod.find(s).expect(s);
        assert!(at("upgrade_guard::check") < at("sql_tables::init_table"));
        for s in "run_server create_schema unlock reenable policy_unlink".split(' ') {
            let f = prod.split(&format!("fn {s}_command")).nth(1).unwrap();
            let body = f.split("\nasync fn ").next().unwrap();
            assert!(body.contains("setup_sql_tables"), "{s}");
        }
    }
}
