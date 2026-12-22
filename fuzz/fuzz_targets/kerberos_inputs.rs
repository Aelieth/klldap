#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use lldap_domain_handlers::admin_rights::{line_diff, split_line, text_problems};
use lldap_domain_handlers::kdc_code::KdcCode;
use lldap_domain_handlers::kerberos::{
    device_parts, domain_from_base_dn, principal_class, realm_from, validate_directory_username,
    validate_kerberos_username, validate_keytab_hostname,
};
use lldap_domain_handlers::kerberos_settings::{KerberosSettingsValues, changes, check, errors};
use lldap_kerberos::boot::parse_enctypes;

const TAKEN_PORTS: [(&str, u16); 3] = [("LDAP", 3890), ("LDAPS", 6360), ("HTTP", 17170)];

fn take_settings(u: &mut Unstructured<'_>) -> arbitrary::Result<KerberosSettingsValues> {
    Ok(KerberosSettingsValues {
        ticket_lifetime: u.arbitrary()?,
        renew_lifetime: u.arbitrary()?,
        forwardable: u.arbitrary()?,
        key_types: u.arbitrary()?,
        kdc_host: u.arbitrary()?,
        kdc_port: u.arbitrary()?,
        kadmin_host: u.arbitrary()?,
        kadmin_port: u.arbitrary()?,
        kpasswd_enabled: u.arbitrary()?,
        kpasswd_host: u.arbitrary()?,
        kpasswd_port: u.arbitrary()?,
    })
}

struct FuzzInput {
    settings: KerberosSettingsValues,
    previous: Option<KerberosSettingsValues>,
    base_dn: String,
    realm_override: Option<String>,
    name: String,
    is_user: bool,
    is_alias: bool,
    rights_old: String,
    rights_new: String,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let previous = if u.arbitrary()? {
            Some(take_settings(u)?)
        } else {
            None
        };
        Ok(Self {
            settings: take_settings(u)?,
            previous,
            base_dn: u.arbitrary()?,
            realm_override: u.arbitrary()?,
            name: u.arbitrary()?,
            is_user: u.arbitrary()?,
            is_alias: u.arbitrary()?,
            rights_old: u.arbitrary()?,
            rights_new: u.arbitrary()?,
        })
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = KdcCode::read(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_kerberos_username(text);
        let _ = validate_directory_username(text);
        let _ = validate_keytab_hostname(text);
        let _ = text_problems(text);
        for (idx, line) in text.split('\n').take(32).enumerate() {
            let _ = split_line(idx + 1, line);
        }
    }
    let mut u = Unstructured::new(data);
    let Ok(input) = FuzzInput::arbitrary(&mut u) else {
        return;
    };
    let _ = errors(&input.settings, &TAKEN_PORTS);
    let _ = check(&input.settings, &TAKEN_PORTS);
    let _ = changes(input.previous.as_ref(), &input.settings);
    let _ = parse_enctypes(&input.settings.key_types);

    let domain = domain_from_base_dn(&input.base_dn);
    let realm = realm_from(input.realm_override.as_deref(), &input.base_dn);
    let _ = validate_kerberos_username(&input.name);
    let _ = validate_directory_username(&input.name);
    let _ = validate_keytab_hostname(&input.name);
    let _ = validate_keytab_hostname(&domain);
    let _ = device_parts(&input.name, &realm);
    let _ = principal_class(&input.name, &realm, input.is_user, input.is_alias);

    let _ = text_problems(&input.rights_new);
    if input.rights_old.len() <= 2048 && input.rights_new.len() <= 2048 {
        let _ = line_diff(&input.rights_old, &input.rights_new);
    }
});
