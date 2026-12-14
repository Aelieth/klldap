use crate::kdc_code::ARMOR_ASK;
use std::sync::RwLock;

/// The key types a saved setting may list, all served by the realm's `parse_enctypes`.
pub const KEY_TYPE_CHOICES: [&str; 4] = [
    "aes256-cts-hmac-sha384-192",
    "aes128-cts-hmac-sha256-128",
    "aes256-cts-hmac-sha1-96",
    "aes128-cts-hmac-sha1-96",
];

static SERVER_PORTS: RwLock<Vec<(&'static str, u16)>> = RwLock::new(Vec::new());

/// The LDAP, LDAPS and HTTP ports this server listens on, which no Kerberos listener may take.
pub fn set_server_ports(ports: Vec<(&'static str, u16)>) {
    *SERVER_PORTS.write().expect("server ports") = ports;
}

pub fn server_ports() -> Vec<(&'static str, u16)> {
    SERVER_PORTS.read().expect("server ports").clone()
}

/// Every `krb5.conf` value the Kerberos page saves; the realm and its domain are not saved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KerberosSettingsValues {
    pub ticket_lifetime: u64,
    pub renew_lifetime: u64,
    pub forwardable: bool,
    pub key_types: Vec<String>,
    pub kdc_host: String,
    pub kdc_port: u16,
    pub kadmin_host: String,
    pub kadmin_port: u16,
    pub kpasswd_enabled: bool,
    pub kpasswd_host: String,
    pub kpasswd_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedKerberosSettings {
    pub version: i64,
    pub values: KerberosSettingsValues,
    pub saved_by: String,
    pub saved_at: chrono::NaiveDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingLine {
    pub key: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsCheck {
    pub errors: Vec<SettingLine>,
    pub warnings: Vec<SettingLine>,
}

fn line(key: &str, message: impl Into<String>) -> SettingLine {
    SettingLine {
        key: key.to_owned(),
        message: message.into(),
    }
}

impl KerberosSettingsValues {
    fn listeners(&self) -> Vec<(&'static str, &str, u16)> {
        let mut listeners = vec![
            ("kdc", self.kdc_host.as_str(), self.kdc_port),
            ("kadmin", self.kadmin_host.as_str(), self.kadmin_port),
        ];
        if self.kpasswd_enabled {
            listeners.push(("kpasswd", self.kpasswd_host.as_str(), self.kpasswd_port));
        }
        listeners
    }
}

/// What refuses a save, and a saved row at the start. `taken`: the server's own ports.
pub fn errors(values: &KerberosSettingsValues, taken: &[(&'static str, u16)]) -> Vec<SettingLine> {
    let mut errors = Vec::new();
    if values.ticket_lifetime <= ARMOR_ASK.unsigned_abs() {
        errors.push(line(
            "ticketLifetimeSeconds",
            "a ticket of ten minutes or less is the armor ticket of a code at kinit; set more \
             than 600 seconds",
        ));
    }
    let most = u64::from(i32::MAX.unsigned_abs());
    if values.ticket_lifetime > most {
        errors.push(line(
            "ticketLifetimeSeconds",
            format!("set at most {most} seconds"),
        ));
    }
    if values.renew_lifetime == 0 || values.renew_lifetime > most {
        errors.push(line(
            "renewLifetimeSeconds",
            format!("set from 1 to {most} seconds"),
        ));
    }
    if values.key_types.is_empty() {
        errors.push(line("keyTypes", "list at least one key type"));
    }
    let choices = KEY_TYPE_CHOICES.join(", ");
    for (i, name) in values.key_types.iter().enumerate() {
        if !KEY_TYPE_CHOICES.contains(&name.as_str()) {
            errors.push(line("keyTypes", format!("{name} is not one of {choices}")));
        } else if values.key_types[..i].contains(name) {
            errors.push(line("keyTypes", format!("{name} is listed twice")));
        }
    }
    let listeners = values.listeners();
    for (i, &(name, host, port)) in listeners.iter().enumerate() {
        if host.trim().is_empty() || host.len() > 255 {
            let name_it = "name an address of at most 255 characters to listen on";
            errors.push(line(&format!("{name}Host"), name_it));
        }
        let other = listeners[..i]
            .iter()
            .map(|&(other, _, port)| (other, port))
            .chain(taken.iter().copied())
            .find(|&(_, other)| other == port);
        let clash = match (port, other) {
            (0, _) => Some("choose a port from 1 to 65535".to_owned()),
            (_, Some((other, _))) => Some(format!("port {port} is also the {other} port")),
            (_, None) => None,
        };
        if let Some(clash) = clash {
            errors.push(line(&format!("{name}Port"), clash));
        }
    }
    errors
}

/// The save's check: what refuses it, and the warnings to confirm before it.
pub fn check(values: &KerberosSettingsValues, taken: &[(&'static str, u16)]) -> SettingsCheck {
    SettingsCheck {
        errors: errors(values, taken),
        warnings: Vec::new(),
    }
}

pub fn changes(old: Option<&KerberosSettingsValues>, new: &KerberosSettingsValues) -> String {
    let pairs = |v: &KerberosSettingsValues| {
        let kpasswd = match v.kpasswd_enabled {
            true => format!("{}:{}", v.kpasswd_host, v.kpasswd_port),
            false => "off".to_owned(),
        };
        [
            ("ticket_lifetime", v.ticket_lifetime.to_string()),
            ("renew_lifetime", v.renew_lifetime.to_string()),
            ("forwardable", v.forwardable.to_string()),
            ("key_types", v.key_types.join(" ")),
            ("kdc", format!("{}:{}", v.kdc_host, v.kdc_port)),
            ("kadmin", format!("{}:{}", v.kadmin_host, v.kadmin_port)),
            ("kpasswd", kpasswd),
        ]
    };
    let old = old.map(pairs);
    let changed: Vec<String> = pairs(new)
        .into_iter()
        .enumerate()
        .filter_map(|(i, (key, now))| match &old {
            Some(old) if old[i].1 == now => None,
            Some(old) => Some(format!("{key} {} -> {now}", old[i].1)),
            None => Some(format!("{key} {now}")),
        })
        .collect();
    match changed.is_empty() {
        true => "no value changed".to_owned(),
        false => changed.join(", "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    const TAKEN: [(&str, u16); 2] = [("LDAP", 3890), ("HTTP", 17170)];

    fn values() -> KerberosSettingsValues {
        KerberosSettingsValues {
            ticket_lifetime: 86_400,
            renew_lifetime: 604_800,
            forwardable: true,
            key_types: vec!["aes256-cts-hmac-sha1-96".to_owned()],
            kdc_host: "0.0.0.0".to_owned(),
            kdc_port: 1088,
            kadmin_host: "127.0.0.1".to_owned(),
            kadmin_port: 1749,
            kpasswd_enabled: true,
            kpasswd_host: "0.0.0.0".to_owned(),
            kpasswd_port: 1464,
        }
    }

    #[test]
    fn test_each_refused_value_is_named_by_its_field() {
        type Change = fn(&mut KerberosSettingsValues);
        let rows: [(Change, &[&str]); 13] = [
            (|v| v.ticket_lifetime = 600, &["ticketLifetimeSeconds"]),
            (|v| v.ticket_lifetime = 1 << 31, &["ticketLifetimeSeconds"]),
            (|v| v.renew_lifetime = 0, &["renewLifetimeSeconds"]),
            (|v| v.renew_lifetime = 1 << 31, &["renewLifetimeSeconds"]),
            (|v| v.key_types.clear(), &["keyTypes"]),
            (|v| v.key_types[0] = "des3-cbc-sha1".into(), &["keyTypes"]),
            (|v| v.key_types.push(v.key_types[0].clone()), &["keyTypes"]),
            (|v| v.kadmin_host = " ".to_owned(), &["kadminHost"]),
            (|v| v.kdc_host = "h".repeat(256), &["kdcHost"]),
            (|v| v.kdc_port = 0, &["kdcPort"]),
            (|v| v.kadmin_port = 1088, &["kadminPort"]),
            (|v| v.kpasswd_port = 17170, &["kpasswdPort"]),
            (|v| (v.kpasswd_enabled, v.kpasswd_port) = (false, 1088), &[]),
        ];
        for (change, keys) in rows {
            let mut changed = values();
            change(&mut changed);
            let found = errors(&changed, &TAKEN).into_iter().map(|l| l.key);
            assert_eq!(found.collect::<Vec<_>>(), keys, "{changed:?}");
        }
    }

    #[test]
    fn test_the_log_names_each_change() {
        let mut moved = values();
        (moved.kdc_port, moved.kpasswd_enabled) = (88, false);
        assert_eq!(
            changes(Some(&values()), &moved),
            "kdc 0.0.0.0:1088 -> 0.0.0.0:88, kpasswd 0.0.0.0:1464 -> off"
        );
        assert_eq!(changes(Some(&values()), &values()), "no value changed");
        assert!(changes(None, &moved).starts_with("ticket_lifetime 86400, renew_lifetime"));
    }
}
