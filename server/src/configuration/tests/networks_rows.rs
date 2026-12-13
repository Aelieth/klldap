use super::*;
use pretty_assertions::assert_eq;

#[test]
fn test_trusted_proxies_are_empty_unless_set_and_a_bad_entry_refuses_the_start_by_name() {
    let load = || init(default_run_opts()).unwrap();
    in_jail(|jail| {
        let c = load();
        assert_eq!(
            (
                c.trusted_proxies.as_str(),
                c.trusted_proxy_nets().unwrap().len()
            ),
            ("", 0)
        );

        let toml = "trusted_proxies = \"10.9.0.1/32, 10.9.0.2/32\"\n";
        jail.create_file("lldap_config.toml", toml)?;
        assert_eq!(load().trusted_proxy_nets().unwrap().len(), 2);

        jail.set_env("LLDAP_TRUSTED_PROXIES", "2001:db8::/64");
        assert_eq!(load().trusted_proxies, "2001:db8::/64");

        let mut opts = default_run_opts();
        opts.trusted_proxies = Some("10.9.0.3/32".to_owned());
        assert_eq!(init(opts).unwrap().trusted_proxies, "10.9.0.3/32");

        jail.set_env("LLDAP_TRUSTED_PROXIES", "10.9.0.1/32,proxy.example");
        let err = load().trusted_proxy_nets().unwrap_err().to_string();
        let want =
            "trusted_proxies \"proxy.example\" is refused: CIDR must include an explicit prefix";
        assert_eq!(err, want);
        Ok(())
    });
}

#[test]
fn test_the_start_holds_the_trusted_proxies_before_the_policy_cache_starts() {
    let prod = include_str!("../../main.rs")
        .split("#[cfg(test)]")
        .next()
        .unwrap();
    let at = |s: &str| {
        prod.find(s)
            .unwrap_or_else(|| panic!("main.rs has no `{s}`"))
    };
    let read = at("let proxies = config.trusted_proxy_nets()?;");
    let held = at("policy_cache().set_trusted_proxies(proxies);");
    let started = at("start_policy_cache(&backend_handler)");
    assert!(read < held && held < started);
}
