use crate::{configuration::LdapsOptions, tcp_server::Health, tls};
use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::SinkExt;
use ldap3_proto::{
    LdapCodec,
    proto::{
        LdapDerefAliases, LdapFilter, LdapMsg, LdapOp, LdapSearchRequest, LdapSearchResultEntry,
        LdapSearchScope,
    },
};
use lldap_domain_handlers::kerberos::RealmHealth;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector as RustlsTlsConnector;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, instrument};

async fn check_ldap_endpoint<Stream>(stream: Stream) -> Result<()>
where
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    use tokio_stream::StreamExt;
    let (r, w) = tokio::io::split(stream);
    let mut requests = FramedRead::new(r, LdapCodec::default());
    let mut resp = FramedWrite::new(w, LdapCodec::default());

    resp.send(LdapMsg {
        msgid: 0,
        op: LdapOp::SearchRequest(LdapSearchRequest {
            base: "".to_string(),
            scope: LdapSearchScope::Base,
            aliases: LdapDerefAliases::Never,
            sizelimit: 0,
            timelimit: 0,
            typesonly: false,
            filter: LdapFilter::Present("objectClass".to_string()),
            attrs: vec!["objectClass".to_string(), "supportedExtension".to_string()],
        }),
        ctrl: vec![],
    })
    .await?;
    resp.flush().await?;

    let no_answer = || anyhow!("No answer from LDAP server");
    let invalid_answer = "Invalid answer from LDAP server";

    let msg = requests
        .next()
        .await
        .ok_or_else(no_answer)?
        .context(invalid_answer)?;
    debug!("Received message: {:?}", &msg);
    match msg.op {
        LdapOp::SearchResultEntry(LdapSearchResultEntry { dn, attributes }) => ensure!(
            dn.is_empty()
                && attributes
                    .into_iter()
                    .any(|a| a.atype == "objectClass" && a.vals == vec![b"top".to_vec()]),
            invalid_answer
        ),
        _ => bail!(invalid_answer),
    }
    let msg = requests.next().await.ok_or_else(no_answer)??;
    debug!("Received message: {:?}", &msg);
    ensure!(
        matches!(msg.op, LdapOp::SearchResultDone(_)),
        invalid_answer
    );
    info!("Success");
    resp.close().await?;
    Ok(())
}

#[instrument(level = "info", err)]
pub async fn check_ldap(host: &str, port: u16) -> Result<()> {
    check_ldap_endpoint(TcpStream::connect((host, port)).await?).await
}

fn get_tls_connector(ldaps_options: &LdapsOptions) -> Result<RustlsTlsConnector> {
    let certs = tls::load_certificates(&ldaps_options.cert_file)?;
    let target_cert = certs.first().expect("empty certificate chain").clone();

    #[derive(Debug)]
    struct CertificateVerifier {
        certificate: CertificateDer<'static>,
    }

    impl ServerCertVerifier for CertificateVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            if end_entity != &self.certificate {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let verifier = Arc::new(CertificateVerifier {
        certificate: target_cert,
    });

    let client_config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .context("Failed to set default protocol versions")?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();

    Ok(Arc::new(client_config).into())
}

#[instrument(skip_all, level = "info", err, fields(host = %host, port = %ldaps_options.port))]
pub async fn check_ldaps(host: &str, ldaps_options: &LdapsOptions) -> Result<()> {
    if !ldaps_options.enabled {
        info!("LDAPS not enabled");
        return Ok(());
    };
    let tls_connector =
        get_tls_connector(ldaps_options).context("while preparing the tls connection")?;

    let domain = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ServerName::IpAddress(ip.into()),
        Err(_) => ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("Invalid DNS name: {}", host))?,
    };

    check_ldap_endpoint(
        tls_connector
            .connect(
                domain,
                TcpStream::connect((host, ldaps_options.port))
                    .await
                    .context("while connecting TCP")?,
            )
            .await
            .context("while connecting TLS")?,
    )
    .await
}

/// The Kerberos state a 2xx `/health` names; anything else is the line the command prints.
fn health_answer(status: reqwest::StatusCode, body: &str) -> Result<String> {
    let health = serde_json::from_str::<Health>(body).ok();
    match (status.is_success(), health) {
        (true, Some(health)) => Ok(health.kerberos),
        (true, None) => bail!("{status}: /health did not name the Kerberos state: {body}"),
        (false, Some(health)) => {
            let cause = health.cause.map(|cause| format!(": {cause}"));
            let cause = cause.unwrap_or_default();
            bail!("{status}: Kerberos is {}{cause}", health.kerberos)
        }
        (false, None) => bail!("{status}: {body}"),
    }
}

#[instrument(level = "info", err)]
pub async fn check_api(host: &str, port: u16) -> Result<String> {
    let response = reqwest::get(format!("http://{host}:{port}/health")).await?;
    let status = response.status();
    let state = health_answer(status, &response.text().await.unwrap_or_default())?;
    info!("Success: Kerberos is {state}");
    Ok(state)
}

/// The KDC connect and the keytab check are for a realm the server says is ready.
pub fn asks_the_kdc(enabled: bool, state: Option<&str>) -> bool {
    enabled && state == Some(RealmHealth::Ready.word())
}

/// The KDC address the server wrote to its client config when its realm opened; none before
/// that file exists.
pub fn kdc_in_effect(client_config: &Path) -> Option<String> {
    let text = std::fs::read_to_string(client_config).ok()?;
    let kdc = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("kdc = "));
    kdc.map(str::to_owned)
}

const FAILED: &str = "Healthcheck failed";

/// `--kerberos` refuses every state but ready, by the server's word and never by the KDC's.
pub fn verdict(
    kerberos: bool,
    state: Option<&str>,
    legs_failed: bool,
) -> std::result::Result<(), String> {
    let not_ready = kerberos && state != Some(RealmHealth::Ready.word());
    match (state, not_ready, legs_failed) {
        (Some(state), true, _) => Err(format!(
            "{FAILED}: --kerberos passes only a ready Kerberos realm, and this server's is \
             {state}"
        )),
        (None, true, _) | (_, false, true) => Err(FAILED.to_owned()),
        (_, false, false) => Ok(()),
    }
}

/// The Kerberos leg: the KDC must accept TCP on its port and the admin keytab that
/// every sync operation depends on must exist. Turns a dead KDC into an unhealthy
/// container instead of a silently-degraded one.
#[instrument(level = "info", err)]
pub async fn check_kerberos(address: &str, admin_keytab: &Path) -> Result<()> {
    TcpStream::connect(address)
        .await
        .with_context(|| format!("KDC not reachable on {address}"))?;
    ensure!(
        admin_keytab.exists(),
        "admin keytab {} is missing",
        admin_keytab.display()
    );
    info!("Success");
    Ok(())
}

/// Logs every failed or timed-out check and says whether any did.
pub fn any_failed<I>(results: I) -> bool
where
    I: IntoIterator<Item = std::result::Result<Result<()>, tokio::time::error::Elapsed>>,
{
    results
        .into_iter()
        .map(|res| res.map_err(anyhow::Error::from).and_then(|r| r))
        .filter_map(|res| res.err())
        .inspect(|e| tracing::error!("Error running the health check: {e:#}"))
        .count()
        > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_a_timed_out_check_is_a_failure() {
        let elapsed = timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<()>>(),
        )
        .await;
        assert!(elapsed.is_err());
        assert!(any_failed([elapsed]));
        assert!(any_failed([Ok(Err(anyhow!("down")))]));
        assert!(!any_failed([Ok(Ok(())), Ok(Ok(()))]));
    }

    #[test]
    fn test_the_kdc_asked_is_the_one_the_client_config_names() {
        let file = std::env::temp_dir().join(format!("lldap-health-{}.conf", std::process::id()));
        let template = include_str!("../../kerberos/krb5.template.conf");
        std::fs::write(&file, template.replace("{{ KDC }}", "127.0.0.1:1089")).unwrap();
        assert_eq!(kdc_in_effect(&file.with_extension("none")), None);
        let found = kdc_in_effect(&file);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(found.as_deref(), Some("127.0.0.1:1089"));
    }

    #[test]
    fn test_the_answer_of_health_is_the_state_or_the_line_the_command_prints() {
        use reqwest::StatusCode;
        let (ok, dn) = (StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE);
        const DO: &str = r#"{"kerberos":"directory-only","cause":"closed"}"#;
        const AO: &str = r#"{"kerberos":"admin-only","cause":"closed"}"#;
        const E_AO: &str = "503 Service Unavailable: Kerberos is admin-only: closed";
        const E_LOST: &str = "503 Service Unavailable: Kerberos is lost";
        const E_EMPTY: &str = "200 OK: /health did not name the Kerberos state: ";
        let rows = [
            (ok, r#"{"kerberos":"ready"}"#, Ok("ready")),
            (ok, DO, Ok("directory-only")),
            (dn, AO, Err(E_AO)),
            (dn, r#"{"kerberos":"lost"}"#, Err(E_LOST)),
            (dn, "busy", Err("503 Service Unavailable: busy")),
            (ok, "", Err(E_EMPTY)),
        ];
        for (status, body, want) in rows {
            let got = health_answer(status, body).map_err(|e| e.to_string());
            let want = want.map(str::to_owned).map_err(str::to_owned);
            assert_eq!(got, want, "{body}");
        }
    }

    #[test]
    fn test_the_plain_command_passes_a_directory_only_server_and_the_flag_wants_a_ready_realm() {
        let flag = |s: &str| {
            Err(format!(
                "Healthcheck failed: --kerberos passes only a ready Kerberos realm, and this server's is {s}"
            ))
        };
        let fail = || Err("Healthcheck failed".to_owned());
        const DO: &str = "directory-only";
        let rows = [
            (false, Some("ready"), false, true, Ok(())),
            (false, Some("ready"), true, true, fail()),
            (false, Some(DO), false, false, Ok(())),
            (false, Some(DO), true, false, fail()),
            (false, Some("disabled"), false, false, Ok(())),
            (false, None, true, false, fail()),
            (true, Some("ready"), false, true, Ok(())),
            (true, Some("ready"), true, true, fail()),
            (true, Some(DO), false, false, flag(DO)),
            (true, Some(DO), true, false, flag(DO)),
            (true, Some("disabled"), false, false, flag("disabled")),
            (true, None, true, false, fail()),
            (true, None, false, false, fail()),
        ];
        for (krb, st, legs, kdc, want) in rows {
            let row = format!("--kerberos {krb}, {st:?}, legs {legs}");
            let got = (asks_the_kdc(true, st), verdict(krb, st, legs));
            assert_eq!(got, (kdc, want), "{row}");
            assert!(!asks_the_kdc(false, st), "Kerberos off: {row}");
        }
    }
}
