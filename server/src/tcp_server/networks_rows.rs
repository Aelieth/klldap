use super::*;
use actix_web::test::{TestRequest, call_service, init_service, read_body};
use lldap_domain_handlers::logging::current_request;
use lldap_domain_handlers::networks::parse_list;
use pretty_assertions::assert_eq;

async fn seen() -> HttpResponse {
    let m = current_request();
    let s = format!("{:?} {:?} {:?}", m.peer, m.forwarded_for, m.client_address);
    HttpResponse::Ok().body(s)
}

#[actix_web::test]
async fn test_the_request_scope_takes_the_forwarded_address_only_from_a_listed_proxy() {
    let _backend = crate::auth_service::tests::ONE_BACKEND.lock().await;
    let svc = App::new()
        .wrap(from_fn(log_request_scope))
        .route("/", web::get().to(seen));
    let app = init_service(svc).await;
    let peer: std::net::SocketAddr = "10.9.0.1:40000".parse().unwrap();
    const X: &str = "x-forwarded-for";
    const P1: &str = "10.9.0.1/32";
    const P2: &str = "10.9.0.2/32";
    const IP: &str = "203.0.113.9";
    const S1: &str = "10.9.0.1";
    const B_IP: &[&[u8]] = &[b"203.0.113.9"];
    const TWO: &[&[u8]] = &[b"198.51.100.4", b"203.0.113.9, 10.9.0.1"];
    const TWO_S: &str = "198.51.100.4, 203.0.113.9, 10.9.0.1";
    const BAD: &[&[u8]] = &[b"10.9.9.9", b"\xff"];
    const PORT: &[&[u8]] = &[b"203.0.113.9:443"];
    const FWD: &[&[u8]] = &[b"for=203.0.113.9"];
    type Row = (
        &'static str,
        &'static str,
        &'static str,
        &'static [&'static [u8]],
        Option<&'static str>,
        Option<&'static str>,
    );
    let rows: [Row; 8] = [
        ("no trusted", "", X, B_IP, Some(IP), Some(S1)),
        ("listed proxy", P1, X, B_IP, Some(IP), Some(IP)),
        ("two lines", P1, X, TWO, Some(TWO_S), Some(IP)),
        ("unreadable", P1, X, BAD, Some("10.9.9.9"), None),
        ("port on way", P1, X, PORT, Some("203.0.113.9:443"), None),
        ("no header", P1, X, &[], None, Some(S1)),
        ("unlisted peer", P2, X, B_IP, Some(IP), Some(S1)),
        ("forwarded hdr", P1, "forwarded", FWD, None, Some(S1)),
    ];
    let mut answers = Vec::new();
    for (_, trusted, hdr, lines, _, _) in rows {
        policy_cache().set_trusted_proxies(parse_list(trusted).unwrap());
        let mut req = TestRequest::get().uri("/").peer_addr(peer);
        for line in lines {
            req = req.append_header((hdr, header::HeaderValue::from_bytes(line).unwrap()));
        }
        let body = read_body(call_service(&app, req.to_request()).await).await;
        answers.push(String::from_utf8_lossy(&body).into_owned());
    }
    policy_cache().set_trusted_proxies(Vec::new());
    for ((label, _, _, _, fwd, cli), got) in rows.into_iter().zip(answers) {
        let c = cli.map_or_else(|| "None".to_owned(), |ip| format!("Some({ip})"));
        assert_eq!(got, format!("Some(10.9.0.1) {fwd:?} {c}"), "{label}");
    }
}
