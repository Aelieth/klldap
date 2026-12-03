//! Where a listener binds (plan-084 F6): `::` takes IPv4 clients too, whatever the host's
//! `bindv6only`; admin-only mode listens on the loopback of both families.

use actix_rt::net::TcpStream;
use actix_server::{ServerBuilder, ServerServiceFactory};
use std::net::{Ipv6Addr, SocketAddr, TcpListener};

/// The host admin-only mode gives a `::` listener: 127.0.0.1 and ::1.
pub const LOOPBACKS: &str = "loopback";

const BACKLOG: i32 = 2048;

/// The addresses a configured host stands for.
pub fn addresses(host: &str) -> Vec<&str> {
    match host {
        LOOPBACKS => vec!["127.0.0.1", "::1"],
        _ => vec![host],
    }
}

/// A host as the log names it.
pub fn describe(host: &str) -> String {
    addresses(host).join(" and ")
}

/// Whether this host can listen on `address`: interfaces with IPv6 off take `::` but not `::1`.
pub fn can_listen_on(address: Ipv6Addr) -> bool {
    TcpListener::bind((address, 0)).is_ok()
}

/// `[::]:port` with IPV6_V6ONLY off, so IPv4 clients reach it as mapped addresses.
fn dual_stack(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Binds `factory` on every address `host` stands for.
pub fn bind<F>(
    mut builder: ServerBuilder,
    name: &str,
    host: &str,
    port: u16,
    factory: F,
) -> std::io::Result<ServerBuilder>
where
    F: ServerServiceFactory<TcpStream>,
{
    for address in addresses(host) {
        builder = match address {
            "::" => builder.listen(name, dual_stack(port)?, factory.clone())?,
            _ => builder.bind(name, (address, port), factory.clone())?,
        };
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_a_host_stands_for_its_addresses() {
        assert_eq!(addresses(LOOPBACKS), ["127.0.0.1", "::1"]);
        assert_eq!(addresses("::"), ["::"]);
        assert_eq!(addresses("192.0.2.7"), ["192.0.2.7"]);
        assert_eq!(describe(LOOPBACKS), "127.0.0.1 and ::1");
    }

    // Addendum F (a): an IPv4 client reaches a `::` listener, seen as a.b.c.d once canonical.
    #[test]
    fn test_a_dual_stack_listener_takes_an_ipv4_client() {
        if !can_listen_on(Ipv6Addr::UNSPECIFIED) {
            return;
        }
        let listener = dual_stack(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_, peer) = listener.accept().unwrap();
        assert_eq!(peer.ip().to_canonical().to_string(), "127.0.0.1");
    }
}
