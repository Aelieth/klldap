"""Hand-made StartTLS client for the gate. Stdlib only.
rows: F_HOST F_PORT F_DN F_PW F_OUT. Writes f-oid.txt and f-row4.txt through f-row7.txt.
ldaps: F_HOST F_PORT F_OUT. Writes f-row4-ldaps.txt.
"""
import sys

def rows():
    import os, socket, ssl, time
    host = os.environ["F_HOST"]
    port = int(os.environ["F_PORT"])
    dn = os.environ["F_DN"].encode()
    pw = os.environ["F_PW"].encode()
    out = os.environ["F_OUT"]

    def der_len(n):
        if n < 0x80:
            return bytes([n])
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    def msg(mid, op):
        body = bytes([0x02, 0x01, mid]) + op
        return bytes([0x30]) + der_len(len(body)) + body

    def extended(oid):
        enc = oid.encode("ascii")
        name = bytes([0x80]) + der_len(len(enc)) + enc
        return bytes([0x77]) + der_len(len(name)) + name

    def bind(name, password):
        inner = (
            bytes([0x02, 0x01, 0x03, 0x04])
            + der_len(len(name))
            + name
            + bytes([0x80])
            + der_len(len(password))
            + password
        )
        return bytes([0x60]) + der_len(len(inner)) + inner

    def result_codes(buf):
        codes = []
        i = 0
        while i + 2 < len(buf):
            if buf[i] == 0x0A and buf[i + 1] == 0x01:
                codes.append(buf[i + 2])
                i += 3
            else:
                i += 1
        return codes

    def read_some(sock, seconds):
        sock.settimeout(seconds)
        data = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ssl.SSLError):
            pass
        return data

    def write(name, text):
        open(os.path.join(out, name), "w").write(text)

    def connect():
        return socket.create_connection((host, port), 5)

    STARTTLS = msg(1, extended("1.3.6.1.4.1.1466.20037"))
    EXPECT = bytes.fromhex(
        "301d02010177188016312e332e362e312e342e312e313436362e3230303337"
    )
    write("f-oid.txt", "match=%s len=%d\n" % (STARTTLS == EXPECT, len(STARTTLS)))
    if STARTTLS != EXPECT:
        write("f-row4.txt", "codes=[] oid_mismatch\n")
        write("f-row5.txt", "bytes=0 codes=[] closed=False oid_mismatch\n")
        write("f-row6.txt", "before=[] after=[] oid_mismatch\n")
        write("f-row7.txt", "elapsed=0 dropped=False oid_mismatch\n")
        raise SystemExit(0)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        s = connect()
        s.sendall(STARTTLS)
        read_some(s, 3)
        tls = ctx.wrap_socket(s, server_hostname=host)
        tls.sendall(STARTTLS)
        second = read_some(tls, 3)
        write("f-row4.txt", "codes=%s\n" % result_codes(second))
        try:
            tls.close()
        except Exception:
            pass
    except Exception as exc:
        write("f-row4.txt", "codes=[] error=%s\n" % type(exc).__name__)

    try:
        s = connect()
        s.sendall(msg(1, bind(dn, pw)))
        read_some(s, 3)
        s.sendall(STARTTLS)
        read_some(s, 3)
        tls = ctx.wrap_socket(s, server_hostname=host)
        whoami = extended("1.3.6.1.4.1.4203.1.11.3")
        tls.sendall(msg(3, whoami))
        who = read_some(tls, 3)
        tls.sendall(msg(4, bind(dn, pw)))
        read_some(tls, 3)
        tls.sendall(msg(5, whoami))
        who2 = read_some(tls, 3)
        write("f-row6.txt", "before=%s after=%s\n" % (result_codes(who), result_codes(who2)))
        try:
            tls.close()
        except Exception:
            pass
    except Exception as exc:
        write("f-row6.txt", "before=[] after=[] error=%s\n" % type(exc).__name__)

    try:
        s = connect()
        packet = STARTTLS + msg(2, bind(dn, pw))
        s.sendall(packet)
        got = read_some(s, 2)
        closed = False
        try:
            s.settimeout(2)
            more = s.recv(4096)
            if more == b"":
                closed = True
            else:
                got += more
        except Exception:
            closed = True
        write(
            "f-row5.txt",
            "bytes=%d codes=%s closed=%s hex=%s\n"
            % (len(got), result_codes(got), closed, got[:80].hex()),
        )
        try:
            s.close()
        except Exception:
            pass
    except Exception as exc:
        write("f-row5.txt", "bytes=0 codes=[] closed=False error=%s\n" % type(exc).__name__)

    try:
        s = connect()
        s.sendall(STARTTLS)
        data = b""
        s.settimeout(0.2)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                if result_codes(data):
                    break
                continue
            if not chunk:
                break
            data += chunk
            if result_codes(data):
                break
        t0 = time.monotonic()
        s.settimeout(25)
        dropped = False
        try:
            while True:
                chunk = s.recv(4096)
                if chunk == b"":
                    dropped = True
                    break
        except Exception:
            dropped = True
        elapsed = time.monotonic() - t0
        write("f-row7.txt", "elapsed=%.2f dropped=%s\n" % (elapsed, dropped))
        try:
            s.close()
        except Exception:
            pass
    except Exception as exc:
        write("f-row7.txt", "elapsed=0 dropped=False error=%s\n" % type(exc).__name__)


def ldaps():
    import os, socket, ssl
    host = os.environ["F_HOST"]
    port = int(os.environ["F_PORT"])
    out = os.environ["F_OUT"]

    def der_len(n):
        if n < 0x80:
            return bytes([n])
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    def msg(mid, op):
        body = bytes([0x02, 0x01, mid]) + op
        return bytes([0x30]) + der_len(len(body)) + body

    def extended(oid):
        enc = oid.encode("ascii")
        name = bytes([0x80]) + der_len(len(enc)) + enc
        return bytes([0x77]) + der_len(len(name)) + name

    packet = msg(1, extended("1.3.6.1.4.1.1466.20037"))
    expect = bytes.fromhex("301d02010177188016312e332e362e312e342e312e313436362e3230303337")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), 5)
    tls = ctx.wrap_socket(raw, server_hostname=host)
    tls.sendall(packet)
    tls.settimeout(3)
    data = b""
    try:
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception:
        pass
    codes = []
    i = 0
    while i + 2 < len(data):
        if data[i] == 0x0A and data[i + 1] == 0x01:
            codes.append(data[i + 2])
            i += 3
        else:
            i += 1
    open(out + "/f-row4-ldaps.txt", "w").write(
        "codes=%s oid_match=%s\n" % (codes, packet == expect)
    )


if __name__ == "__main__":
    {"rows": rows, "ldaps": ldaps}[sys.argv[1]]()
