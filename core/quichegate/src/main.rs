// A MASQUE gateway for the tests on quiche, the QUIC library Cloudflare publishes: CONNECT-IP over
// HTTP/3, one tunnel per connection, the IP packets handed to the test over a second UDP socket.
//
//   quichegate <listen> <packets-to> <cert.pem> <key.pem>
//
// It prints "packets <addr>" (where the test sends the packets for the clients) and one line for every
// path event. Settings follow tokio-quiche's defaults; QGATE_* changes them.
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdp};
use std::time::{Duration, Instant};

use quiche::h3::NameValue;

struct Client {
    conn: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
    stream: Option<u64>,
    inner: Option<Ipv4Addr>,
    down: u64,
    dropped: u64,
}

fn env(name: &str, or: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or)
}

static mut SEED: u64 = 0x9e3779b97f4a7c15;
fn cid() -> [u8; 20] {
    let mut b = [0u8; 20];
    for x in b.iter_mut() {
        unsafe {
            SEED ^= SEED << 13;
            SEED ^= SEED >> 7;
            SEED ^= SEED << 17;
            *x = (SEED >> 24) as u8;
        }
    }
    b
}

fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let n = 1usize << (b.first()? >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = (b[0] & 0x3f) as u64;
    for x in &b[1..n] {
        v = v << 8 | *x as u64;
    }
    Some((v, n))
}

fn main() {
    env_logger::init();
    let a: Vec<String> = std::env::args().collect();
    let mut sock = mio::net::UdpSocket::bind(a[1].parse().unwrap()).unwrap();
    let local = sock.local_addr().unwrap();
    let far: SocketAddr = a[2].parse().unwrap();
    let std_pk = StdUdp::bind("127.0.0.1:0").unwrap();
    std_pk.set_nonblocking(true).unwrap();
    let mut pk = mio::net::UdpSocket::from_std(std_pk);
    println!("listen {}", local);
    println!("packets {}", pk.local_addr().unwrap());

    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    cfg.load_cert_chain_from_pem_file(&a[3]).unwrap();
    cfg.load_priv_key_from_pem_file(&a[4]).unwrap();
    cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL).unwrap();
    cfg.set_max_idle_timeout(56_000);
    cfg.set_max_recv_udp_payload_size(1500);
    cfg.set_max_send_udp_payload_size(env("QGATE_SEND", 1350) as usize);
    cfg.set_initial_max_data(10_000_000);
    cfg.set_initial_max_stream_data_bidi_local(1_000_000);
    cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
    cfg.set_initial_max_stream_data_uni(1_000_000);
    cfg.set_initial_max_streams_bidi(100);
    cfg.set_initial_max_streams_uni(100);
    cfg.set_disable_active_migration(env("QGATE_NOMIGRATE", 1) == 1);
    cfg.set_active_connection_id_limit(env("QGATE_CIDS", 2));
    cfg.set_disable_dcid_reuse(env("QGATE_NODCIDREUSE", 0) == 1);
    cfg.discover_pmtu(env("QGATE_PMTU", 0) == 1);
    cfg.enable_dgram(true, 65536, 65536);
    let h3cfg = {
        let mut c = quiche::h3::Config::new().unwrap();
        c.enable_extended_connect(true);
        c
    };
    let spare = env("QGATE_SPARE", 1) == 1;

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);
    poll.registry().register(&mut sock, mio::Token(0), mio::Interest::READABLE).unwrap();
    poll.registry().register(&mut pk, mio::Token(1), mio::Interest::READABLE).unwrap();

    let mut clients: Vec<Client> = Vec::new();
    let mut ids: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 1500];
    let begun = Instant::now();
    loop {
        let wait = clients.iter().filter(|c| !c.conn.is_closed()).filter_map(|c| c.conn.timeout()).min();
        poll.poll(&mut events, Some(wait.unwrap_or(Duration::from_secs(1)))).unwrap();
        for c in clients.iter_mut() {
            if c.conn.timeout() == Some(Duration::ZERO) {
                c.conn.on_timeout();
            }
        }
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let pkt = &mut buf[..n];
            let hdr = match quiche::Header::from_slice(pkt, 20) {
                Ok(h) => h,
                Err(_) => continue,
            };
            let i = match ids.get(hdr.dcid.as_ref()) {
                Some(i) => *i,
                None => {
                    if hdr.ty != quiche::Type::Initial {
                        continue;
                    }
                    let scid = cid();
                    let conn = quiche::accept(&quiche::ConnectionId::from_ref(&scid), None, local, from, &mut cfg).unwrap();
                    clients.push(Client { conn, h3: None, stream: None, inner: None, down: 0, dropped: 0 });
                    let i = clients.len() - 1;
                    ids.insert(scid.to_vec(), i);
                    ids.insert(hdr.dcid.to_vec(), i);
                    i
                }
            };
            let c = &mut clients[i];
            if let Err(e) = c.conn.recv(pkt, quiche::RecvInfo { from, to: local }) {
                println!("{} {i} recv {n} from {from}: {e:?}", begun.elapsed().as_millis());
                continue;
            }
            if c.conn.is_established() && c.h3.is_none() {
                c.h3 = quiche::h3::Connection::with_transport(&mut c.conn, &h3cfg).ok();
            }
            if spare && c.conn.is_established() {
                while c.conn.scids_left() > 0 {
                    let id = cid();
                    ids.insert(id.to_vec(), i);
                    if c.conn.new_scid(&quiche::ConnectionId::from_ref(&id), 7, false).is_err() {
                        break;
                    }
                }
            }
            if let Some(h3) = c.h3.as_mut() {
                while let Ok((id, ev)) = h3.poll(&mut c.conn) {
                    if let quiche::h3::Event::Headers { list, .. } = ev {
                        if list.iter().any(|h| h.name() == b":protocol") {
                            c.stream = Some(id);
                            let rsp = [quiche::h3::Header::new(b":status", b"200"), quiche::h3::Header::new(b"capsule-protocol", b"?1")];
                            h3.send_response(&mut c.conn, id, &rsp, false).unwrap();
                            println!("{} {i} tunnel", begun.elapsed().as_millis());
                        }
                    }
                }
            }
            while let Ok(n) = c.conn.dgram_recv(&mut buf) {
                let d = buf[..n].to_vec();
                let Some((_, a)) = varint(&d) else { continue };
                let Some((ctx, b)) = varint(&d[a..]) else { continue };
                let ip = &d[a + b..];
                if ctx != 0 || ip.len() < 20 {
                    continue;
                }
                if ip[0] >> 4 == 4 {
                    c.inner = Some(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
                }
                let _ = pk.send_to(ip, far);
            }
            while let Some(e) = c.conn.path_event_next() {
                println!("{} {i} path {e:?}", begun.elapsed().as_millis());
            }
        }
        while let Ok((n, _)) = pk.recv_from(&mut buf) {
            let ip = &buf[..n];
            if n < 20 {
                continue;
            }
            let to = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            // the newest tunnel of the address
            let Some(c) = clients.iter_mut().rev().find(|c| c.inner == Some(to) && !c.conn.is_closed()) else { continue };
            let Some(id) = c.stream else { continue };
            let mut d = vec![(id / 4) as u8, 0];
            d.extend_from_slice(ip);
            if c.conn.dgram_send(&d).is_err() {
                c.dropped += 1;
                println!("{} dgram of {n} not taken", begun.elapsed().as_millis());
            } else {
                c.down += 1;
            }
        }
        for (i, c) in clients.iter_mut().enumerate() {
            loop {
                match c.conn.send(&mut out) {
                    Ok((n, info)) => {
                        let _ = sock.send_to(&out[..n], info.to);
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => {
                        println!("{} {i} send: {e:?}", begun.elapsed().as_millis());
                        c.conn.close(false, 1, b"fail").ok();
                        break;
                    }
                }
            }
            while let Some(e) = c.conn.path_event_next() {
                println!("{} {i} path {e:?}", begun.elapsed().as_millis());
            }
            if c.conn.is_closed() && c.stream.take().is_some() {
                println!("{} {i} closed {:?} {:?} {:?}", begun.elapsed().as_millis(), c.conn.local_error(), c.conn.peer_error(), c.conn.is_timed_out());
            }
        }
    }
}
