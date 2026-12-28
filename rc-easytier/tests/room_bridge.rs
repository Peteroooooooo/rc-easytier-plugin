use easytier_core::config::toml::{ConfigLoader, TomlConfig};
use rc_easytier::{Config, Room};
use std::time::Duration;
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

fn name(n: u32) -> String {
    format!("rc-{n:064x}")
}
fn loopback_config(
    n: u32,
    proto: &str,
    host: Option<u16>,
    secure_mode: bool,
    peers: Vec<String>,
) -> TomlConfig {
    let c = Config {
        room_name: "loopback-room".into(),
        room_secret: "test-only".into(),
        hostname: name(n),
        peers,
        host_udp_port: host,
        secure_mode,
        enable_ipv6: false,
    };
    let native = c.native().unwrap();
    native.set_listeners(vec![format!("{proto}://127.0.0.1:0").parse().unwrap()]);
    native.set_stun_servers(Some(vec![]));
    native.set_tcp_stun_servers(Some(vec![]));
    native.set_stun_servers_v6(Some(vec![]));
    let mut f = native.get_flags();
    f.disable_p2p = true;
    f.disable_upnp = true;
    f.disable_udp_hole_punching = true;
    f.disable_tcp_hole_punching = true;
    native.set_flags(f);
    native
}

async fn node(n: u32, proto: &str, host: Option<u16>, secure_mode: bool) -> Room {
    Room::open(loopback_config(n, proto, host, secure_mode, vec![]), host)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secure_room_connects_with_native_peer_pin() {
    let host = loopback_config(21, "tcp", None, true, vec![]);
    let public = host.get_secure_mode().unwrap().local_public_key.unwrap();
    let host = Room::open(host, None).await.unwrap();
    let url = host
        .instance
        .running_listeners()
        .into_iter()
        .find(|u| u.scheme() == "tcp")
        .unwrap();
    let viewer = Room::open(
        loopback_config(
            22,
            "tcp",
            None,
            true,
            vec![format!("{url}#pubkey={public}")],
        ),
        None,
    )
    .await
    .unwrap();
    route(&viewer, &host, 1).await;
    viewer.stop().await.unwrap();
    host.stop().await.unwrap();
}
fn connect(a: &Room, b: &Room, proto: &str) {
    let mut url = b
        .instance
        .running_listeners()
        .into_iter()
        .find(|u| u.scheme() == proto)
        .unwrap();
    url.set_host(Some("127.0.0.1")).unwrap();
    a.instance.add_connector(url).unwrap();
}
async fn route(a: &Room, b: &Room, cost: i32) {
    timeout(Duration::from_secs(45), async {
        loop {
            if a.instance
                .peer_manager()
                .list_route_snapshots()
                .await
                .iter()
                .any(|r| r.peer_id == b.instance.peer_id() && r.cost == cost)
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("route did not converge")
}
async fn udp() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}
async fn received(s: &UdpSocket) -> (Vec<u8>, std::net::SocketAddr) {
    let mut buf = [0; 8192];
    let (n, addr) = timeout(Duration::from_secs(4), s.recv_from(&mut buf))
        .await
        .expect("expected datagram")
        .unwrap();
    (buf[..n].into(), addr)
}
async fn absent(s: &UdpSocket) {
    let mut buf = [0; 8192];
    assert!(
        timeout(Duration::from_millis(700), s.recv(&mut buf))
            .await
            .is_err(),
        "unexpected delivery"
    )
}
async fn exercise(proto: &str) {
    let (ha, hb, va, vb) = (udp().await, udp().await, udp().await, udp().await);
    let a = node(1, proto, Some(ha.local_addr().unwrap().port()), false).await;
    let b = node(2, proto, Some(hb.local_addr().unwrap().port()), false).await;
    let to_b = a.ensure_forward(&name(2)).await.unwrap();
    assert_eq!(to_b, a.ensure_forward(&name(2)).await.unwrap());
    let to_a = b.ensure_forward(&name(1)).await.unwrap();
    connect(&b, &a, proto);
    route(&a, &b, 1).await;
    route(&b, &a, 1).await;
    for n in [64, 1380] {
        let (x, y) = (vec![31; n], vec![97; n]);
        va.send_to(&x, ("127.0.0.1", to_b)).await.unwrap();
        vb.send_to(&y, ("127.0.0.1", to_a)).await.unwrap();
        // Both viewers allocate SID zero first. Each direction must reach its own host.
        let (p, source_a) = received(&ha).await;
        assert_eq!(p, y);
        let (q, source_b) = received(&hb).await;
        assert_eq!(q, x);
        ha.send_to(&p, source_a).await.unwrap();
        hb.send_to(&q, source_b).await.unwrap();
        assert_eq!(received(&va).await.0, x);
        assert_eq!(received(&vb).await.0, y);
    }
    va.send_to(&vec![1; 1381], ("127.0.0.1", to_b))
        .await
        .unwrap();
    absent(&hb).await;
    let s = a.status().await.unwrap();
    assert!(
        s["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["hostname"] == name(2)
                && r["direct"] == true
                && r["tunnel_type"] == proto
                && r["transport"]
                    == if matches!(proto, "udp" | "quic" | "wg") {
                        "udp"
                    } else {
                        "tcp"
                    })
    );
    let dup = node(2, proto, None, false).await;
    connect(&dup, &a, proto);
    route(&a, &dup, 1).await;
    assert!(a.ensure_forward(&name(2)).await.is_err());
    va.send_to(b"duplicate", ("127.0.0.1", to_b)).await.unwrap();
    absent(&hb).await;
    dup.stop().await.unwrap();
    b.stop().await.unwrap();
    a.stop().await.unwrap();
    drop(UdpSocket::bind(("127.0.0.1", to_b)).await.unwrap());
    let restarted = node(1, proto, None, false).await;
    assert!(restarted.ensure_forward(&name(2)).await.unwrap() > 0);
    restarted.stop().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_udp() {
    exercise("udp").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_tcp() {
    exercise("tcp").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_ws() {
    exercise("ws").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_wss() {
    exercise("wss").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_wg() {
    exercise("wg").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_quic() {
    exercise("quic").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_hop_never_forwards() {
    for secure_mode in [false, true] {
        let (h, v) = (udp().await, udp().await);
        let a = node(10, "tcp", None, secure_mode).await;
        let m = node(11, "tcp", None, secure_mode).await;
        let b = node(12, "tcp", Some(h.local_addr().unwrap().port()), secure_mode).await;
        connect(&a, &m, "tcp");
        connect(&b, &m, "tcp");
        route(&a, &b, 2).await;
        let p = a.ensure_forward(&name(12)).await.unwrap();
        v.send_to(b"no relay", ("127.0.0.1", p)).await.unwrap();
        absent(&h).await;
        route(&a, &b, 2).await;
        let status = a.status().await.unwrap();
        assert!(
            status["peers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["peer_id"] == b.instance.peer_id()
                    && r["direct"] == false
                    && r["tunnel_type"].is_null()
                    && r["transport"].is_null()
                    && r["latency_ms"].is_null())
        );
        // Change only the route while preserving the local port and both peers.
        let direct = b
            .instance
            .running_listeners()
            .into_iter()
            .find(|u| u.scheme() == "tcp")
            .unwrap();
        a.instance.add_connector(direct.clone()).unwrap();
        route(&a, &b, 1).await;
        route(&b, &a, 1).await;
        v.send_to(b"direct", ("127.0.0.1", p)).await.unwrap();
        let (body, addr) = received(&h).await;
        assert_eq!(&body, b"direct");
        assert!(a.instance.remove_connector(&direct));
        let map = a.instance.peer_manager().get_peer_map();
        for c in map.list_peer_conns(b.instance.peer_id()).await.unwrap() {
            map.close_peer_conn(b.instance.peer_id(), &c.conn_id.parse().unwrap())
                .await
                .unwrap();
        }
        route(&a, &b, 2).await;
        route(&b, &a, 2).await;
        h.send_to(b"host-after-fallback", addr).await.unwrap();
        absent(&v).await;
        v.send_to(b"viewer-after-fallback", ("127.0.0.1", p))
            .await
            .unwrap();
        absent(&h).await;
        a.stop().await.unwrap();
        b.stop().await.unwrap();
        m.stop().await.unwrap();
    }
}
