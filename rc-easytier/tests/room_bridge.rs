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
        relay_peer: None,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_matches_host_socket_and_current_path() {
    for (proto, path_kind) in [("udp", "direct_udp"), ("tcp", "direct_tcp")] {
        let (host_udp, viewer_udp) = (udp().await, udp().await);
        let host = node(
            31,
            proto,
            Some(host_udp.local_addr().unwrap().port()),
            false,
        )
        .await;
        let via = node(32, proto, None, false).await;
        let viewer = node(33, proto, None, false).await;
        connect(&host, &via, proto);
        connect(&viewer, &via, proto);
        route(&host, &viewer, 2).await;

        let current_peer = |status: &serde_json::Value| {
            status["peers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["peer_id"] == viewer.instance.peer_id())
                .unwrap()
                .clone()
        };
        let status = host.status().await.unwrap();
        assert_eq!(current_peer(&status)["path_kind"], "discovery_only");
        assert_eq!(status["inbound_ports"], serde_json::json!([]));

        connect(&viewer, &host, proto);
        route(&viewer, &host, 1).await;
        route(&host, &viewer, 1).await;
        let forward = viewer.ensure_forward(&name(31)).await.unwrap();
        viewer_udp
            .send_to(b"status", ("127.0.0.1", forward))
            .await
            .unwrap();
        let (body, source) = received(&host_udp).await;
        assert_eq!(body, b"status");
        let status = host.status().await.unwrap();
        assert_eq!(current_peer(&status)["path_kind"], path_kind);
        assert_eq!(
            status["inbound_ports"],
            serde_json::json!([{
                "peer_id": viewer.instance.peer_id(), "hostname": name(33),
                "port": source.port(), "path_kind": path_kind
            }])
        );
        assert_eq!(
            viewer.status().await.unwrap()["inbound_ports"],
            serde_json::json!([])
        );

        let listener = host
            .instance
            .running_listeners()
            .into_iter()
            .find(|u| u.scheme() == proto)
            .unwrap();
        assert!(viewer.instance.remove_connector(&listener));
        let map = viewer.instance.peer_manager().get_peer_map();
        let id = host.instance.peer_id();
        for conn in map.list_peer_conns(id).await.unwrap() {
            map.close_peer_conn(id, &conn.conn_id.parse().unwrap())
                .await
                .unwrap();
        }
        route(&host, &viewer, 2).await;
        let status = host.status().await.unwrap();
        assert_eq!(current_peer(&status)["path_kind"], "discovery_only");
        assert_eq!(
            status["inbound_ports"],
            serde_json::json!([{
                "peer_id": viewer.instance.peer_id(), "hostname": name(33),
                "port": source.port(), "path_kind": "discovery_only"
            }])
        );
        viewer.stop().await.unwrap();
        host.stop().await.unwrap();
        via.stop().await.unwrap();
    }
}

fn stock_relay_config(
    n: u32,
    proto: &str,
    network_name: &str,
    network_secret: &str,
    secure_mode: bool,
    allow_relay_data: bool,
    whitelist: &str,
) -> TomlConfig {
    let c = Config {
        room_name: network_name.into(),
        room_secret: network_secret.into(),
        hostname: name(n),
        peers: vec![],
        relay_peer: None,
        host_udp_port: None,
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
    f.disable_relay_data = !allow_relay_data;
    f.relay_network_whitelist = whitelist.into();
    native.set_flags(f);
    native
}

fn client_with_relay_config(
    n: u32,
    proto: &str,
    host: Option<u16>,
    secure_mode: bool,
    peers: Vec<String>,
    relay_peer: Option<String>,
) -> (TomlConfig, Option<url::Url>) {
    let c = Config {
        room_name: "loopback-room".into(),
        room_secret: "test-only".into(),
        hostname: name(n),
        peers,
        relay_peer,
        host_udp_port: host,
        secure_mode,
        enable_ipv6: false,
    };
    let native = c.native().unwrap();
    let relay_url = c.relay_peer_url().unwrap();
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
    (native, relay_url)
}

fn listener_url(r: &Room, proto: &str) -> String {
    let mut url = r
        .instance
        .running_listeners()
        .into_iter()
        .find(|u| u.scheme() == proto)
        .unwrap();
    url.set_host(Some("127.0.0.1")).unwrap();
    url.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_hosted_relay_same_net_mtu_and_transition() {
    for secure_mode in [false, true] {
        let (host_udp, viewer_udp) = (udp().await, udp().await);
        let relay = Room::open(
            stock_relay_config(
                40,
                "tcp",
                "loopback-room",
                "test-only",
                secure_mode,
                true,
                "",
            ),
            None,
        )
        .await
        .unwrap();
        let relay_addr = listener_url(&relay, "tcp");

        let (host_cfg, host_relay) = client_with_relay_config(
            41,
            "tcp",
            Some(host_udp.local_addr().unwrap().port()),
            secure_mode,
            vec![],
            Some(relay_addr.clone()),
        );
        let (viewer_cfg, viewer_relay) = client_with_relay_config(
            42,
            "tcp",
            None,
            secure_mode,
            vec![],
            Some(relay_addr.clone()),
        );
        let host = Room::open_with_relay(
            host_cfg,
            Some(host_udp.local_addr().unwrap().port()),
            host_relay,
        )
        .await
        .unwrap();
        let viewer = Room::open_with_relay(viewer_cfg, None, viewer_relay)
            .await
            .unwrap();

        route(&viewer, &host, 2).await;
        route(&host, &viewer, 2).await;

        let forward = viewer.ensure_forward(&name(41)).await.unwrap();
        // In secure_mode the first datagram triggers end-to-end Noise relay handshake; retry briefly.
        let mut received_first = None;
        for _ in 0..20 {
            viewer_udp
                .send_to(&vec![42u8; 1280], ("127.0.0.1", forward))
                .await
                .unwrap();
            let mut buf = [0u8; 8192];
            if let Ok(Ok((n, addr))) =
                timeout(Duration::from_millis(250), host_udp.recv_from(&mut buf)).await
            {
                received_first = Some((buf[..n].to_vec(), addr));
                break;
            }
        }
        let (body, host_src) = received_first.expect("1280B relayed datagram should arrive");
        assert_eq!(body, vec![42u8; 1280]);

        host_udp.send_to(&vec![77u8; 1280], host_src).await.unwrap();
        assert_eq!(received(&viewer_udp).await.0, vec![77u8; 1280]);

        // 1281B exceeds RELAY_LIMIT and must be dropped on relay path.
        viewer_udp
            .send_to(&vec![99u8; 1281], ("127.0.0.1", forward))
            .await
            .unwrap();
        absent(&host_udp).await;

        // Status reports direct=false and path_kind="self_hosted_relay" + inbound_ports.
        let v_status = viewer.status().await.unwrap();
        let h_peer = v_status["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["peer_id"] == host.instance.peer_id())
            .unwrap();
        assert_eq!(h_peer["direct"], false);
        assert_eq!(h_peer["path_kind"], "self_hosted_relay");

        let h_status = host.status().await.unwrap();
        assert_eq!(
            h_status["inbound_ports"],
            serde_json::json!([{
                "peer_id": viewer.instance.peer_id(),
                "hostname": name(42),
                "port": host_src.port(),
                "path_kind": "self_hosted_relay"
            }])
        );

        // Upgrade same port to 1-hop direct: 1380B now succeeds and path_kind becomes direct_tcp.
        let direct = host
            .instance
            .running_listeners()
            .into_iter()
            .find(|u| u.scheme() == "tcp")
            .unwrap();
        viewer.instance.add_connector(direct.clone()).unwrap();
        route(&viewer, &host, 1).await;
        route(&host, &viewer, 1).await;
        viewer_udp
            .send_to(&vec![55u8; 1380], ("127.0.0.1", forward))
            .await
            .unwrap();
        let (body, _) = received(&host_udp).await;
        assert_eq!(body, vec![55u8; 1380]);
        let h_status = host.status().await.unwrap();
        assert_eq!(h_status["inbound_ports"][0]["path_kind"], "direct_tcp");

        // Drop direct link -> falls back to self_hosted_relay on the same port.
        assert!(viewer.instance.remove_connector(&direct));
        let map = viewer.instance.peer_manager().get_peer_map();
        let hid = host.instance.peer_id();
        for c in map.list_peer_conns(hid).await.unwrap() {
            map.close_peer_conn(hid, &c.conn_id.parse().unwrap())
                .await
                .unwrap();
        }
        route(&viewer, &host, 2).await;
        route(&host, &viewer, 2).await;
        viewer_udp
            .send_to(b"back-to-relay", ("127.0.0.1", forward))
            .await
            .unwrap();
        assert_eq!(received(&host_udp).await.0, b"back-to-relay");
        let h_status = host.status().await.unwrap();
        assert_eq!(
            h_status["inbound_ports"][0]["path_kind"],
            "self_hosted_relay"
        );

        viewer.stop().await.unwrap();
        host.stop().await.unwrap();
        relay.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_hosted_relay_foreign_net_and_isolation() {
    let (host_udp, viewer_udp) = (udp().await, udp().await);
    // Stock server in a different network with whitelist allowing our room.
    let foreign_relay = Room::open(
        stock_relay_config(
            50,
            "tcp",
            "relay-server-net",
            "relay-secret",
            false,
            true,
            "*",
        ),
        None,
    )
    .await
    .unwrap();
    let relay_addr = listener_url(&foreign_relay, "tcp");

    let (host_cfg, host_relay) = client_with_relay_config(
        51,
        "tcp",
        Some(host_udp.local_addr().unwrap().port()),
        false,
        vec![],
        Some(relay_addr.clone()),
    );
    let (viewer_cfg, viewer_relay) = client_with_relay_config(
        52,
        "tcp",
        None,
        false,
        vec![],
        Some(relay_addr.clone()),
    );
    let host = Room::open_with_relay(
        host_cfg,
        Some(host_udp.local_addr().unwrap().port()),
        host_relay,
    )
    .await
    .unwrap();
    let viewer = Room::open_with_relay(viewer_cfg, None, viewer_relay)
        .await
        .unwrap();

    route(&viewer, &host, 2).await;
    route(&host, &viewer, 2).await;

    let forward = viewer.ensure_forward(&name(51)).await.unwrap();
    viewer_udp
        .send_to(b"foreign-relay-ping", ("127.0.0.1", forward))
        .await
        .unwrap();
    let (body, host_src) = received(&host_udp).await;
    assert_eq!(body, b"foreign-relay-ping");
    host_udp
        .send_to(b"foreign-relay-pong", host_src)
        .await
        .unwrap();
    assert_eq!(received(&viewer_udp).await.0, b"foreign-relay-pong");

    // Unauthorized client (relay_peer: None) connected to the same relay cannot send/receive RCE1.
    let (unauth_cfg, unauth_relay) = client_with_relay_config(
        53,
        "tcp",
        None,
        false,
        vec![relay_addr.clone()],
        None,
    );
    let unauth = Room::open_with_relay(unauth_cfg, None, unauth_relay)
        .await
        .unwrap();
    route(&unauth, &host, 2).await;
    let unauth_fwd = unauth.ensure_forward(&name(51)).await.unwrap();
    let unauth_udp = udp().await;
    unauth_udp
        .send_to(b"should-drop", ("127.0.0.1", unauth_fwd))
        .await
        .unwrap();
    absent(&host_udp).await;

    unauth.stop().await.unwrap();
    viewer.stop().await.unwrap();
    host.stop().await.unwrap();
    foreign_relay.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_server_with_disable_relay_data_blocks_d2() {
    let (host_udp, viewer_udp) = (udp().await, udp().await);
    let blocked_relay = Room::open(
        stock_relay_config(
            60,
            "tcp",
            "loopback-room",
            "test-only",
            false,
            false,
            "",
        ),
        None,
    )
    .await
    .unwrap();
    let relay_addr = listener_url(&blocked_relay, "tcp");

    let (host_cfg, host_relay) = client_with_relay_config(
        61,
        "tcp",
        Some(host_udp.local_addr().unwrap().port()),
        false,
        vec![],
        Some(relay_addr.clone()),
    );
    let (viewer_cfg, viewer_relay) = client_with_relay_config(
        62,
        "tcp",
        None,
        false,
        vec![],
        Some(relay_addr.clone()),
    );
    let host = Room::open_with_relay(
        host_cfg,
        Some(host_udp.local_addr().unwrap().port()),
        host_relay,
    )
    .await
    .unwrap();
    let viewer = Room::open_with_relay(viewer_cfg, None, viewer_relay)
        .await
        .unwrap();

    route(&viewer, &host, 2).await;
    let forward = viewer.ensure_forward(&name(61)).await.unwrap();
    viewer_udp
        .send_to(b"blocked-by-server", ("127.0.0.1", forward))
        .await
        .unwrap();
    absent(&host_udp).await;

    viewer.stop().await.unwrap();
    host.stop().await.unwrap();
    blocked_relay.stop().await.unwrap();
}
