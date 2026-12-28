mod ffi;
mod raw_udp_bridge;
use anyhow::{Result, anyhow, ensure};
use easytier::instance::factory::{NativeCoreInstance, create_native_instance};
use easytier::proto::common::SecureModeConfig;
use easytier_core::config::normalize_secure_mode_config;
use easytier_core::config::toml::{ConfigLoader, NetworkIdentity, PeerConfig, TomlConfig};
use easytier_core::peers::peer_manager::DirectPeerKey;
use raw_udp_bridge::{Event, Filter};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

#[derive(Deserialize)]
pub struct Config {
    pub room_name: String,
    pub room_secret: String,
    pub hostname: String,
    pub peers: Vec<String>,
    #[serde(default)]
    pub relay_peer: Option<String>,
    pub host_udp_port: Option<u16>,
    #[serde(default)]
    pub secure_mode: bool,
    #[serde(default = "default_ipv6")]
    pub enable_ipv6: bool,
}
fn default_ipv6() -> bool {
    true
}

fn valid_name(s: &str) -> bool {
    s.len() == 67
        && s.strip_prefix("rc-").is_some_and(|id| {
            id.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}
impl Config {
    fn parse_peer(&self, peer: &str) -> Result<PeerConfig> {
        let mut uri = url::Url::parse(peer).map_err(|_| anyhow!("invalid peer address"))?;
        let is_ws = matches!(uri.scheme(), "ws" | "wss");
        ensure!(
            matches!(uri.scheme(), "tcp" | "udp" | "ws" | "wss" | "wg" | "quic")
                && uri.host().is_some()
                && uri.port_or_known_default().is_some_and(|p| p != 0)
                && uri.username().is_empty()
                && uri.password().is_none()
                && uri.query().is_none()
                && (is_ws || uri.path().is_empty()),
            "invalid peer address"
        );
        let peer_public_key = if let Some(fragment) = uri.fragment() {
            ensure!(self.secure_mode, "pinned peers require secure_mode");
            let key = fragment
                .strip_prefix("pubkey=")
                .ok_or_else(|| anyhow!("invalid peer key fragment"))?;
            let key_config = SecureModeConfig {
                local_public_key: Some(key.into()),
                ..Default::default()
            };
            key_config
                .public_key()
                .map_err(|_| anyhow!("invalid peer public key"))?;
            uri.set_fragment(None);
            key_config.local_public_key
        } else {
            None
        };
        Ok(PeerConfig {
            uri,
            peer_public_key,
        })
    }

    pub fn relay_peer_url(&self) -> Result<Option<url::Url>> {
        self.relay_peer
            .as_deref()
            .map(|raw| self.parse_peer(raw).map(|p| p.uri))
            .transpose()
    }

    pub fn native(&self) -> Result<TomlConfig> {
        ensure!(
            valid_name(&self.hostname)
                && !self.room_name.is_empty()
                && !self.room_secret.is_empty()
                && self.host_udp_port != Some(0),
            "invalid room configuration"
        );
        let config = TomlConfig::default();
        let mut flags = config.get_flags();
        flags.default_protocol = "udp".into();
        flags.enable_ipv6 = self.enable_ipv6;
        flags.enable_encryption = true;
        flags.no_tun = true;
        flags.disable_relay_data = true;
        flags.relay_network_whitelist.clear();
        flags.bind_device = false;
        config.set_flags(flags);
        if self.secure_mode {
            config.set_secure_mode(Some(normalize_secure_mode_config(SecureModeConfig {
                enabled: true,
                ..Default::default()
            })?));
        }
        config.set_dhcp(false);
        config.set_dhcpv6(false);
        config.set_ipv6_public_addr_auto(false);
        config.set_hostname(Some(self.hostname.clone()));
        config.set_network_identity(NetworkIdentity::new(
            self.room_name.clone(),
            self.room_secret.clone(),
        ));
        config.set_listeners(vec!["tcp://0.0.0.0:0".parse()?, "udp://0.0.0.0:0".parse()?]);
        let mut peers = Vec::new();
        for peer in &self.peers {
            let parsed = self.parse_peer(peer)?;
            ensure!(
                !peers
                    .iter()
                    .any(|p: &PeerConfig| p.uri == parsed.uri
                        && p.peer_public_key != parsed.peer_public_key),
                "conflicting pins for peer address"
            );
            peers.push(parsed);
        }
        if let Some(relay_raw) = self.relay_peer.as_deref() {
            let relay = self.parse_peer(relay_raw)?;
            ensure!(
                !peers
                    .iter()
                    .any(|p: &PeerConfig| p.uri == relay.uri
                        && p.peer_public_key != relay.peer_public_key),
                "conflicting pins for peer address"
            );
            if !peers.iter().any(|p: &PeerConfig| p.uri == relay.uri) {
                peers.push(relay);
            }
        }
        config.set_peers(peers);
        Ok(config)
    }
}
fn transport_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "udp" | "wg" | "quic" => Some("udp"),
        "tcp" | "ws" | "wss" => Some("tcp"),
        _ => None,
    }
}

pub struct Room {
    pub instance: Arc<NativeCoreInstance>,
    hostname: String,
    relay_peer: Option<url::Url>,
    tx: mpsc::Sender<Event>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}
impl Room {
    pub async fn open(config: TomlConfig, port: Option<u16>) -> Result<Self> {
        Self::open_with_relay(config, port, None).await
    }

    pub async fn open_with_relay(
        config: TomlConfig,
        port: Option<u16>,
        relay_peer: Option<url::Url>,
    ) -> Result<Self> {
        let hostname = config.get_hostname();
        let instance = create_native_instance(config)?;
        let (tx, rx) = mpsc::channel(256);
        instance
            .peer_manager()
            .add_packet_process_pipeline(Box::new(Filter(tx.clone())))
            .await;
        instance.start().await?;
        let (stop, done) = oneshot::channel();
        let task = tokio::spawn(raw_udp_bridge::run(
            instance.peer_manager().clone(),
            hostname.clone(),
            port,
            relay_peer.clone(),
            tx.clone(),
            rx,
            done,
        ));
        Ok(Self {
            instance,
            hostname,
            relay_peer,
            tx,
            stop,
            task,
        })
    }
    pub async fn ensure_forward(&self, name: &str) -> Result<u16> {
        ensure!(
            valid_name(name) && name != self.hostname,
            "invalid target hostname"
        );
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Event::Forward(name.to_owned(), tx))
            .await
            .map_err(|_| anyhow!("bridge stopped"))?;
        rx.await?
    }
    pub async fn status(&self) -> Result<Value> {
        let pm = self.instance.peer_manager();
        let routes = pm.list_route_snapshots().await;
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Event::Ports(tx))
            .await
            .map_err(|_| anyhow!("bridge stopped"))?;
        let ports = rx.await?;
        let mut inbound_ports = Vec::new();
        let mut names = HashMap::new();
        for r in &routes {
            *names.entry(&r.hostname).or_insert(0) += 1;
        }
        let relay_id = self
            .relay_peer
            .as_ref()
            .and_then(|u| pm.peer_id_by_client_url(u));
        let mut peers = Vec::new();
        for r in &routes {
            if !valid_name(&r.hostname) || r.peer_id == pm.my_peer_id() {
                continue;
            }
            let unique = names[&r.hostname] == 1 && r.hostname != self.hostname;
            let conn = if unique
                && r.cost == 1
                && r.next_hop_peer_id == r.peer_id
                && let Some(peer) = pm.get_peer_map().get_peer_by_id(r.peer_id)
            {
                peer.selected_conn_info()
            } else {
                None
            };
            // An empty RTT window is reported as zero by EasyTier. Loss also
            // starts at zero before the first completed probe.
            let latency = conn
                .as_ref()
                .and_then(|c| c.stats.as_ref())
                .filter(|s| s.latency_us > 0)
                .map(|s| s.latency_us as f64 / 1000.0);
            let transport = conn
                .as_ref()
                .and_then(|c| c.tunnel.as_ref())
                .and_then(|t| transport_kind(&t.tunnel_type));
            let relayed = transport.is_none()
                && unique
                && relay_id.is_some_and(|rid| {
                    pm.unique_relayed_peer(DirectPeerKey::Id(r.peer_id), rid, |n| {
                        n != self.hostname && valid_name(n)
                    })
                    .is_some()
                });
            let path_kind = match transport {
                Some("udp") => "direct_udp",
                Some("tcp") => "direct_tcp",
                _ if relayed => "self_hosted_relay",
                _ => "discovery_only",
            };
            peers.push(json!({"hostname":r.hostname,"peer_id":r.peer_id,"direct":transport.is_some(),"path_kind":path_kind,
                "tunnel_type":conn.as_ref().and_then(|c|c.tunnel.as_ref()).map(|t|&t.tunnel_type),
                "transport":transport,
                "latency_ms":latency,
                "loss_rate":conn.as_ref().filter(|c|latency.is_some() || c.loss_rate>0.0).map(|c|c.loss_rate),"local_udp_port":ports.forwards.get(&r.hostname).filter(|_|unique)}));
            if let Some(sockets) = ports.inbound.get(&r.peer_id) {
                inbound_ports.extend(sockets.iter().map(|port| {
                    json!({
                        "port":port,"hostname":r.hostname,"peer_id":r.peer_id,"path_kind":path_kind
                    })
                }));
            }
        }
        Ok(
            json!({"running":true,"error":null,"self_peer_id":pm.my_peer_id(),"peers":peers,"inbound_ports":inbound_ports}),
        )
    }
    pub async fn stop(self) -> Result<()> {
        let _ = self.stop.send(());
        let joined = self.task.await;
        self.instance.stop().await;
        joined?;
        Ok(())
    }
}

#[derive(Default)]
pub struct Engine {
    room: Option<Room>,
    error: Option<String>,
}
impl Engine {
    pub fn set_error(&mut self, msg: String) {
        self.error = Some(msg);
    }
    pub async fn start(&mut self, c: Config) -> Result<()> {
        self.stop().await?;
        self.error = Some("room start failed".to_owned());
        let native_cfg = match c.native() {
            Ok(cfg) => cfg,
            Err(e) => {
                self.error = Some(format!("config: {e:#}"));
                return Err(e);
            }
        };
        let relay_url = match c.relay_peer_url() {
            Ok(url) => url,
            Err(e) => {
                self.error = Some(format!("config: {e:#}"));
                return Err(e);
            }
        };
        let room = match Room::open_with_relay(native_cfg, c.host_udp_port, relay_url).await {
            Ok(room) => room,
            Err(e) => {
                self.error = Some(format!("open: {e:#}"));
                return Err(e);
            }
        };
        self.room = Some(room);
        self.error = None;
        Ok(())
    }
    pub async fn stop(&mut self) -> Result<()> {
        if let Some(r) = self.room.take() {
            r.stop().await?
        }
        self.error = None;
        Ok(())
    }
    pub async fn ensure_forward(&self, name: &str) -> Result<u16> {
        self.room
            .as_ref()
            .ok_or_else(|| anyhow!("room stopped"))?
            .ensure_forward(name)
            .await
    }
    pub async fn status(&self) -> Result<Value> {
        match &self.room {
            Some(r) => r.status().await,
            None => Ok(
                json!({"running":false,"error":self.error,"self_peer_id":null,"peers":[],"inbound_ports":[]}),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_peers(peers: &[&str]) -> Config {
        Config {
            room_name: "test-room".into(),
            room_secret: "test-secret".into(),
            hostname: format!("rc-{:064x}", 1u32),
            peers: peers.iter().map(|s| (*s).into()).collect(),
            relay_peer: None,
            host_udp_port: None,
            secure_mode: false,
            enable_ipv6: true,
        }
    }

    #[test]
    fn native_accepts_all_six_peer_protocols() {
        let peers = [
            "tcp://example.com:11010",
            "udp://127.0.0.1:11010",
            "ws://example.com:11011",
            "ws://example.com:80",
            "ws://example.com",
            "wss://example.com:443/easytier",
            "wss://example.com/easytier",
            "wg://example.com:11011",
            "quic://[::1]:11012",
        ];
        let native = config_with_peers(&peers).native().unwrap();
        assert_eq!(native.get_peers().len(), peers.len());
    }

    #[test]
    fn status_transport_kind_preserves_plugin_wire_labels() {
        assert_eq!(transport_kind("udp"), Some("udp"));
        assert_eq!(transport_kind("quic"), Some("udp"));
        assert_eq!(transport_kind("wg"), Some("udp"));
        assert_eq!(transport_kind("tcp"), Some("tcp"));
        assert_eq!(transport_kind("ring"), None);
    }

    #[test]
    fn config_defaults_and_explicit_flags() {
        let mut input = json!({"room_name":"room","room_secret":"test","hostname":format!("rc-{:064x}",1),"peers":[]});
        let c: Config = serde_json::from_value(input.clone()).unwrap();
        let native = c.native().unwrap();
        assert!(!c.secure_mode && c.enable_ipv6);
        assert!(native.get_secure_mode().is_none());
        assert!(native.get_flags().enable_encryption && native.get_flags().enable_ipv6);
        assert_eq!(native.get_flags().default_protocol, "udp");
        input["secure_mode"] = true.into();
        input["enable_ipv6"] = false.into();
        let native = serde_json::from_value::<Config>(input)
            .unwrap()
            .native()
            .unwrap();
        assert!(!native.get_flags().enable_ipv6);
        let keys = native.get_secure_mode().unwrap();
        assert!(keys.enabled && keys.private_key().is_ok() && keys.public_key().is_ok());
    }

    #[test]
    fn validates_pin_before_publishing_fragment_free_uri() {
        let mut c = config_with_peers(&[]);
        c.secure_mode = true;
        let key = c
            .native()
            .unwrap()
            .get_secure_mode()
            .unwrap()
            .local_public_key
            .unwrap();
        let addr = "tcp://127.0.0.1:11010";
        c.peers = vec![format!("{addr}#pubkey={key}")];
        let peer = c.native().unwrap().get_peers().remove(0);
        assert_eq!(peer.uri.as_str(), addr);
        assert_eq!(peer.peer_public_key.as_deref(), Some(key.as_str()));
        c.secure_mode = false;
        assert!(c.native().is_err());
        c.secure_mode = true;
        c.peers.insert(0, addr.into());
        assert!(c.native().is_err());
        for fragment in ["pubkey=", "pubkey=AQ==", "pubkey=!!!", "key=abcd", ""] {
            c.peers = vec![format!("{addr}#{fragment}")];
            assert!(c.native().is_err());
        }
    }

    #[test]
    fn relay_peer_validates_and_appends_without_conflicting_pins() {
        let mut c = config_with_peers(&[]);
        c.relay_peer = Some("tcp://127.0.0.1:11010".into());
        let native = c.native().unwrap();
        assert_eq!(native.get_peers().len(), 1);
        assert_eq!(native.get_peers()[0].uri.as_str(), "tcp://127.0.0.1:11010");
        assert!(native.get_flags().disable_relay_data);
        assert!(native.get_flags().relay_network_whitelist.is_empty());

        // Same URI already in peers is not duplicated.
        c.peers = vec!["tcp://127.0.0.1:11010".into()];
        assert_eq!(c.native().unwrap().get_peers().len(), 1);

        // Conflicting pubkey pin between peers and relay_peer is rejected.
        c.secure_mode = true;
        let mut key_src = config_with_peers(&[]);
        key_src.secure_mode = true;
        let key = key_src
            .native()
            .unwrap()
            .get_secure_mode()
            .unwrap()
            .local_public_key
            .unwrap();
        c.relay_peer = Some(format!("tcp://127.0.0.1:11010#pubkey={key}"));
        assert!(c.native().is_err());
    }

    #[test]
    fn native_rejects_invalid_peer_uris() {
        let invalid = [
            "http://example.com:80",
            "https://example.com:443",
            "ftp://example.com:21",
            "faketcp://example.com:11013",
            "tcp://example.com",
            "udp://example.com",
            "wg://example.com",
            "quic://example.com",
            "tcp://example.com:0",
            "udp://example.com:0",
            "ws://example.com:0",
            "wss://example.com:0",
            "wg://example.com:0",
            "quic://example.com:0",
            "tcp://user@example.com:11010",
            "wss://user:pass@example.com:443",
            "wss://example.com:443/ws?token=1",
            "tcp://example.com:11010#frag",
            "tcp://example.com:11010/path",
            "udp://example.com:11010/",
            "wg://example.com:11011/path",
            "quic://example.com:11012/path",
            "tcp://:11010",
        ];
        for peer in invalid {
            assert!(
                config_with_peers(&[peer]).native().is_err(),
                "expected peer URI to be rejected: {peer}"
            );
        }
    }
}
