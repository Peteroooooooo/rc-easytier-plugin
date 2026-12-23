mod ffi;
mod raw_udp_bridge;
use anyhow::{Result, anyhow, ensure};
use easytier::instance::factory::{NativeCoreInstance, create_native_instance};
use easytier_core::config::toml::{ConfigLoader, NetworkIdentity, PeerConfig, TomlConfig};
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
    pub host_udp_port: Option<u16>,
    pub allow_relay: bool,
}
fn valid_name(s: &str) -> bool {
    s.len() == 67
        && s.strip_prefix("rc-").is_some_and(|id| {
            id.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}
impl Config {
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
        flags.no_tun = true;
        flags.disable_relay_data = true;
        flags.relay_network_whitelist.clear();
        flags.bind_device = false;
        config.set_flags(flags);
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
            let uri = url::Url::parse(peer).map_err(|_| anyhow!("invalid peer address"))?;
            let is_ws = matches!(uri.scheme(), "ws" | "wss");
            ensure!(
                matches!(uri.scheme(), "tcp" | "udp" | "ws" | "wss" | "wg" | "quic")
                    && uri.host().is_some()
                    && uri.port_or_known_default().is_some_and(|p| p != 0)
                    && uri.username().is_empty()
                    && uri.password().is_none()
                    && uri.query().is_none()
                    && uri.fragment().is_none()
                    && (is_ws || uri.path().is_empty()),
                "invalid peer address"
            );
            peers.push(PeerConfig {
                uri,
                peer_public_key: None,
            });
        }
        config.set_peers(peers);
        Ok(config)
    }
}
pub struct Room {
    pub instance: Arc<NativeCoreInstance>,
    hostname: String,
    tx: mpsc::Sender<Event>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}
impl Room {
    pub async fn open(config: TomlConfig, port: Option<u16>) -> Result<Self> {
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
            tx.clone(),
            rx,
            done,
        ));
        Ok(Self {
            instance,
            hostname,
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
        let mut names = HashMap::new();
        for r in &routes {
            *names.entry(&r.hostname).or_insert(0) += 1;
        }
        let mut peers = Vec::new();
        for r in &routes {
            if !valid_name(&r.hostname) || r.peer_id == pm.my_peer_id() {
                continue;
            }
            let unique = names[&r.hostname] == 1 && r.hostname != self.hostname;
            let mut conn = None;
            if unique
                && r.cost == 1
                && r.next_hop_peer_id == r.peer_id
                && let Some(peer) = pm.get_peer_map().get_peer_by_id(r.peer_id)
            {
                let conns = peer.list_peer_conns().await;
                conn = conns.into_iter().find(|c| {
                    c.tunnel.as_ref().is_some_and(|t| {
                        matches!(
                            t.tunnel_type.as_str(),
                            "tcp" | "udp" | "ws" | "wss" | "wg" | "quic"
                        )
                    })
                });
            }
            // An empty RTT window is reported as zero by EasyTier. Loss also
            // starts at zero before the first completed probe.
            let latency = conn
                .as_ref()
                .and_then(|c| c.stats.as_ref())
                .filter(|s| s.latency_us > 0)
                .map(|s| s.latency_us as f64 / 1000.0);
            peers.push(json!({"hostname":r.hostname,"peer_id":r.peer_id,"direct":conn.is_some(),
                "tunnel_type":conn.as_ref().and_then(|c|c.tunnel.as_ref()).map(|t|&t.tunnel_type),
                "latency_ms":latency,
                "loss_rate":conn.as_ref().filter(|c|latency.is_some() || c.loss_rate>0.0).map(|c|c.loss_rate),"local_udp_port":ports.get(&r.hostname).filter(|_|unique)}));
        }
        Ok(json!({"running":true,"error":null,"self_peer_id":pm.my_peer_id(),"peers":peers}))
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
        let room = match Room::open(native_cfg, c.host_udp_port).await {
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
            None => Ok(json!({"running":false,"error":self.error,"self_peer_id":null,"peers":[]})),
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
            host_udp_port: None,
            allow_relay: false,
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
