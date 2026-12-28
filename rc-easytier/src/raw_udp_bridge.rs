use easytier_core::{
    packet::{PacketType, ZCPacket},
    peers::{
        PeerPacketFilter, PeerPacketFilterResult,
        peer_manager::{DirectPeerKey, PeerManagerCore},
    },
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::Instant,
};

const LIMIT: usize = 1380;
const RELAY_LIMIT: usize = 1280;
const MAGIC: &[u8; 4] = b"RCE1";
const DIRECT_HDR: usize = 3;
const RELAY_HDR: usize = MAGIC.len() + DIRECT_HDR;
const SOCKET_BUF: usize = 1024 * 1024;
const TTL: Duration = Duration::from_secs(180);
const MAX_SESSIONS: usize = 1024;

fn bind_loopback_udp() -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(SOCKET_BUF);
    let _ = sock.set_send_buffer_size(SOCKET_BUF);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())?;
    UdpSocket::from_std(sock.into())
}

pub struct Ports {
    pub forwards: HashMap<String, u16>,
    pub inbound: HashMap<u32, Vec<u16>>,
}

pub enum Event {
    Forward(String, oneshot::Sender<anyhow::Result<u16>>),
    Viewer(String, SocketAddr, ZCPacket),
    Reply((u32, u16), ZCPacket),
    Wire {
        from: u32,
        ingress: Option<u32>,
        relayed: bool,
        sid: u16,
        flag: u8,
        packet: ZCPacket,
    },
    Ports(oneshot::Sender<Ports>),
}

pub struct Filter(pub mpsc::Sender<Event>);
#[async_trait::async_trait]
impl PeerPacketFilter for Filter {
    async fn try_process_packet_from_peer(&self, p: ZCPacket) -> PeerPacketFilterResult {
        let Some(h) = p.peer_manager_header() else {
            return PeerPacketFilterResult::Pass(p);
        };
        if h.packet_type == PacketType::RawUdp as u8 {
            let data = p.payload();
            if (DIRECT_HDR + 1..=LIMIT + DIRECT_HDR).contains(&data.len()) && data[0] <= 1 {
                // This media queue is intentionally lossy; never block control traffic.
                let _ = self.0.try_send(Event::Wire {
                    from: h.from_peer_id.get(),
                    ingress: p.ingress_peer_id(),
                    relayed: false,
                    sid: u16::from_be_bytes([data[1], data[2]]),
                    flag: data[0],
                    packet: p,
                });
            }
            return PeerPacketFilterResult::Consumed;
        }
        if h.packet_type == PacketType::Data as u8 && h.is_not_send_to_tun() {
            let data = p.payload();
            if data.starts_with(MAGIC) {
                if (RELAY_HDR + 1..=RELAY_LIMIT + RELAY_HDR).contains(&data.len()) && data[4] <= 1 {
                    let _ = self.0.try_send(Event::Wire {
                        from: h.from_peer_id.get(),
                        ingress: p.ingress_peer_id(),
                        relayed: true,
                        sid: u16::from_be_bytes([data[5], data[6]]),
                        flag: data[4],
                        packet: p,
                    });
                }
                return PeerPacketFilterResult::Consumed;
            }
        }
        PeerPacketFilterResult::Pass(p)
    }
}

struct Host {
    socket: Arc<UdpSocket>,
    port: u16,
    reader: tokio::task::AbortHandle,
    touched: Instant,
}
struct Viewer {
    name: String,
    addr: SocketAddr,
    peer: u32,
    touched: Instant,
}

#[derive(Clone, Copy)]
enum Path {
    Direct,
    Relay(u32),
}

fn read_packet() -> ZCPacket {
    let mut p = ZCPacket::new_nic_packet();
    let header = p.payload_offset() + RELAY_HDR;
    // Read an extra byte: truncated oversized datagrams must not pass as LIMIT.
    p.mut_inner().reserve(header + LIMIT + 1);
    p.mut_inner().resize(header, 0);
    p
}

async fn wire(pm: &PeerManagerCore, id: u32, path: Path, sid: u16, flag: u8, mut p: ZCPacket) {
    let payload_len = p.payload().len() - RELAY_HDR;
    match path {
        Path::Direct => {
            p.mut_payload().copy_within(RELAY_HDR.., DIRECT_HDR);
            let new_len = p.payload_offset() + DIRECT_HDR + payload_len;
            p.mut_inner().truncate(new_len);
            p.mut_payload()[..DIRECT_HDR].copy_from_slice(&[flag, (sid >> 8) as u8, sid as u8]);
            p.fill_peer_manager_hdr(pm.my_peer_id(), id, PacketType::RawUdp as u8);
            if pm.send_msg_for_proxy(p, id).await.is_err() {
                eprintln!("RawUdp direct send unavailable")
            }
        }
        Path::Relay(relay_id) => {
            if payload_len > RELAY_LIMIT {
                return;
            }
            let buf = p.mut_payload();
            buf[..4].copy_from_slice(MAGIC);
            buf[4..7].copy_from_slice(&[flag, (sid >> 8) as u8, sid as u8]);
            p.fill_peer_manager_hdr(pm.my_peer_id(), id, PacketType::Data as u8);
            p.mut_peer_manager_header()
                .unwrap()
                .set_not_send_to_tun(true);
            if pm.send_msg_via_relay(p, id, relay_id).await.is_err() {
                eprintln!("RawUdp relay send unavailable")
            }
        }
    }
}

pub async fn run(
    pm: Arc<PeerManagerCore>,
    own: String,
    port: Option<u16>,
    relay_peer: Option<url::Url>,
    tx: mpsc::Sender<Event>,
    mut rx: mpsc::Receiver<Event>,
    mut stop: oneshot::Receiver<()>,
) {
    let allowed_name = |name: &str| name != own && super::valid_name(name);
    let resolve = |key: DirectPeerKey<'_>| -> Option<(u32, Path)> {
        let key2 = match key {
            DirectPeerKey::Hostname(s) => DirectPeerKey::Hostname(s),
            DirectPeerKey::Id(id) => DirectPeerKey::Id(id),
        };
        if let Some(id) = pm.unique_direct_peer(key, allowed_name) {
            return Some((id, Path::Direct));
        }
        let rid = relay_peer
            .as_ref()
            .and_then(|u| pm.peer_id_by_client_url(u))?;
        pm.unique_relayed_peer(key2, rid, allowed_name)
            .map(|id| (id, Path::Relay(rid)))
    };
    let verify_inbound = |key: DirectPeerKey<'_>, relayed: bool, ingress: Option<u32>| -> Option<u32> {
        if !relayed {
            return pm.unique_direct_peer(key, allowed_name);
        }
        let rid = relay_peer
            .as_ref()
            .and_then(|u| pm.peer_id_by_client_url(u))?;
        if ingress != Some(rid) {
            return None;
        }
        pm.unique_relayed_peer(key, rid, allowed_name)
    };
    let mut readers = JoinSet::new();
    let mut forwards: HashMap<String, (Arc<UdpSocket>, u16)> = HashMap::new();
    let mut hosts: HashMap<(u32, u16), Host> = HashMap::new();
    let mut viewers: HashMap<u16, Viewer> = HashMap::new();
    let mut sid = 0u16;
    let mut sweep = tokio::time::interval(Duration::from_secs(1));
    loop {
        let event = tokio::select! { biased;
            _=&mut stop=>break,
            Some(result)=readers.join_next(),if !readers.is_empty()=>{
                match result { Ok(Ok(()))=>{}, Err(e) if e.is_cancelled()=>{}, _=>eprintln!("RawUdp local reader stopped unexpectedly") }
                continue;
            }
            _=sweep.tick()=>{
                viewers.retain(|_,v|v.touched.elapsed()<TTL);
                hosts.retain(|_,h|{let keep=h.touched.elapsed()<TTL && !h.reader.is_finished();if !keep {h.reader.abort()} keep});
                continue;
            }
            Some(event)=rx.recv()=>event,
        };
        match event {
            Event::Ports(reply) => {
                let mut inbound = HashMap::<_, Vec<_>>::new();
                for (&(id, _), h) in &hosts {
                    if !h.reader.is_finished() && h.touched.elapsed() < TTL {
                        inbound.entry(id).or_default().push(h.port);
                    }
                }
                let _ = reply.send(Ports {
                    forwards: forwards.iter().map(|(k, (_, p))| (k.clone(), *p)).collect(),
                    inbound,
                });
            }
            Event::Forward(name, reply) => {
                let result = async {
                    let routes = pm.list_route_snapshots().await;
                    anyhow::ensure!(
                        routes.iter().filter(|r| r.hostname == name).take(2).count() < 2,
                        "ambiguous target hostname"
                    );
                    if let Some((_, port)) = forwards.get(&name) {
                        return Ok(*port);
                    }
                    anyhow::ensure!(forwards.len() < MAX_SESSIONS, "too many forwards");
                    let socket = Arc::new(bind_loopback_udp()?);
                    let port = socket.local_addr()?.port();
                    forwards.insert(name.clone(), (socket.clone(), port));
                    let tx = tx.clone();
                    readers.spawn(async move {
                        loop {
                            let mut p = read_packet();
                            match socket.recv_buf_from(p.mut_inner()).await {
                                Ok((n, addr)) if (1..=LIMIT).contains(&n) => {
                                    if tx.send(Event::Viewer(name.clone(), addr, p)).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(e) if oversized(&e) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        Ok::<(), std::io::Error>(())
                    });
                    Ok(port)
                }
                .await;
                let _ = reply.send(result);
            }
            Event::Viewer(name, addr, data) => {
                let Some((id, path)) = resolve(DirectPeerKey::Hostname(&name)) else {
                    continue;
                };
                let s = if let Some((&s, v)) = viewers
                    .iter_mut()
                    .find(|(_, v)| v.name == name && v.addr == addr && v.peer == id)
                {
                    v.touched = Instant::now();
                    s
                } else {
                    if viewers.len() >= MAX_SESSIONS {
                        continue;
                    }
                    while viewers.contains_key(&sid) {
                        sid = sid.wrapping_add(1)
                    }
                    let s = sid;
                    sid = sid.wrapping_add(1);
                    viewers.insert(
                        s,
                        Viewer {
                            name,
                            peer: id,
                            addr,
                            touched: Instant::now(),
                        },
                    );
                    s
                };
                wire(&pm, id, path, s, 0, data).await;
            }
            Event::Wire {
                from: id,
                ingress,
                relayed,
                sid: s,
                flag: 0,
                packet: data,
            } => {
                let Some(port) = port else { continue };
                if verify_inbound(DirectPeerKey::Id(id), relayed, ingress).is_none() {
                    continue;
                }
                let key = (id, s);
                if !hosts.contains_key(&key) {
                    if hosts.len() >= MAX_SESSIONS {
                        continue;
                    }
                    let setup = async {
                        let sock = bind_loopback_udp()?;
                        sock.connect(("127.0.0.1", port)).await?;
                        let bound_port = sock.local_addr()?.port();
                        Ok::<_, std::io::Error>((Arc::new(sock), bound_port))
                    }
                    .await;
                    let Ok((socket, bound_port)) = setup else {
                        eprintln!("RawUdp local host socket unavailable");
                        continue;
                    };
                    let sock = socket.clone();
                    let tx = tx.clone();
                    let reader = readers.spawn(async move {
                        loop {
                            let mut p = read_packet();
                            match sock.recv_buf(p.mut_inner()).await {
                                Ok(n) if (1..=LIMIT).contains(&n) => {
                                    if tx.send(Event::Reply(key, p)).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(e) if oversized(&e) => {}
                                Err(e) => return Err(e),
                            }
                        }
                        Ok(())
                    });
                    hosts.insert(
                        key,
                        Host {
                            socket,
                            port: bound_port,
                            reader,
                            touched: Instant::now(),
                        },
                    );
                }
                let h = hosts.get_mut(&key).unwrap();
                h.touched = Instant::now();
                let hdr = if relayed { RELAY_HDR } else { DIRECT_HDR };
                if h.socket.send(&data.payload()[hdr..]).await.is_err() {
                    eprintln!("RawUdp host port unavailable")
                }
            }
            Event::Reply((id, s), data) => {
                if let Some(h) = hosts.get_mut(&(id, s))
                    && let Some((_, path)) = resolve(DirectPeerKey::Id(id))
                {
                    h.touched = Instant::now();
                    wire(&pm, id, path, s, 1, data).await;
                }
            }
            Event::Wire {
                from: id,
                ingress,
                relayed,
                sid: s,
                flag: 1,
                packet: data,
            } => {
                if let Some(v) = viewers.get_mut(&s)
                    && v.peer == id
                    && verify_inbound(DirectPeerKey::Hostname(&v.name), relayed, ingress)
                        == Some(id)
                {
                    v.touched = Instant::now();
                    let hdr = if relayed { RELAY_HDR } else { DIRECT_HDR };
                    if forwards[&v.name]
                        .0
                        .send_to(&data.payload()[hdr..], v.addr)
                        .await
                        .is_err()
                    {
                        eprintln!("RawUdp viewer port unavailable")
                    }
                }
            }
            Event::Wire { .. } => unreachable!(),
        }
    }
    readers.shutdown().await;
}
fn oversized(e: &std::io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(10040)
}
