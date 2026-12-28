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

pub enum Event {
    Forward(String, oneshot::Sender<anyhow::Result<u16>>),
    Viewer(String, SocketAddr, ZCPacket),
    Reply((u32, u16), ZCPacket),
    Wire(u32, u16, u8, ZCPacket),
    Ports(oneshot::Sender<HashMap<String, u16>>),
}

pub struct Filter(pub mpsc::Sender<Event>);
#[async_trait::async_trait]
impl PeerPacketFilter for Filter {
    async fn try_process_packet_from_peer(&self, p: ZCPacket) -> PeerPacketFilterResult {
        let Some(h) = p.peer_manager_header() else {
            return PeerPacketFilterResult::Pass(p);
        };
        if h.packet_type != PacketType::RawUdp as u8 {
            return PeerPacketFilterResult::Pass(p);
        }
        let data = p.payload();
        if (4..=LIMIT + 3).contains(&data.len()) && data[0] <= 1 {
            // This media queue is intentionally lossy; never block control traffic.
            let _ = self.0.try_send(Event::Wire(
                h.from_peer_id.get(),
                u16::from_be_bytes([data[1], data[2]]),
                data[0],
                p,
            ));
        }
        PeerPacketFilterResult::Consumed
    }
}

struct Host {
    socket: Arc<UdpSocket>,
    reader: tokio::task::AbortHandle,
    touched: Instant,
}
struct Viewer {
    name: String,
    addr: SocketAddr,
    peer: u32,
    touched: Instant,
}

fn read_packet() -> ZCPacket {
    let mut p = ZCPacket::new_nic_packet();
    let header = p.payload_offset() + 3;
    // Read an extra byte: truncated oversized datagrams must not pass as LIMIT.
    p.mut_inner().reserve(header + LIMIT + 1);
    p.mut_inner().resize(header, 0);
    p
}

async fn wire(pm: &PeerManagerCore, id: u32, sid: u16, flag: u8, mut p: ZCPacket) {
    p.mut_payload()[..3].copy_from_slice(&[flag, (sid >> 8) as u8, sid as u8]);
    p.fill_peer_manager_hdr(pm.my_peer_id(), id, PacketType::RawUdp as u8);
    if pm.send_msg_for_proxy(p, id).await.is_err() {
        eprintln!("RawUdp direct send unavailable")
    }
}

pub async fn run(
    pm: Arc<PeerManagerCore>,
    own: String,
    port: Option<u16>,
    tx: mpsc::Sender<Event>,
    mut rx: mpsc::Receiver<Event>,
    mut stop: oneshot::Receiver<()>,
) {
    let allowed_name = |name: &str| name != own && super::valid_name(name);
    let resolve = |id| pm.unique_direct_peer(DirectPeerKey::Id(id), allowed_name);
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
                let _ = reply.send(forwards.iter().map(|(k, (_, p))| (k.clone(), *p)).collect());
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
                let Some(id) = pm.unique_direct_peer(DirectPeerKey::Hostname(&name), allowed_name)
                else {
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
                wire(&pm, id, s, 0, data).await;
            }
            Event::Wire(id, s, 0, data) => {
                let Some(port) = port else { continue };
                if resolve(id).is_none() {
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
                        Ok::<_, std::io::Error>(Arc::new(sock))
                    }
                    .await;
                    let Ok(socket) = setup else {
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
                            reader,
                            touched: Instant::now(),
                        },
                    );
                }
                let h = hosts.get_mut(&key).unwrap();
                h.touched = Instant::now();
                if h.socket.send(&data.payload()[3..]).await.is_err() {
                    eprintln!("RawUdp host port unavailable")
                }
            }
            Event::Reply((id, s), data) => {
                if let Some(h) = hosts.get_mut(&(id, s))
                    && resolve(id).is_some()
                {
                    h.touched = Instant::now();
                    wire(&pm, id, s, 1, data).await;
                }
            }
            Event::Wire(id, s, 1, data) => {
                if let Some(v) = viewers.get_mut(&s)
                    && v.peer == id
                    && pm.unique_direct_peer(DirectPeerKey::Hostname(&v.name), allowed_name)
                        == Some(id)
                {
                    v.touched = Instant::now();
                    if forwards[&v.name]
                        .0
                        .send_to(&data.payload()[3..], v.addr)
                        .await
                        .is_err()
                    {
                        eprintln!("RawUdp viewer port unavailable")
                    }
                }
            }
            Event::Wire(..) => unreachable!(),
        }
    }
    readers.shutdown().await;
}
fn oversized(e: &std::io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(10040)
}
