use easytier_core::{
    packet::{PacketType, ZCPacket},
    peers::{PeerPacketFilter, PeerPacketFilterResult, peer_manager::PeerManagerCore},
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::Instant,
};

const LIMIT: usize = 1380;
const TTL: Duration = Duration::from_secs(180);
const MAX_SESSIONS: usize = 1024;

pub enum Event {
    Forward(String, oneshot::Sender<anyhow::Result<u16>>),
    Viewer(String, SocketAddr, Vec<u8>),
    Reply((u32, u16), Vec<u8>),
    Wire(u32, u16, u8, Vec<u8>),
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
                data[3..].to_vec(),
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

async fn resolve(
    pm: &PeerManagerCore,
    own: &str,
    name: Option<&str>,
    peer: Option<u32>,
) -> Option<(u32, String)> {
    let routes = pm.list_route_snapshots().await;
    let route = routes.iter().find(|r| match name {
        Some(n) => r.hostname == n,
        None => Some(r.peer_id) == peer,
    })?;
    if route.hostname == own
        || !super::valid_name(&route.hostname)
        || routes
            .iter()
            .any(|r| r.peer_id != route.peer_id && r.hostname == route.hostname)
        || route.cost != 1
        || route.next_hop_peer_id != route.peer_id
    {
        return None;
    }
    pm.get_peer_map()
        .get_peer_by_id(route.peer_id)
        .filter(|p| p.has_live_conns())?;
    Some((route.peer_id, route.hostname.clone()))
}

async fn wire(pm: &PeerManagerCore, id: u32, sid: u16, flag: u8, data: &[u8]) {
    let mut bytes = Vec::with_capacity(3 + data.len());
    bytes.push(flag);
    bytes.extend_from_slice(&sid.to_be_bytes());
    bytes.extend_from_slice(data);
    let mut p = ZCPacket::new_with_payload(&bytes);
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
                    let socket = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await?);
                    let port = socket.local_addr()?.port();
                    forwards.insert(name.clone(), (socket.clone(), port));
                    let tx = tx.clone();
                    readers.spawn(async move {
                        let mut buf = [0; 8192];
                        loop {
                            match socket.recv_from(&mut buf).await {
                                Ok((n, addr)) if (1..=LIMIT).contains(&n) => {
                                    if tx
                                        .send(Event::Viewer(name.clone(), addr, buf[..n].to_vec()))
                                        .await
                                        .is_err()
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
                let Some((id, _)) = resolve(&pm, &own, Some(&name), None).await else {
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
                wire(&pm, id, s, 0, &data).await;
            }
            Event::Wire(id, s, 0, data) => {
                let Some(port) = port else { continue };
                if resolve(&pm, &own, None, Some(id)).await.is_none() {
                    continue;
                }
                let key = (id, s);
                if !hosts.contains_key(&key) {
                    if hosts.len() >= MAX_SESSIONS {
                        continue;
                    }
                    let setup = async {
                        let sock = UdpSocket::bind(("127.0.0.1", 0)).await?;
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
                        let mut buf = [0; 8192];
                        loop {
                            match sock.recv(&mut buf).await {
                                Ok(n) if (1..=LIMIT).contains(&n) => {
                                    if tx.send(Event::Reply(key, buf[..n].to_vec())).await.is_err()
                                    {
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
                if h.socket.send(&data).await.is_err() {
                    eprintln!("RawUdp host port unavailable")
                }
            }
            Event::Reply((id, s), data) => {
                if let Some(h) = hosts.get_mut(&(id, s))
                    && resolve(&pm, &own, None, Some(id)).await.is_some()
                {
                    h.touched = Instant::now();
                    wire(&pm, id, s, 1, &data).await;
                }
            }
            Event::Wire(id, s, 1, data) => {
                if let Some(v) = viewers.get_mut(&s)
                    && v.peer == id
                    && resolve(&pm, &own, Some(&v.name), None)
                        .await
                        .is_some_and(|(peer, _)| peer == id)
                {
                    v.touched = Instant::now();
                    if forwards[&v.name].0.send_to(&data, v.addr).await.is_err() {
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
