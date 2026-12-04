//! v1.0 协议层集成测试（纯 Rust）：只对 Rust 服务器二进制跑真实 HTTP 全链路。
//!
//! 移植自旧 test/protocol.test.mjs 的 26 组断言（零 Node）：
//!   group 1  设备注册 / 同 IP 轮换 / 旧 secret 失效 401 / 重注册
//!   group 2  在线设备列表（名称 / 公钥 / IP）
//!   group 3  定向邀请：建房 → X25519 双侧派生一致 → 长轮询唤醒 → hint 预览解密
//!   group 4  定向传输全链路：接受 → 3MiB+ 密文分片 → 逐字节一致 → ack
//!   group 5  拒绝路径：state 可见 rejected，重复处理 410
//!   group 6  邀请约束：分片后 409 / 目标离线 404 / 非法公钥 400 / 错 token 403
//!   group 7  单设备待处理邀请上限 8 → 第 9 个 429
//!   group 8  链接模式回归：随机密钥分片收发逐字节一致
//!   group 9  X-Chunk-Seq 幂等（无头 / duplicate / 跳号 / 非法 / 429 后同 seq 重投）
//!   group 10 并发拉取同一分片：先到 200 / 后来者 409 / 再来者 410 / 发送方 200
//!   group 11 ack 密钥凭证：构造一致 / state 透出 / 无凭证与非法凭证为 null
//!   group 12 默认绑定面：仅回环 / RFC1918（HOST=""）
//!   group 13 长轮询并发上限：第 9 个 429 / 断开释放后可再挂
//!   group 14 可续传模式：只读回放 / progress 释放·单调·越界 / 经典模式不受影响
//!   group 15 静态资源：JS 200+ETag/no-cache → 304；HTML 仍 no-store
//!   group 16 413 可达：>1.5MiB 分片回 413 JSON（非 ECONNRESET），服务继续可用
//!   group 17 请求边界：缺/空 ?i→400；越序 GET 不产生不可达分片；DEPTH=3 并发预取
//!   group 18 竞态：慢速 chunk POST 期间房间被 DELETE → 410 gone（不写已销毁房间）
//!   group 19 Host/Origin 闸门：域名 Host 403 / IP Host 200 / 跨站 Origin 403 / 同源放行
//!   group 20 /api/update：并发/缓存只请求上游一次、semver newer 正确、旧版本不误报
//!   group 21 per-IP 配额：4 房 429 ip-quota / 2MB backpressure / destroy·take·advance 释放 / 非法 URL 400
//!   group 22 建房限流：60s 内第 121 次建房 → 429 ip-quota（滑动窗口，retry 有值）
//!   group 23 设备名净化：ESC/NUL/换行/C1 被剔除，/api/devices 返回干净名称
//!   group 24 面板端点：version / shutdown 令牌双闸 403 / update source / panel 页可达
//!   group 25 adopt：回环接管 200 / 短令牌 400 / 二次接管 409 / shutdown 空令牌 403
//!   group 26 SIGTERM 优雅停机：退出码 0 +「优雅停机」
//!   group 27 突发连接：一批并发 keep-alive 连接全部有人处理
//!   group 28 任务池不丢任务（直接驱动 vendor/tiny_http 的 TaskPool；g27 的确定性版本）
//!   group 29 地址后到：服务启动后 Wi-Fi 才拿到地址 → 巡检线程自动补上监听（开机竞态）
//!   group 30 /api/version 同步补绑：提示出去的局域网地址一定已经有人在监听
//!   group 31 后到地址绑不上（端口被别的程序占着）→ 不致命、只打印一次、自动重试到成功
//!   group 32 显式 HOST：只监听该地址，不动态补绑，lan 提示为 null
//!   group 33 --version / -V
//!
//! 地址后到 / 地址变化用 CIPHERLANE_LAN_ADDRS_FILE 驱动（地址来源覆盖），不碰真实网卡、
//! 不需要 root：往文件里写一个回环别名地址（127.0.0.2 等）就相当于"Wi-Fi 拿到了地址"。
mod common;

// 按路径引入 vendored tiny_http 的任务池源码：测的就是服务器编译进去的那份文件
//（它在 tiny_http 里是私有模块，外部无法引用；文件挪位置时这里会编译失败，不会静默失效）
#[path = "../vendor/tiny_http/src/util/task_pool.rs"]
#[allow(dead_code)]
mod task_pool;

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use common::HttpResponse;

type Key32 = [u8; 32];

fn ok(name: &str) {
    println!("  ✓ {name}");
}

// ==================== 基础 HTTP ====================

fn req(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&[u8]>,
) -> HttpResponse {
    let hs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    common::http(port, method, path, &hs, body)
        .unwrap_or_else(|e| panic!("{method} {path} 请求失败: {e}"))
}

fn get(port: u16, path: &str) -> HttpResponse {
    req(port, "GET", path, &[], None)
}

fn get_h(port: u16, path: &str, headers: &[(&str, String)]) -> HttpResponse {
    req(port, "GET", path, headers, None)
}

fn post(port: u16, path: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> HttpResponse {
    req(port, "POST", path, headers, body)
}

fn post_json(port: u16, path: &str, headers: &[(&str, String)], value: &Value) -> HttpResponse {
    let body = value.to_string();
    let mut hs: Vec<(&str, String)> = headers.to_vec();
    hs.push(("Content-Type", "application/json".into()));
    req(port, "POST", path, &hs, Some(body.as_bytes()))
}

fn assert_status(r: &HttpResponse, want: u16, what: &str) {
    assert_eq!(r.status, want, "{what}: status={} body={}", r.status, r.text());
}

// ==================== 房间 / 设备 便捷封装 ====================

struct Room {
    id: String,
    token: String,
}

fn create_room(port: u16) -> Room {
    let r = post(port, "/api/rooms", &[], None);
    assert_status(&r, 200, "建房");
    let j = r.json();
    Room {
        id: j["room"].as_str().expect("room").to_string(),
        token: j["token"].as_str().expect("token").to_string(),
    }
}

fn room_state(port: u16, room: &Room) -> Value {
    get(port, &format!("/api/rooms/{}/state", room.id)).json()
}

fn token_hdr(room: &Room) -> Vec<(&'static str, String)> {
    vec![("X-Room-Token", room.token.clone())]
}

fn post_chunk(port: u16, room: &Room, body: &[u8]) -> HttpResponse {
    post(port, &format!("/api/rooms/{}/chunk", room.id), &token_hdr(room), Some(body))
}

fn post_chunk_seq(port: u16, room: &Room, seq: Option<&str>, body: &[u8]) -> HttpResponse {
    let mut hs = token_hdr(room);
    if let Some(s) = seq {
        hs.push(("X-Chunk-Seq", s.to_string()));
    }
    post(port, &format!("/api/rooms/{}/chunk", room.id), &hs, Some(body))
}

fn post_done(port: u16, room: &Room) -> HttpResponse {
    post(port, &format!("/api/rooms/{}/done", room.id), &token_hdr(room), None)
}

fn post_ack(port: u16, room: &Room, proof: Option<&str>) -> HttpResponse {
    match proof {
        Some(p) => post_json(
            port,
            &format!("/api/rooms/{}/ack", room.id),
            &[],
            &json!({ "proof": p }),
        ),
        None => post(port, &format!("/api/rooms/{}/ack", room.id), &[], None),
    }
}

fn delete_room(port: u16, room: &Room) -> HttpResponse {
    req(
        port,
        "DELETE",
        &format!("/api/rooms/{}", room.id),
        &token_hdr(room),
        None,
    )
}

struct Identity {
    sk: Key32,
    pk: Key32,
}

struct Device {
    name: String,
    sk: Key32,
    pk: Key32,
    secret: String,
    ip: String,
}

fn gen_identity() -> Identity {
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&common::random_bytes(32));
    let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
    Identity { sk, pk }
}

fn presence(port: u16, name: &str, identity: &Identity, secret: Option<&str>) -> Value {
    let body = json!({ "name": name, "pub": common::b64u(&identity.pk) });
    let mut hs: Vec<(&str, String)> = Vec::new();
    if let Some(s) = secret {
        hs.push(("X-Device-Secret", s.to_string()));
    }
    let r = post_json(port, "/api/presence", &hs, &body);
    assert_status(&r, 200, "设备注册");
    r.json()
}

fn register(port: u16, name: &str) -> Device {
    let identity = gen_identity();
    let j = presence(port, name, &identity, None);
    Device {
        name: name.to_string(),
        sk: identity.sk,
        pk: identity.pk,
        secret: j["secret"].as_str().expect("secret").to_string(),
        ip: j["ip"].as_str().expect("ip").to_string(),
    }
}

// ==================== 密码学（与 public/x25519.js / app.js 逐字节一致） ====================

fn session_key(shared: &Key32, sender_pub: &Key32, receiver_pub: &Key32, room: &str) -> Key32 {
    // public/x25519.js：SHA256(shared ‖ senderPub ‖ receiverPub ‖ "cipherlane/device/v1\0"+room)
    let mut h = Sha256::new();
    h.update(shared);
    h.update(sender_pub);
    h.update(receiver_pub);
    h.update(format!("cipherlane/device/v1\u{0}{room}").as_bytes());
    h.finalize().into()
}

fn dh(sk: &Key32, their_pk: &Key32) -> Key32 {
    StaticSecret::from(*sk)
        .diffie_hellman(&PublicKey::from(*their_pk))
        .to_bytes()
}

fn seal(key: &Key32, plaintext: &[u8]) -> Vec<u8> {
    // 与浏览器一致：IV(12) ‖ 密文 ‖ TAG(16)（aes-gcm crate 的 encrypt 输出已含 tag）
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES key");
    let iv = common::random_bytes(12);
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext)
        .expect("AES-GCM 加密失败");
    let mut out = iv;
    out.extend_from_slice(&ct);
    out
}

fn unseal(key: &Key32, packed: &[u8]) -> Vec<u8> {
    assert!(packed.len() >= 28, "密文过短: {}", packed.len());
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES key");
    cipher
        .decrypt(Nonce::from_slice(&packed[..12]), &packed[12..])
        .unwrap_or_else(|_| panic!("AES-GCM 解密失败"))
}

fn ack_proof(key: &Key32, room: &str) -> String {
    let mut h = Sha256::new();
    h.update(key);
    h.update(format!("cipherlane/ack/v1|{room}").as_bytes());
    common::hex(&h.finalize())
}

// ==================== 计数用更新上游 ====================

struct Upstream {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Upstream {
    fn start() -> Upstream {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind 更新上游");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let h2 = Arc::clone(&hits);
        let s2 = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !s2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        h2.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 1024];
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).to_string();
                        let path = head
                            .lines()
                            .next()
                            .unwrap_or("")
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_string();
                        let body = if path.contains("/old") { "0.0.1\n" } else { "9.9.9\n" };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Upstream { port, hits, stop, handle: Some(handle) }
    }
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ==================== 长轮询 / 慢速请求原始 socket ====================

fn parked_stream(port: u16, path: &str, timeout_ms: u64) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(timeout_ms)))
        .expect("read timeout");
    let head = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(head.as_bytes()).expect("write long-poll");
    s
}

/// 断言请求被挂起（到超时仍无响应字节）。
fn expect_parked(port: u16, path: &str) {
    let mut s = parked_stream(port, path, 1200);
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        Ok(0) => panic!("长轮询连接被关闭（未挂起）"),
        Ok(_) => panic!("长轮询未挂起，收到响应"),
        Err(e) => panic!("长轮询读取错误: {e}"),
    }
    let _ = s.shutdown(Shutdown::Both);
}

fn parse_http(raw: &[u8]) -> (u16, Vec<u8>) {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = if split <= raw.len() { raw[split..].to_vec() } else { Vec::new() };
    (status, body)
}

// ==================== group 1-11, 14：主链路 ====================

#[test]
fn g01_11_14_core_flow() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;

    // ---- group 1) 设备注册 / 同 IP 轮换 / 旧 secret 失效 401 / 重注册 ----
    let mut rx = register(p, "接收端-测试机");
    assert_eq!(rx.ip, "127.0.0.1");
    let tx = register(p, "发送端-测试机");
    assert_ne!(tx.secret, rx.secret, "同 IP 后注册应轮换 secret");

    let r = get_h(p, "/api/offers", &[("X-Device-Secret", rx.secret.clone())]);
    assert_status(&r, 401, "旧 secret 应失效");
    // 用同一密钥对重新注册拿新 secret
    let rx_id = Identity { sk: rx.sk, pk: rx.pk };
    let j = presence(p, &rx.name, &rx_id, None);
    assert_eq!(j["ip"], "127.0.0.1");
    rx.secret = j["secret"].as_str().expect("secret").to_string();
    ok("设备注册 / 同 IP 轮换 / 旧 secret 失效 401 / 重注册");

    // ---- group 2) 设备列表 ----
    let j = get(p, "/api/devices").json();
    let devs = j["devices"].as_array().expect("devices");
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0]["name"].as_str(), Some(rx.name.as_str()));
    assert_eq!(devs[0]["pub"].as_str(), Some(common::b64u(&rx.pk).as_str()));
    assert_eq!(devs[0]["ip"].as_str(), Some("127.0.0.1"));
    ok("在线设备列表（名称 / 公钥 / IP）");

    // ---- group 3) 定向邀请 + hint 预览 ----
    let file_data = common::random_bytes(3 * 1024 * 1024 + 12345);
    const CHUNK: usize = 1024 * 1024;
    let room = create_room(p);

    let shared_s = dh(&tx.sk, &rx.pk);
    let key_s = session_key(&shared_s, &tx.pk, &rx.pk, &room.id);
    let shared_r = dh(&rx.sk, &tx.pk);
    let key_r = session_key(&shared_r, &tx.pk, &rx.pk, &room.id);
    assert_eq!(key_s, key_r, "两侧房间密钥不一致");
    assert_ne!(key_s, shared_s, "房间密钥应为 KDF 输出");

    let hint = common::b64u(&seal(
        &key_s,
        json!({"kind": "file", "name": "机密文件.bin", "size": file_data.len()})
            .to_string()
            .as_bytes(),
    ));

    // 长轮询先行挂起，验证邀请到达即被唤醒
    let poll_secret = rx.secret.clone();
    let poller = thread::spawn(move || {
        let hs: Vec<(&str, &str)> = vec![("X-Device-Secret", poll_secret.as_str())];
        common::http(p, "GET", "/api/offers", &hs, None).expect("offers 长轮询")
    });
    thread::sleep(Duration::from_millis(250));

    let r = post_json(
        p,
        &format!("/api/rooms/{}/offer", room.id),
        &token_hdr(&room),
        &json!({ "to": "127.0.0.1", "pub": common::b64u(&tx.pk), "hint": hint }),
    );
    assert_status(&r, 200, "投递邀请");
    let offer_id = r.json()["offer"].as_str().expect("offer id").to_string();

    let polled = poller.join().expect("offers 线程").json();
    let offers = polled["offers"].as_array().expect("offers");
    assert_eq!(offers.len(), 1);
    let o = &offers[0];
    assert_eq!(o["id"].as_str(), Some(offer_id.as_str()));
    assert_eq!(o["room"].as_str(), Some(room.id.as_str()));
    assert_eq!(o["pub"].as_str(), Some(common::b64u(&tx.pk).as_str()));
    assert_eq!(o["from"]["name"].as_str(), Some(rx.name.as_str()));
    let preview: Value =
        serde_json::from_slice(&unseal(&key_r, &common::from_b64u(o["hint"].as_str().unwrap())))
            .expect("预览 JSON");
    assert_eq!(preview["name"].as_str(), Some("机密文件.bin"));
    assert_eq!(preview["size"].as_u64(), Some(file_data.len() as u64));
    ok("定向邀请：建房 → X25519 双侧派生一致 → 长轮询唤醒 → hint 预览解密");

    // ---- group 4) 接受 + 传输全链路 ----
    let r = post(p, &format!("/api/offers/{offer_id}/accept"), &[("X-Device-Secret", rx.secret.clone())], None);
    assert_status(&r, 200, "接受邀请");
    let mut accepted = false;
    for _ in 0..40 {
        if room_state(p, &room)["offer"].as_str() == Some("accepted") {
            accepted = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(accepted, "state 应可见 accepted");

    let count = 1 + file_data.chunks(CHUNK).count();
    let meta = json!({
        "v": 1, "type": "file", "name": "机密文件.bin", "mime": null,
        "size": file_data.len(), "count": count
    });
    post_chunk(p, &room, &seal(&key_s, meta.to_string().as_bytes()));
    for chunk in file_data.chunks(CHUNK) {
        let r = post_chunk(p, &room, &seal(&key_s, chunk));
        assert_status(&r, 200, "投递数据分片");
    }
    post_done(p, &room);

    let mut got = Vec::new();
    for i in 0..count {
        let rr = get(p, &format!("/api/rooms/{}/chunk?i={i}", room.id));
        assert_status(&rr, 200, &format!("chunk {i}"));
        let pt = unseal(&key_r, &rr.body);
        if i > 0 {
            got.extend_from_slice(&pt);
        }
    }
    assert_eq!(got, file_data, "接收内容与原文逐字节一致");
    post_ack(p, &room, None);
    thread::sleep(Duration::from_millis(50));
    assert_eq!(room_state(p, &room)["acked"].as_bool(), Some(true));
    ok("定向传输全链路：接受 → 3MiB+ 密文分片 → 逐字节一致 → ack");

    // ---- group 5) 拒绝路径 ----
    let room2 = create_room(p);
    let key2 = session_key(&dh(&tx.sk, &rx.pk), &tx.pk, &rx.pk, &room2.id);
    let hint2 = common::b64u(&seal(&key2, b"{}"));
    let r = post_json(
        p,
        &format!("/api/rooms/{}/offer", room2.id),
        &token_hdr(&room2),
        &json!({ "to": "127.0.0.1", "pub": common::b64u(&tx.pk), "hint": hint2 }),
    );
    assert_status(&r, 200, "投递邀请 2");
    let offer2 = r.json()["offer"].as_str().expect("offer2").to_string();
    let r = post(p, &format!("/api/offers/{offer2}/reject"), &[("X-Device-Secret", rx.secret.clone())], None);
    assert_status(&r, 200, "拒绝邀请");
    assert_eq!(room_state(p, &room2)["offer"].as_str(), Some("rejected"));
    let r = post(p, &format!("/api/offers/{offer2}/accept"), &[("X-Device-Secret", rx.secret.clone())], None);
    assert_status(&r, 410, "已处理邀请不可重复处理");
    ok("拒绝路径：state 可见 rejected，重复处理返回 410");

    // ---- group 6) 邀请约束 ----
    let room3 = create_room(p);
    post_chunk(p, &room3, b"x");
    let r = post_json(
        p,
        &format!("/api/rooms/{}/offer", room3.id),
        &token_hdr(&room3),
        &json!({ "to": "127.0.0.1", "pub": common::b64u(&tx.pk), "hint": hint2 }),
    );
    assert_status(&r, 409, "分片后挂邀请应 409");

    let room4 = create_room(p);
    let mk_offer = |to: &str, pub_: &str, tok: &str| {
        post_json(
            p,
            &format!("/api/rooms/{}/offer", room4.id),
            &[("X-Room-Token", tok.to_string())],
            &json!({ "to": to, "pub": pub_, "hint": hint2 }),
        )
    };
    assert_status(&mk_offer("10.255.255.1", &common::b64u(&tx.pk), &room4.token), 404, "目标离线");
    assert_status(&mk_offer("127.0.0.1", "not-a-pub!!", &room4.token), 400, "非法公钥");
    assert_status(&mk_offer("127.0.0.1", &common::b64u(&tx.pk), "deadbeef"), 403, "错 token");
    assert_status(&delete_room(p, &room4), 200, "删除 room4");
    ok("邀请约束：分片后 409 / 目标离线 404 / 非法公钥 400 / 错 token 403");

    // ---- group 7) 邀请上限 ----
    let mut token_list = Vec::new();
    for _ in 0..8 {
        let rr = create_room(p);
        let hint = common::b64u(&common::random_bytes(32));
        let r = post_json(
            p,
            &format!("/api/rooms/{}/offer", rr.id),
            &token_hdr(&rr),
            &json!({ "to": "127.0.0.1", "pub": common::b64u(&tx.pk), "hint": hint }),
        );
        assert_status(&r, 200, "前 8 个邀请应成功");
        token_list.push(rr);
    }
    let ninth = create_room(p);
    let r = post_json(
        p,
        &format!("/api/rooms/{}/offer", ninth.id),
        &token_hdr(&ninth),
        &json!({ "to": "127.0.0.1", "pub": common::b64u(&tx.pk), "hint": hint2 }),
    );
    assert_status(&r, 429, "第 9 个邀请应 429");
    token_list.push(ninth);
    for rr in &token_list {
        assert_status(&delete_room(p, rr), 200, "清理邀请房间");
    }
    ok("单设备待处理邀请上限 8 → 第 9 个 429");

    // ---- group 8) 链接模式 ----
    let link_key: Key32 = common::random_bytes(32).try_into().unwrap();
    let payload = "cipherlane link-mode regression 🚀".as_bytes().to_vec();
    let lr = create_room(p);
    post_chunk(p, &lr, &seal(&link_key, b"{\"v\":1,\"type\":\"text\"}"));
    post_chunk(p, &lr, &seal(&link_key, &payload));
    post_done(p, &lr);
    let m0: Value =
        serde_json::from_slice(&unseal(&link_key, &get(p, &format!("/api/rooms/{}/chunk?i=0", lr.id)).body))
            .expect("meta");
    assert_eq!(m0["type"].as_str(), Some("text"));
    let p1 = unseal(&link_key, &get(p, &format!("/api/rooms/{}/chunk?i=1", lr.id)).body);
    assert_eq!(p1, payload);
    post_ack(p, &lr, None);
    ok("链接模式回归：随机密钥分片收发逐字节一致");

    // ---- group 9) X-Chunk-Seq 幂等 ----
    let ir = create_room(p);
    let r = post_chunk_seq(p, &ir, None, b"legacy-no-seq");
    assert_status(&r, 200, "无头旧语义");
    assert_eq!(r.json()["index"].as_u64(), Some(0));
    assert_eq!(room_state(p, &ir)["posted"].as_u64(), Some(1));

    let r = post_chunk_seq(p, &ir, Some("1"), b"seq-one");
    assert_status(&r, 200, "seq=1 正常入库");
    assert_eq!(r.json()["index"].as_u64(), Some(1));
    let r = post_chunk_seq(p, &ir, Some("1"), b"seq-one");
    assert_status(&r, 200, "重复 seq 应 200");
    assert_eq!(r.json()["duplicate"].as_bool(), Some(true));
    assert_eq!(r.json()["index"].as_u64(), Some(1));
    assert_eq!(room_state(p, &ir)["posted"].as_u64(), Some(2), "重复包不应推进 posted");
    let r = post_chunk_seq(p, &ir, Some("0"), b"legacy-no-seq");
    assert_eq!(r.json()["duplicate"].as_bool(), Some(true));
    assert_eq!(room_state(p, &ir)["posted"].as_u64(), Some(2));

    let oor = create_room(p);
    let r = post_chunk_seq(p, &oor, Some("1"), b"skip-zero");
    assert_status(&r, 409, "跳号应 409");
    assert_eq!(r.json()["error"].as_str(), Some("out-of-order"));
    assert_eq!(r.json()["posted"].as_u64(), Some(0));
    assert_eq!(room_state(p, &oor)["posted"].as_u64(), Some(0));

    for bad in ["x", "-1", "1.5", "1e2", "9007199254740993"] {
        let r = post_chunk_seq(p, &oor, Some(bad), b"bad");
        assert_status(&r, 400, &format!("非法 seq {bad} 应 400"));
        assert_eq!(r.json()["error"].as_str(), Some("bad-seq"));
    }

    let br = create_room(p);
    for i in 0..64 {
        let r = post_chunk_seq(p, &br, Some(&i.to_string()), format!("c{i}").as_bytes());
        assert_status(&r, 200, &format!("第 {i} 片应入库"));
    }
    let r = post_chunk_seq(p, &br, Some("64"), b"c64");
    assert_status(&r, 429, "背压窗口满应 429");
    assert_eq!(room_state(p, &br)["posted"].as_u64(), Some(64), "429 不得推进 posted");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=0", br.id)), 200, "消费一片");
    let r = post_chunk_seq(p, &br, Some("64"), b"c64");
    assert_status(&r, 200, "消费后同 seq 重投应成功");
    assert_eq!(r.json()["index"].as_u64(), Some(64));
    let r = post_chunk_seq(p, &br, Some("64"), b"c64");
    assert_eq!(r.json()["duplicate"].as_bool(), Some(true));
    assert_eq!(room_state(p, &br)["posted"].as_u64(), Some(65));
    ok("幂等重投：无头旧语义 / duplicate 零记账 / 跳号 409 / 非法 400 / 429 后同 seq 重投成功");

    // ---- group 10) 并发拉取同一分片 ----
    let cr = create_room(p);
    let port = p;
    let path = format!("/api/rooms/{}/chunk?i=0", cr.id);
    let path2 = path.clone();
    let g1 = thread::spawn(move || common::http(port, "GET", &path, &[], None));
    let g2 = thread::spawn(move || common::http(port, "GET", &path2, &[], None));
    thread::sleep(Duration::from_millis(300));
    let r = post_chunk(p, &cr, b"concurrent-pull");
    assert_status(&r, 200, "发送方 POST 不应被并发拉取拖垮");
    let r1 = g1.join().expect("g1").expect("g1 http");
    let r2 = g2.join().expect("g2").expect("g2 http");
    let mut statuses = [r1.status, r2.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409], "一者 200 一者 409");
    let winner = if r1.status == 200 { r1 } else { r2 };
    assert_eq!(winner.text(), "concurrent-pull");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=0", cr.id)), 410, "已消费分片再取应 410");
    assert_status(&delete_room(p, &cr), 200, "删除 cr");
    ok("并发拉取同一分片：先到 200 / 后来者 409 / 再来者 410 / 发送方 200");

    // ---- group 11) ack 凭证 ----
    let akey: Key32 = common::random_bytes(32).try_into().unwrap();
    let ar = create_room(p);
    let proof = ack_proof(&akey, &ar.id);
    post_ack(p, &ar, Some(&proof));
    assert_eq!(room_state(p, &ar)["ackProof"].as_str(), Some(proof.as_str()));
    let ar2 = create_room(p);
    post_ack(p, &ar2, None);
    assert_eq!(room_state(p, &ar2)["ackProof"], Value::Null);
    let ar3 = create_room(p);
    post_ack(p, &ar3, Some("zzz-not-hex"));
    assert_eq!(room_state(p, &ar3)["ackProof"], Value::Null);
    ok("ack 密钥凭证：双侧构造一致 / state 透出 / 无凭证与非法凭证为 null");

    // ---- group 14) 可续传模式 ----
    let pr = create_room(p);
    for body in ["meta", "c1", "c2"] {
        assert_status(&post_chunk(p, &pr, body.as_bytes()), 200, "resume 预置分片");
    }
    let g1 = get_h(p, &format!("/api/rooms/{}/chunk?i=1", pr.id), &[("X-Resume", "1".into())]);
    let g1b = get_h(p, &format!("/api/rooms/{}/chunk?i=1", pr.id), &[("X-Resume", "1".into())]);
    assert_status(&g1, 200, "只读回放 200");
    assert_status(&g1b, 200, "只读回放 200");
    assert_eq!(g1.body, g1b.body, "只读回放应返回同一份");
    assert_eq!(room_state(p, &pr)["resumable"].as_bool(), Some(true));
    let r = post_json(p, &format!("/api/rooms/{}/progress", pr.id), &[], &json!({ "through": 2 }));
    assert_status(&r, 200, "progress 释放");
    assert_status(
        &get_h(p, &format!("/api/rooms/{}/chunk?i=1", pr.id), &[("X-Resume", "1".into())]),
        410,
        "已确认落盘分片应被释放",
    );
    let r = post_json(p, &format!("/api/rooms/{}/progress", pr.id), &[], &json!({ "through": 1 }));
    assert_status(&r, 200, "滞后上报幂等");
    assert_eq!(room_state(p, &pr)["through"].as_u64(), Some(2), "进度单调不回退");
    let r = post_json(p, &format!("/api/rooms/{}/progress", pr.id), &[], &json!({ "through": 999 }));
    assert_status(&r, 400, "越界拒绝");
    // 经典兼容：取走即焚
    let cr = create_room(p);
    post_chunk(p, &cr, b"x");
    let c1 = get(p, &format!("/api/rooms/{}/chunk?i=0", cr.id));
    let c2 = get(p, &format!("/api/rooms/{}/chunk?i=0", cr.id));
    assert!(c1.status == 200 && c2.status == 410, "经典模式应取走即焚({}/{})", c1.status, c2.status);
    ok("可续传模式：只读回放 / progress 释放·单调·越界 / 经典模式不受影响");
}

// ==================== group 12) 默认绑定面 ====================

fn is_trusted_lan(ip: &str) -> bool {
    if ip == "127.0.0.1" {
        return true;
    }
    if ip.starts_with("10.") || ip.starts_with("192.168.") {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            return (16..=31).contains(&second);
        }
    }
    false
}

fn is_virtual_or_vpn_iface(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "docker", "br-", "veth", "virbr", "tun", "tap", "wg", "utun",
        "tailscale", "zt", "vmnet", "vboxnet", "cni", "flannel", "podman",
        "cilium", "kube", "lo",
    ];
    if PREFIXES.iter().any(|p| n.starts_with(p)) {
        return true;
    }
    const SUBSTRINGS: &[&str] = &["wsl", "vethernet", "virtualbox", "vmware", "hyper-v", "wireguard", "tailscale", "zerotier"];
    SUBSTRINGS.iter().any(|s| n.contains(s))
}

#[test]
fn g12_default_binding() {
    let _g = common::serial();
    // HOST="" = 自动绑定回环 + 非虚拟/非 VPN 的 RFC1918 局域网网卡
    let srv = common::spawn_server(&[("HOST", "")]);
    thread::sleep(Duration::from_millis(400));
    let out = srv.stdout();
    let mut shown = Vec::new();
    for line in out.lines() {
        if let Some(idx) = line.find("http://") {
            let rest = &line[idx + "http://".len()..];
            let ip: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if !ip.is_empty() && !shown.contains(&ip) {
                shown.push(ip);
            }
        }
    }
    assert!(!shown.is_empty(), "横幅未列出任何地址:\n{out}");
    for ip in &shown {
        assert!(is_trusted_lan(ip), "默认绑定面出现非信任网段地址: {ip}\n{out}");
    }
    // 物理局域网 RFC1918 地址必须全部监听；Docker/VPN 等虚拟网卡地址默认不得监听
    let mut private: Vec<String> = Vec::new();
    let mut virtual_only: Vec<String> = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for i in ifaces {
            if let std::net::IpAddr::V4(v4) = i.ip() {
                if !v4.is_loopback() && v4.is_private() {
                    let a = v4.to_string();
                    if is_virtual_or_vpn_iface(&i.name) {
                        if !virtual_only.contains(&a) {
                            virtual_only.push(a);
                        }
                    } else if !private.contains(&a) {
                        private.push(a);
                    }
                }
            }
        }
    }
    virtual_only.retain(|a| !private.contains(a));
    let p = srv.port;
    for ip in &private {
        let up = common::wait_until(Duration::from_secs(8), || {
            common::tcp_accepts(ip, p, Duration::from_millis(300)).then_some(())
        });
        assert!(up.is_some(), "本机的局域网地址 {ip} 没有被监听（横幅只列了 {shown:?}）");
    }
    for vip in &virtual_only {
        assert!(
            !common::tcp_accepts(vip, p, Duration::from_millis(200)),
            "虚拟/VPN 网卡地址 {vip} 默认不应被监听（横幅 {shown:?}）"
        );
    }
    if !private.is_empty() {
        assert!(out.contains("手机扫码打开"), "存在局域网地址时启动横幅应输出二维码提示:\n{out}");
    }
    assert!(common::tcp_accepts("127.0.0.1", p, Duration::from_millis(300)), "回环必须监听");
    ok(&format!(
        "默认绑定面仅回环/物理 RFC1918（{} 个可达，已排除 {} 个虚拟/VPN 地址；横幅 {}）",
        private.len(),
        virtual_only.len(),
        shown.join(", ")
    ));
}

// ==================== group 13) 长轮询并发上限 ====================

#[test]
fn g13_longpoll_cap() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let room = create_room(p);
    let path = format!("/api/rooms/{}/chunk?i=0", room.id);

    let mut parked = Vec::new();
    for _ in 0..8 {
        parked.push(parked_stream(p, &path, 30_000));
    }
    thread::sleep(Duration::from_millis(300));
    let ninth = get(p, &path);
    assert_status(&ninth, 429, "第 9 个并发长轮询应 429");
    for s in parked {
        let _ = s.shutdown(Shutdown::Both);
    }
    // 客户端断连由服务端按 ALIVE_SLICE（1s）周期检测：留足一个周期以上再验证配额已释放
    thread::sleep(Duration::from_millis(1500));
    expect_parked(p, &path); // 释放后应允许新的长轮询挂起
    assert_status(&delete_room(p, &room), 200, "删除长轮询房间");
    ok("长轮询并发上限：第 9 个 429 / 断开释放后可再挂");
}

// ==================== group 15) 静态资源 ETag/304 ====================

#[test]
fn g15_static_etag() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;

    let a = get(p, "/app.js");
    assert_status(&a, 200, "GET /app.js");
    let etag = a.header("etag").expect("静态 JS 应带 ETag").to_string();
    assert!(
        etag.len() == 66 && etag.starts_with('"') && etag.ends_with('"')
            && etag[1..65].chars().all(|c| c.is_ascii_hexdigit()),
        "ETag 应为带引号的 sha256 hex: {etag}"
    );
    assert_eq!(a.header("cache-control"), Some("no-cache"), "JS 应回源校验（no-cache）");
    let b = get_h(p, "/app.js", &[("If-None-Match", etag.clone())]);
    assert_status(&b, 304, "ETag 命中应 304");
    assert_eq!(b.header("etag"), Some(etag.as_str()), "304 也应带 ETag");
    let html = get(p, "/");
    assert_eq!(html.header("cache-control"), Some("no-store"), "HTML 必须保持 no-store");
    let panel = get(p, "/panel");
    assert_status(&panel, 200, "GET /panel");
    assert!(panel.text().contains("控制面板"), "panel 页内容");
    ok("静态资源：JS 200+ETag/no-cache → 304；HTML 仍 no-store");
}

// ==================== group 16) 413 可达 ====================

#[test]
fn g16_413_reachable() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let room = create_room(p);
    let big = vec![0u8; 2 * 1024 * 1024];
    let r = post(p, &format!("/api/rooms/{}/chunk", room.id), &token_hdr(&room), Some(&big));
    assert_status(&r, 413, "超 BODY_MAX 应回 413，而不是连接重置");
    assert_eq!(r.json()["error"].as_str(), Some("bad-body"));
    assert_status(&get(p, "/api/version"), 200, "413 后服务器应继续可用");
    ok("413 可达：>1.5MiB 分片回 413 JSON（非 ECONNRESET），服务继续可用");
}

// ==================== group 17) 请求边界 / DEPTH=3 ====================

#[test]
fn g17_request_boundary() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;

    let br = create_room(p);
    for body in ["meta", "a", "b"] {
        assert_status(&post_chunk(p, &br, body.as_bytes()), 200, "预置分片");
    }
    assert_status(&get(p, &format!("/api/rooms/{}/chunk", br.id)), 400, "缺 ?i 应 400");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=", br.id)), 400, "空 ?i 应 400");
    // 越序 GET 不产生不可达分片
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=1", br.id)), 200, "越序取 1");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=0", br.id)), 200, "越序取 1 后仍应能取 0");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=2", br.id)), 200, "取 2");
    let st = room_state(p, &br);
    assert_eq!(st["head"].as_u64(), Some(3), "head 应推进到 3");
    assert_eq!(st["pulled"].as_u64(), Some(3));
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=1", br.id)), 410, "已消费分片再取 410");

    // DEPTH=3 并发按序预取
    let pr = create_room(p);
    for body in ["meta", "0", "1", "2"] {
        assert_status(&post_chunk(p, &pr, body.as_bytes()), 200, "预置并发分片");
    }
    let port = p;
    let room_id = pr.id.clone();
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let path = format!("/api/rooms/{room_id}/chunk?i={i}");
            thread::spawn(move || common::http(port, "GET", &path, &[], None).expect("并发 GET"))
        })
        .collect();
    let statuses: Vec<u16> = handles
        .into_iter()
        .map(|h| h.join().expect("并发线程").status)
        .collect();
    assert_eq!(statuses, vec![200, 200, 200, 200], "DEPTH=3 并发按序预取应全 200");
    assert_eq!(room_state(p, &pr)["head"].as_u64(), Some(4));
    ok("请求边界：缺/空 ?i→400；越序 GET 不产生不可达分片；DEPTH=3 并发预取正常");
}

// ==================== group 18) 慢速 POST → 房间 DELETE 竞态 ====================

#[test]
fn g18_slow_post_race() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let room = create_room(p);
    let payload = common::random_bytes(64 * 1024);
    let half = payload.len() / 2;

    let mut stream = TcpStream::connect(("127.0.0.1", p)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let head = format!(
        "POST /api/rooms/{}/chunk HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Room-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        room.id,
        room.token,
        payload.len()
    );
    stream.write_all(head.as_bytes()).expect("写 header");
    stream.write_all(&payload[..half]).expect("写半包");
    thread::sleep(Duration::from_millis(500));
    // 读包期间销毁房间
    assert_status(&delete_room(p, &room), 200, "DELETE 房间");
    stream.write_all(&payload[half..]).expect("写剩余包");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("读竞态响应");
    let (status, body) = parse_http(&raw);
    assert_eq!(status, 410, "房间销毁后完成投递应 410 gone，实际 {status}");
    assert!(
        String::from_utf8_lossy(&body).contains("gone"),
        "响应应为 gone: {}",
        String::from_utf8_lossy(&body)
    );
    // 顺序 DELETE 后再投递：路由层已无此房间 → 404（竞态路径才是 410）
    let sequential = post(p, &format!("/api/rooms/{}/chunk", room.id), &token_hdr(&room), Some(b"x"));
    assert_status(&sequential, 404, "顺序 DELETE 后投递应 404");
    assert_status(&post(p, "/api/rooms", &[], None), 200, "服务器仍健康");
    ok("竞态：慢速 chunk POST 期间房间被 DELETE → 410 gone（不写已销毁房间）");
}

// ==================== group 19) Host/Origin 闸门 ====================

#[test]
fn g19_host_origin() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;

    assert_status(
        &get_h(p, "/api/devices", &[("Host", "evil.example".into())]),
        403,
        "域名 Host 应 403",
    );
    assert_status(
        &get_h(p, "/api/devices", &[("Host", format!("127.0.0.1:{p}"))]),
        200,
        "IP Host 应 200",
    );
    assert_status(
        &get_h(p, "/", &[("Host", "evil.example".into())]),
        200,
        "静态页不受 Host 限制",
    );
    let evil_adopt = post_json(
        p,
        "/api/adopt",
        &[
            ("Host", format!("127.0.0.1:{p}")),
            ("Origin", "https://evil.example".into()),
        ],
        &json!({ "token": "z".repeat(24) }),
    );
    assert_status(&evil_adopt, 403, "跨站 Origin 的 adopt 应 403");
    // 跨公网 IP / 跨端口 Origin 与 Sec-Fetch-Site: cross-site / 非 JSON Content-Type 均须拒绝（CSRF 加固）
    assert_status(
        &post_json(
            p,
            "/api/adopt",
            &[("Host", format!("127.0.0.1:{p}")), ("Origin", "http://45.33.32.156".into())],
            &json!({ "token": "z".repeat(24) }),
        ),
        403,
        "公网 IP Origin 的 adopt 应 403",
    );
    assert_status(
        &post_json(
            p,
            "/api/adopt",
            &[("Host", format!("127.0.0.1:{p}")), ("Origin", "http://127.0.0.1:3000".into())],
            &json!({ "token": "z".repeat(24) }),
        ),
        403,
        "跨端口 Origin 的 adopt 应 403",
    );
    assert_status(
        &get_h(p, "/api/devices", &[("Sec-Fetch-Site", "cross-site".into())]),
        403,
        "Sec-Fetch-Site: cross-site 应 403",
    );
    let plain_adopt = common::http(
        p,
        "POST",
        "/api/adopt",
        &[("Content-Type", "text/plain")],
        Some(br#"{"token":"12345678901234567890"}"#),
    )
    .expect("plain adopt");
    assert_status(&plain_adopt, 415, "非 application/json 的 adopt 应 415");
    assert_status(
        &get_h(p, "/api/version", &[("Origin", format!("http://127.0.0.1:{p}"))]),
        200,
        "同源 Origin 应放行",
    );
    // ack 凭证不得被后续无凭证请求覆写
    let ack_room = create_room(p);
    let proof = "a".repeat(64);
    assert_status(&post_ack(p, &ack_room, Some(&proof)), 200, "首次带凭证 ack");
    assert_status(&post_ack(p, &ack_room, None), 200, "二次无凭证 ack");
    assert_eq!(
        get(p, &format!("/api/rooms/{}/state", ack_room.id)).json()["ackProof"].as_str(),
        Some(proof.as_str()),
        "已有 ackProof 不得被后续无凭证 ack 抹掉"
    );
    // 可续传模式拉取分片应同步推进 pulled（供发送端进度条展示）
    let pull_room = create_room(p);
    assert_status(&post_chunk(p, &pull_room, b"m0"), 200, "chunk 0");
    assert_status(&post_chunk(p, &pull_room, b"d1"), 200, "chunk 1");
    assert_status(&get_h(p, &format!("/api/rooms/{}/chunk?i=0", pull_room.id), &[("X-Resume", "1".into())]), 200, "resume pull 0");
    assert_status(&get_h(p, &format!("/api/rooms/{}/chunk?i=1", pull_room.id), &[("X-Resume", "1".into())]), 200, "resume pull 1");
    assert_eq!(
        get(p, &format!("/api/rooms/{}/state", pull_room.id)).json()["pulled"].as_u64(),
        Some(2),
        "可续传拉取后 pulled 应推进到 2"
    );
    ok("Host/Origin 严格同源 + Content-Type + Sec-Fetch-Site + ackProof 防覆写 + 可续传 pulled");
}

// ==================== group 20) /api/update 缓存 + semver ====================

#[test]
fn g20_update_cache() {
    let _g = common::serial();
    let up = Upstream::start();
    let new_url = up.url("/new");
    let srv = common::spawn_server(&[("CIPHERLANE_UPDATE_URL", new_url.as_str())]);
    let p = srv.port;

    let hits0 = up.hits();
    let port = p;
    let t1 = thread::spawn(move || common::http(port, "GET", "/api/update", &[], None).expect("update1"));
    let port = p;
    let t2 = thread::spawn(move || common::http(port, "GET", "/api/update", &[], None).expect("update2"));
    let u1 = t1.join().expect("t1");
    let u2 = t2.join().expect("t2");
    assert_status(&u1, 200, "update 1");
    let j1 = u1.json();
    assert_eq!(j1["latest"].as_str(), Some("9.9.9"));
    assert_eq!(j1["newer"].as_bool(), Some(true), "9.9.9 应判定为更新");
    assert_eq!(j1["source"].as_str(), Some(new_url.as_str()));
    assert_eq!(u2.json(), j1, "并发调用结果应一致");
    assert_eq!(up.hits() - hits0, 1, "并发两次 /api/update 只应命中上游一次");
    let u3 = get(p, "/api/update");
    assert_eq!(u3.json(), j1, "缓存命中结果应一致");
    assert_eq!(up.hits() - hits0, 1, "5min 缓存期内不应再请求上游");

    // 旧版本不得判定为 newer
    let old_url = up.url("/old");
    let srv2 = common::spawn_server(&[("CIPHERLANE_UPDATE_URL", old_url.as_str())]);
    let old = get(srv2.port, "/api/update").json();
    assert_eq!(old["latest"].as_str(), Some("0.0.1"));
    assert_eq!(old["newer"].as_bool(), Some(false), "0.0.1 不应判定为更新（语义化比较）");
    ok("/api/update：并发/缓存只请求上游一次、semver newer 正确、旧版本不误报");
}

// ==================== group 21) per-IP 配额 ====================

#[test]
fn g21_per_ip_quota() {
    let _g = common::serial();
    let srv = common::spawn_server(&[
        ("CIPHERLANE_TEST_LIMITS", "1"),
        ("CIPHERLANE_UPDATE_URL", "file:///etc/hostname"),
    ]);
    let p = srv.port;

    let mut rooms = Vec::new();
    for _ in 0..4 {
        rooms.push(create_room(p));
    }
    let over = post(p, "/api/rooms", &[], None);
    assert_status(&over, 429, "第 5 个房间应 429");
    assert_eq!(over.json()["error"].as_str(), Some("ip-quota"));

    let mib = vec![0u8; 1024 * 1024];
    assert_status(&post_chunk(p, &rooms[0], &mib), 200, "第 1MiB");
    assert_status(&post_chunk(p, &rooms[0], &mib), 200, "第 2MiB");
    let bq = post_chunk(p, &rooms[0], &mib);
    assert_status(&bq, 429, "单 IP 2MB 字节配额：第 3MiB 应 429");
    assert_eq!(bq.json()["error"].as_str(), Some("backpressure"));

    for rr in &rooms {
        assert_status(&delete_room(p, rr), 200, "清理配额房间");
    }
    let fresh = create_room(p);
    assert_status(&post_chunk(p, &fresh, &mib), 200, "destroy 后 ipBytes 应已释放");
    assert_status(&get(p, &format!("/api/rooms/{}/chunk?i=0", fresh.id)), 200, "take 一片");
    assert_status(&post_chunk(p, &fresh, &mib), 200, "takeChunk 后 ipBytes 应已释放");
    assert_status(
        &get_h(p, &format!("/api/rooms/{}/chunk?i=1", fresh.id), &[("X-Resume", "1".into())]),
        200,
        "X-Resume 只读回放",
    );
    assert_status(
        &post_json(p, &format!("/api/rooms/{}/progress", fresh.id), &[], &json!({ "through": 2 })),
        200,
        "progress 释放",
    );
    assert_status(&post_chunk(p, &fresh, &mib), 200, "advanceThrough 后 ipBytes 应已释放");
    assert_status(&post_chunk(p, &fresh, &mib), 200, "再次累计 2MiB");
    assert_status(&post_chunk(p, &fresh, &mib), 429, "重新累计到 2MB 后应再次 429");

    let bad = get(p, "/api/update");
    assert_status(&bad, 400, "file:// 更新源应 400");
    assert_eq!(bad.json()["error"].as_str(), Some("bad-update-url"));
    ok("per-IP 配额：4 房上限→第 5 个 429 ip-quota / 2MB 字节上限→backpressure / destroy·take·advance 均释放 / 非法 update URL 400");
}

// ==================== group 22) 建房限流 ====================

#[test]
fn g22_room_rate_limit() {
    let _g = common::serial();
    let srv = common::spawn_server(&[("CIPHERLANE_TEST_LIMITS", "1")]);
    let p = srv.port;
    for i in 0..120 {
        let room = create_room(p);
        assert_status(&delete_room(p, &room), 200, &format!("第 {i} 次建房后删除"));
    }
    let over = post(p, "/api/rooms", &[], None);
    assert_status(&over, 429, "第 121 次建房应 429");
    let j = over.json();
    assert_eq!(j["error"].as_str(), Some("ip-quota"));
    assert!(
        j["retry"].as_u64().map(|v| v >= 1).unwrap_or(false),
        "应给出 retry 秒数: {j}"
    );
    ok("建房限流：60s 内第 121 次建房 → 429 ip-quota（滑动窗口，retry 有值）");
}

// ==================== group 23) 设备名净化 ====================

#[test]
fn g23_device_name_sanitize() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let identity = gen_identity();
    let dirty = "evil\u{1b}[31m\u{0}line\nname\u{9b}";
    let r = post_json(
        p,
        "/api/presence",
        &[],
        &json!({ "name": dirty, "pub": common::b64u(&identity.pk) }),
    );
    assert_status(&r, 200, "注册脏名字");
    let j = get(p, "/api/devices").json();
    let me = j["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|d| d["ip"].as_str() == Some("127.0.0.1"))
        .expect("设备应在线");
    assert_eq!(
        me["name"].as_str(),
        Some("evil[31mlinename"),
        "控制字符应被移除后再 trim/slice"
    );
    ok("设备名净化：ESC/NUL/换行/C1 被剔除，/api/devices 返回干净名称");
}

// ==================== group 24) 面板端点 ====================

#[test]
fn g24_panel_endpoints() {
    let _g = common::serial();
    let up = Upstream::start();
    let url = up.url("/new");
    let srv = common::spawn_server(&[("CIPHERLANE_UPDATE_URL", url.as_str())]);
    let p = srv.port;

    let v = get(p, "/api/version").json();
    assert!(
        v["version"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
        "version 应存在"
    );
    assert!(v["startedAt"].is_u64() || v["startedAt"].is_i64(), "startedAt 应存在");
    let r = post_json(p, "/api/shutdown", &[], &json!({}));
    assert_status(&r, 403, "空令牌应 403");
    let r = post_json(p, "/api/shutdown", &[], &json!({ "token": "x".repeat(24) }));
    assert_status(&r, 403, "错令牌应 403");
    let u = get(p, "/api/update");
    assert_status(&u, 200, "update 200");
    assert_eq!(u.json()["source"].as_str(), Some(url.as_str()));
    let panel = get(p, "/panel");
    assert_status(&panel, 200, "panel 页可达");
    assert!(panel.text().contains("控制面板"));
    ok("面板端点：version / shutdown 令牌双闸 403 / update source 如实 / panel 页可达");
}

// ==================== group 25) adopt 托盘接管 ====================

#[test]
fn g25_adopt() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let r = post_json(p, "/api/adopt", &[], &json!({ "token": "short" }));
    assert_status(&r, 400, "短令牌应 400");
    let tok = "a".repeat(24);
    let r = post_json(p, "/api/adopt", &[], &json!({ "token": tok }));
    assert_status(&r, 200, "回环 adopt 应 200");
    let r = post_json(p, "/api/adopt", &[], &json!({ "token": "b".repeat(24) }));
    assert_status(&r, 409, "已有管理者应 409");
    let r = post_json(p, "/api/shutdown", &[], &json!({}));
    assert_status(&r, 403, "shutdown 空令牌仍 403");
    ok("adopt：回环接管 200 / 短令牌 400 / 二次接管 409 / shutdown 空令牌仍 403");
}

// ==================== group 26) SIGTERM 优雅停机 ====================
// SIGTERM 与 libc::kill 都是 unix 专有（Windows 没有这条优雅停机路径）；Windows/macOS 的
// CI 编译门禁会连测试目标一起编，所以整个测试按 unix 门控，而不是只门控其中的调用。
#[cfg(unix)]
#[test]
fn g26_sigterm_graceful() {
    let _g = common::serial();
    let mut srv = common::spawn_server(&[]);
    let pid = srv.child.id();
    // SIGTERM 不能走 Child::kill（那是 SIGKILL）
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut status = None;
    while Instant::now() < deadline {
        if let Some(st) = srv.child.try_wait().expect("try_wait") {
            status = Some(st);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let status = status.expect("SIGTERM 后 3s 内未退出（优雅停机未生效）");
    assert_eq!(status.code(), Some(0), "SIGTERM 应退出码 0: {status:?}");
    thread::sleep(Duration::from_millis(100));
    let out = srv.stdout();
    assert!(out.contains("优雅停机"), "应打印优雅停机文案: {out}");
    ok("SIGTERM 优雅停机：关闭监听/连接后 exit 0");
}

// ==================== group 27) 突发连接：被接受的连接必须有人处理 ====================
// 模拟浏览器加载一个页面：一批连接并发到达并各自保持打开（keep-alive），每条都必须有人处理。
// 这是端到端的冒烟；"任务池把已接受的连接搁置"那个竞态的确定性复现见 g28。
#[test]
fn g27_burst_connections_all_served() {
    let _g = common::serial();
    let srv = common::spawn_server(&[]);
    let p = srv.port;
    let req = format!("GET /api/version HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n");
    const BURST: usize = 8;
    const ROUNDS: usize = 30;
    let mut worst = Duration::ZERO;
    for round in 0..ROUNDS {
        let start = Arc::new(std::sync::Barrier::new(BURST));
        let handles: Vec<_> = (0..BURST)
            .map(|_| {
                let req = req.clone();
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    start.wait();
                    let mut s = TcpStream::connect(("127.0.0.1", p)).expect("connect");
                    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    s.write_all(req.as_bytes()).expect("write");
                    let t = Instant::now();
                    // 只读状态行：读到即认为这条连接有人处理；连接由 drop 关闭（保持到本轮结束）
                    let mut buf = [0u8; 12];
                    let n = s.read(&mut buf).unwrap_or(0);
                    (n == 12 && buf.starts_with(b"HTTP/1.1 200"), t.elapsed())
                })
            })
            .collect();
        let mut stranded = Vec::new();
        for (i, h) in handles.into_iter().enumerate() {
            let (ok_resp, dt) = h.join().expect("burst thread");
            worst = worst.max(dt);
            if !ok_resp {
                stranded.push(i);
            }
        }
        assert!(
            stranded.is_empty(),
            "第 {round} 轮第 {stranded:?} 条连接 3s 内没有拿到响应——连接已被接受却没人处理"
        );
    }
    ok(&format!("突发连接不丢：{ROUNDS} 轮 × {BURST} 条并发 keep-alive 连接全部在 3s 内应答，最慢 {worst:?}"));
}

// ==================== group 28) 任务池不丢任务（vendor/tiny_http 补丁 4 的回归） ====================
// tiny_http 上游的任务池有一个丢唤醒竞态：线程在调用 wait 之前给"空闲计数"加一、醒来回到循环
// 之后才减一，于是"已经被 notify_one 唤醒、但还没抢到锁回到循环"的线程仍被算作空闲。这时到达的
// spawn 以为有人在等，把任务塞进队列再 notify_one，而此刻已经没有真正睡在 condvar 上的线程，
// 信号落空；被唤醒的线程各取走一个任务后，多出来的任务就一直躺在队列里，直到某个线程干完活
// 回到循环才被捡起。对 keep-alive 连接来说就是"连接已被接受却一直没人读"。
//
// 浏览器打开一个页面时会并发建立约 6 条连接，4 核环境下实测约 1/4 的页面加载中招（缺一两个
// 静态资源，页面一直停在 loading）。复现条件是"一批 spawn 落在同一段线程已唤醒、还没回到循环
// 的窗口里"：这里把本线程（以及它创建的池线程）钉在同一个 CPU 上，8 次 spawn 一口气做完，
// 被唤醒的线程要等本线程让出 CPU 才能回到循环——上游实现下恰好只有 4 个常驻线程各取走一个
// 任务，其余 4 个被搁置。
#[test]
fn g28_task_pool_never_strands_a_task() {
    // 不起服务器，本不需要串行锁；这里仍然拿锁，是为了独占机器调度——别的测试线程挤进
    // 同一个 CPU 会让被唤醒的池线程提前得到运行机会，上游那个竞态就复现不出来
    let _g = common::serial();
    const N: usize = 8;
    let pinned = common::first_allowed_cpu().and_then(|c| common::pin_self_to(c).ok()).is_some();
    for round in 0..4 {
        let started = Arc::new(AtomicUsize::new(0));
        // 模拟长连接：任务开始后一直占着线程，直到本测试放行
        let hold: Arc<(Mutex<bool>, std::sync::Condvar)> = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let pool = task_pool::TaskPool::new();
        thread::sleep(Duration::from_millis(60)); // 让 4 个常驻线程先进入等待
        for _ in 0..N {
            let started = Arc::clone(&started);
            let hold = Arc::clone(&hold);
            pool.spawn(Box::new(move || {
                started.fetch_add(1, Ordering::SeqCst);
                let _guard = hold.1.wait_while(hold.0.lock().unwrap(), |go| !*go).unwrap();
            }));
        }
        let t0 = Instant::now();
        while started.load(Ordering::SeqCst) < N && t0.elapsed() < Duration::from_millis(1500) {
            thread::sleep(Duration::from_millis(5));
        }
        let s = started.load(Ordering::SeqCst);
        // 放行，让这一轮的线程收尾
        *hold.0.lock().unwrap() = true;
        hold.1.notify_all();
        assert_eq!(
            s,
            N,
            "第 {round} 轮：一口气 spawn {N} 个长任务，1.5s 内只有 {s} 个开始执行——其余的被任务池搁置（本线程{}）",
            if pinned { "已钉在单个 CPU 上" } else { "未能钉核" }
        );
    }
    ok(&format!(
        "任务池不丢任务：一口气 spawn {N} 个长任务全部立即开始执行（4 轮；本线程{}）",
        if pinned { "钉在单个 CPU 上" } else { "未能钉核" }
    ));
}

// ==================== group 29-33) 监听地址动态维护（开机竞态 / 换网络） ====================
// 背景：服务由 systemd 在开机时拉起，几乎总是早于 Wi-Fi 认证 + DHCP；旧实现只在启动时枚举
// 一次网卡地址，于是每次开机都只监听了 127.0.0.1——进程在跑、托盘显示"运行中"，但别的
// 设备连不上（本机三次开机的 journal 都是这个现象）。现在 HOST 未设时会持续补绑。
// 这些测试用 CIPHERLANE_LAN_ADDRS_FILE 当地址来源：往文件里写 127.0.0.x 就相当于
// "Wi-Fi 拿到了地址"，不需要 root、不碰真实网卡。

/// 起一台"地址来源是文件"的服务器：地址文件内容 + 巡检周期由调用方指定。
fn spawn_file_server(dir: &std::path::Path, addrs: &str, poll_ms: &str) -> (common::Server, std::path::PathBuf) {
    let file = dir.join("lan-addrs.txt");
    fs::write(&file, addrs).expect("写地址文件");
    // HOST=""：动态模式（基建默认只绑回环 127.0.0.1，这里要的是开机时的默认行为）
    let srv = common::spawn_server(&[
        ("HOST", ""),
        ("CIPHERLANE_LAN_ADDRS_FILE", file.to_str().unwrap()),
        ("CIPHERLANE_LISTENER_POLL_MS", poll_ms),
    ]);
    (srv, file)
}

fn version(port: u16) -> Value {
    common::http(port, "GET", "/api/version", &[], None).expect("GET /api/version").json()
}

#[test]
fn g29_lan_addr_appearing_after_start_gets_listener() {
    let _g = common::serial();
    let dir = common::unique_dir("cl-dyn-boot");
    // 开机瞬间：Wi-Fi 还没连上，地址文件是空的
    let (srv, file) = spawn_file_server(&dir, "", "400");
    let p = srv.port;

    // 此时只有回环；没人监听的地址不会被提示出去
    assert_eq!(version(p)["version"], Value::String(env!("CARGO_PKG_VERSION").to_string()));
    assert_eq!(version(p)["lan"], Value::Null, "还没有局域网地址时 lan 提示必须是 null");
    assert!(
        !common::tcp_accepts("127.0.0.2", p, Duration::from_millis(300)),
        "还没出现的地址不该有人在监听"
    );
    assert!(srv.stdout().contains("还没有局域网地址"), "启动日志应说明会自动开始监听：{}", srv.stdout());

    // Wi-Fi 连上：地址出现。之后完全不碰 /api/version，只靠巡检线程
    fs::write(&file, "127.0.0.2\n").expect("写入地址");
    let t0 = Instant::now();
    let bound = common::wait_until(Duration::from_secs(10), || {
        common::tcp_accepts("127.0.0.2", p, Duration::from_millis(200)).then_some(())
    });
    assert!(bound.is_some(), "地址出现 {}ms 后仍没开始监听", t0.elapsed().as_millis());

    // 经新地址真的能办事：版本、主页、一次完整的分片收发
    let r = common::http_at("127.0.0.2", p, "GET", "/api/version", &[], None).expect("经新地址取版本");
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["lan"], "127.0.0.2");
    let page = common::http_at("127.0.0.2", p, "GET", "/", &[], None).expect("经新地址取主页");
    assert_eq!(page.status, 200);
    assert!(page.header("Content-Security-Policy").is_some(), "新监听器上的响应头要齐全");
    let created = common::http_at("127.0.0.2", p, "POST", "/api/rooms", &[], None).expect("建房");
    assert_eq!(created.status, 200);
    let (room, token) = (created.json()["room"].as_str().unwrap().to_string(), created.json()["token"].as_str().unwrap().to_string());
    let posted = common::http_at(
        "127.0.0.2",
        p,
        "POST",
        &format!("/api/rooms/{room}/chunk"),
        &[("X-Room-Token", token.as_str())],
        Some(b"through-the-late-listener"),
    )
    .expect("投递分片");
    assert_eq!(posted.status, 200, "经新监听器的写请求：{}", posted.text());
    let got = common::http_at("127.0.0.2", p, "GET", &format!("/api/rooms/{room}/chunk?i=0"), &[], None).expect("拉取分片");
    assert_eq!(got.status, 200);
    assert_eq!(got.body, b"through-the-late-listener".to_vec());

    // 原有回环地址不受影响；日志记录了开始监听的那一刻
    assert_eq!(version(p)["lan"], "127.0.0.2");
    let out = srv.stdout();
    assert!(out.contains(&format!("http://127.0.0.2:{p}")), "日志应有新监听地址：{out}");

    // 换网络：地址变成另一个
    fs::write(&file, "127.0.0.3\n").expect("写入新地址");
    let moved = common::wait_until(Duration::from_secs(10), || {
        common::tcp_accepts("127.0.0.3", p, Duration::from_millis(200)).then_some(())
    });
    assert!(moved.is_some(), "换网络后新地址没被监听");
    assert_eq!(version(p)["lan"], "127.0.0.3", "lan 提示应换成新地址");
    assert_eq!(common::http_at("127.0.0.3", p, "GET", "/", &[], None).expect("经新地址取主页").status, 200);
    let _ = fs::remove_dir_all(&dir);
    ok("地址后到：开机时 Wi-Fi 未就绪 → 拿到地址后自动开始监听（新地址上收发可用）；换网络同理");
}

#[test]
fn g30_version_endpoint_binds_new_addr_synchronously() {
    let _g = common::serial();
    let dir = common::unique_dir("cl-dyn-sync");
    // 巡检周期调到 1 小时：测试期间巡检线程不可能运行，下面的补绑只能来自 /api/version
    let (srv, file) = spawn_file_server(&dir, "", "3600000");
    let p = srv.port;

    fs::write(&file, "127.0.0.3\n").expect("写入地址");
    thread::sleep(Duration::from_millis(1500));
    assert!(
        !common::tcp_accepts("127.0.0.3", p, Duration::from_millis(300)),
        "巡检停掉时干等不该绑上——不然证明不了下面是同步补绑干的"
    );

    // 回环来源的页面 / 托盘 / 启动器问一次版本
    assert_eq!(version(p)["lan"], "127.0.0.3", "lan 提示应立刻是新地址");
    // 紧接着经提示出去的地址访问：必须已经可用，不用等巡检周期
    let r = common::http_at("127.0.0.3", p, "GET", "/", &[], None).expect("经刚提示的地址取主页");
    assert_eq!(r.status, 200);
    assert!(common::tcp_accepts("127.0.0.3", p, Duration::from_millis(300)));
    let _ = fs::remove_dir_all(&dir);
    ok("/api/version 同步补绑：提示出去的局域网地址在回答之前就已经在监听");
}

#[test]
fn g31_late_bind_failure_is_retried_not_fatal() {
    let _g = common::serial();
    let dir = common::unique_dir("cl-dyn-retry");
    let (srv, file) = spawn_file_server(&dir, "", "300");
    let p = srv.port;

    // 另一个程序先占了 127.0.0.4:p（比如恰好同端口的别的服务）
    let squatter = TcpListener::bind(("127.0.0.4", p)).expect("占用 127.0.0.4");
    fs::write(&file, "127.0.0.4\n").expect("写入地址");

    // 触发好几轮补绑（同步的 + 巡检的），每次都该失败
    for _ in 0..6 {
        assert_eq!(version(p)["lan"], Value::Null, "绑不上的地址不能被提示成可用");
        thread::sleep(Duration::from_millis(350));
    }
    // 服务必须还活着，回环照常工作
    assert_eq!(common::http(p, "GET", "/", &[], None).expect("回环取主页").status, 200);
    let out = srv.stdout();
    let failures = out.matches("失败（会自动重试）").count();
    assert_eq!(failures, 1, "同一个地址的失败只该打印一次，实际 {failures} 次：\n{out}");

    // 端口腾出来之后自动补上
    drop(squatter);
    let up = common::wait_until(Duration::from_secs(10), || {
        common::http_at("127.0.0.4", p, "GET", "/api/version", &[], None)
            .ok()
            .filter(|r| r.status == 200)
            .map(|_| ())
    });
    assert!(up.is_some(), "端口释放后没有自动补绑：{}", srv.stdout());
    assert!(srv.stdout().contains("重新监听"), "恢复时应打印一次：{}", srv.stdout());
    let _ = fs::remove_dir_all(&dir);
    ok("后到地址绑不上：不致命、只告警一次、自动重试直到成功");
}

#[test]
fn g32_explicit_host_is_static() {
    let _g = common::serial();
    let dir = common::unique_dir("cl-dyn-static");
    // 显式 HOST=127.0.0.1：这是用户的明确选择，只监听它
    let file = dir.join("lan-addrs.txt");
    fs::write(&file, "127.0.0.5\n").expect("写地址文件");
    let srv = common::spawn_server(&[
        ("HOST", "127.0.0.1"),
        ("CIPHERLANE_LAN_ADDRS_FILE", file.to_str().unwrap()),
        ("CIPHERLANE_LISTENER_POLL_MS", "300"),
    ]);
    let p = srv.port;
    thread::sleep(Duration::from_millis(1300));
    assert!(!common::tcp_accepts("127.0.0.5", p, Duration::from_millis(300)), "显式 HOST 时不该补绑别的地址");
    // 没有在监听的局域网地址 → 不提示（旧实现会提示一个没人监听的地址，回环页面拼出的链接打不开）
    assert_eq!(version(p)["lan"], Value::Null);
    assert_eq!(common::http(p, "GET", "/", &[], None).expect("回环取主页").status, 200);
    let _ = fs::remove_dir_all(&dir);
    ok("显式 HOST：只监听该地址、不动态补绑，lan 提示为 null");
}

// 多网卡 / 多网段（有线接路由器 + Wi-Fi 连别人的热点）：手机只连得通其中一个网段。
// lan 仍只给首选一个地址（托盘 / 面板 / 启动器在用，语义不变）；lans 列出此刻确实在监听的
// 全部地址，首选在前，每项带网卡类型，客户端的扫码弹窗据此让用户选对地址。
#[test]
fn g35_version_lists_every_listening_lan() {
    let _g = common::serial();
    let dir = common::unique_dir("cl-lans");
    // 巡检调到 1 小时：下面的地址只能由 /api/version 的同步补绑绑上
    let (srv, file) = spawn_file_server(&dir, "127.0.0.2\n127.0.0.3\n", "3600000");
    let p = srv.port;

    let v = version(p);
    let lans = v["lans"].as_array().expect("lans 必须是数组");
    let ips: Vec<&str> = lans.iter().map(|x| x["ip"].as_str().unwrap_or("")).collect();
    assert_eq!(ips, vec!["127.0.0.2", "127.0.0.3"], "两张网卡的地址都要列出，文件顺序（= 首选在前）");
    for x in lans {
        assert_eq!(x["kind"], "other", "地址文件来源没有网卡名，类型只能是 other：{x}");
    }
    assert_eq!(v["lan"], "127.0.0.2", "lan 仍是 lans 的第一个（首选）");
    // 提示出去的每个地址都必须真的能打开：多列一个打不开的地址等于把用户引到死路上
    for ip in ["127.0.0.2", "127.0.0.3"] {
        let page = common::http_at(ip, p, "GET", "/", &[], None).expect("经 lans 里的地址取主页");
        assert_eq!(page.status, 200, "{ip} 刚被列出就必须可用");
    }

    // 拔掉一张网卡：地址从枚举里消失，旧监听器还在也不再提示
    fs::write(&file, "127.0.0.3\n").expect("写入新地址表");
    let v = version(p);
    let ips: Vec<&str> = v["lans"].as_array().expect("lans 必须是数组").iter().map(|x| x["ip"].as_str().unwrap_or("")).collect();
    assert_eq!(ips, vec!["127.0.0.3"], "消失的地址必须立刻从 lans 剔除");
    assert_eq!(v["lan"], "127.0.0.3", "lan 跟着换成仍在监听的首选");

    // 一张网卡都没有：lan 为 null，lans 是空数组（不是 null，客户端不必判空两种形态）
    fs::write(&file, "").expect("清空地址表");
    let v = version(p);
    assert_eq!(v["lan"], Value::Null);
    assert_eq!(v["lans"], json!([]), "没有局域网地址时 lans 应为 []");
    let _ = fs::remove_dir_all(&dir);
    ok("多网卡：/api/version 的 lans 列出全部在监听的局域网地址（首选在前），lan 语义不变");
}

#[test]
fn g33_version_flag() {
    let _g = common::serial();
    let expect = format!("cipherlane {}", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let out = Command::new(common::server_bin()).arg(flag).output().expect("运行 --version");
        assert!(out.status.success(), "{flag} 应成功退出");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expect, "{flag} 的输出");
        assert!(out.stderr.is_empty(), "{flag} 不该往 stderr 写东西：{:?}", String::from_utf8_lossy(&out.stderr));
    }
    ok(&format!("--version / -V 输出「{expect}」"));
}

#[test]
fn g34_offer_v3_ephemeral_and_tls() {
    let _g = common::serial();
    // 1) 协议 v3 邀请与接受双向临时公钥（eph / offerEph）+ 非法 eph 拒收
    {
        let srv = common::spawn_server(&[]);
        let p = srv.port;
        let peer = gen_identity();
        let peer_pub = common::b64u(&peer.pk);
        let reg = post_json(p, "/api/presence", &[], &json!({ "name": "v3-peer", "pub": peer_pub }));
        assert_status(&reg, 200, "注册设备");
        let secret = reg.json()["secret"].as_str().unwrap().to_string();

        let room = create_room(p);
        let sender_pub = common::b64u(&gen_identity().pk);
        let eph_a_pub = common::b64u(&gen_identity().pk);
        let eph_b_pub = common::b64u(&gen_identity().pk);

        // 非法 eph 必须 400 bad-eph
        let bad = post_json(
            p,
            &format!("/api/rooms/{}/offer", room.id),
            &[("X-Room-Token", room.token.clone())],
            &json!({ "to": "127.0.0.1", "pub": sender_pub, "eph": "not-32-bytes", "hint": "AA" }),
        );
        assert_status(&bad, 400, "非法 offer eph 必须拒绝");
        assert_eq!(bad.json()["error"], "bad-eph");

        // 合法 v3 offer 带 eph
        let off = post_json(
            p,
            &format!("/api/rooms/{}/offer", room.id),
            &[("X-Room-Token", room.token.clone())],
            &json!({ "to": "127.0.0.1", "pub": sender_pub, "eph": eph_a_pub, "hint": "AA" }),
        );
        assert_status(&off, 200, "v3 offer 投递");
        let offer_id = off.json()["offer"].as_str().unwrap().to_string();

        // GET /api/offers 必须透出 eph
        let list = get_h(p, "/api/offers", &[("X-Device-Secret", secret.clone())]);
        assert_status(&list, 200, "拉取 offers");
        let offers = list.json()["offers"].as_array().unwrap().clone();
        let got_off = offers.iter().find(|o| o["id"] == offer_id).expect("应含刚投递的 offer");
        assert_eq!(got_off["eph"].as_str(), Some(eph_a_pub.as_str()), "GET /api/offers 必须透出 sender eph");

        // accept 带非法 eph 必须 400 bad-eph（且不消费 offer）
        let bad_acc = post_json(
            p,
            &format!("/api/offers/{offer_id}/accept"),
            &[("X-Device-Secret", secret.clone())],
            &json!({ "eph": "bad" }),
        );
        assert_status(&bad_acc, 400, "非法 accept eph 必须拒绝");
        assert_eq!(bad_acc.json()["error"], "bad-eph");

        // accept 带合法 eph_b → state.offerEph 必须透出
        let acc = post_json(
            p,
            &format!("/api/offers/{offer_id}/accept"),
            &[("X-Device-Secret", secret.clone())],
            &json!({ "eph": eph_b_pub }),
        );
        assert_status(&acc, 200, "v3 accept");
        let st = get(p, &format!("/api/rooms/{}/state", room.id)).json();
        assert_eq!(st["offer"], "accepted");
        assert_eq!(st["offerEph"].as_str(), Some(eph_b_pub.as_str()), "state 必须透出接收端临时公钥 offerEph");
    }

    // 2) 可选原生 HTTPS（TLS_CERT / TLS_KEY）：配置不全立刻失败退出；有效证书全链路 HTTPS + CLI 互通
    let dir = common::unique_dir("cl-tls");
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    let out_half = Command::new(common::server_bin())
        .env("PORT", common::free_port().to_string())
        .env("HOST", "127.0.0.1")
        .env("TLS_CERT", &cert_path)
        .env_remove("TLS_KEY")
        .output()
        .expect("运行半配 TLS_CERT");
    assert!(!out_half.status.success(), "仅设 TLS_CERT 未设 TLS_KEY 必须报错退出");

    // 若本机有 openssl，签发临时 CA + 服务端叶证书（模拟 mkcert / 内网 CA）做真机 HTTPS + CLI CA 验证
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let csr_path = dir.join("server.csr");
    let ext_path = dir.join("server.ext");
    let _ = fs::write(
        &ext_path,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
    );
    let gen_ca = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=CipherLane Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", ca_key.to_str().unwrap(),
            "-out", ca_cert.to_str().unwrap(),
        ])
        .output();
    let gen_leaf = gen_ca.ok().filter(|o| o.status.success()).and_then(|_| {
        let csr = Command::new("openssl")
            .args([
                "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-subj", "/CN=localhost",
                "-keyout", key_path.to_str().unwrap(),
                "-out", csr_path.to_str().unwrap(),
            ])
            .output()
            .ok()?;
        if !csr.status.success() {
            return None;
        }
        Command::new("openssl")
            .args([
                "x509", "-req", "-days", "1",
                "-in", csr_path.to_str().unwrap(),
                "-CA", ca_cert.to_str().unwrap(),
                "-CAkey", ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-extfile", ext_path.to_str().unwrap(),
                "-out", cert_path.to_str().unwrap(),
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
    });
    if gen_leaf.is_some() {
        let port = common::free_port();
        let log = dir.join("tls-srv.log");
        let log_file = fs::File::create(&log).expect("log");
        let mut child = Command::new(common::server_bin())
            .env("PORT", port.to_string())
            .env("HOST", "127.0.0.1")
            .env("TLS_CERT", &cert_path)
            .env("TLS_KEY", &key_path)
            .stdout(std::process::Stdio::from(log_file.try_clone().unwrap()))
            .stderr(std::process::Stdio::from(log_file))
            .spawn()
            .expect("启动 HTTPS server");
        let ready = common::wait_until(Duration::from_secs(10), || {
            common::tcp_accepts("127.0.0.1", port, Duration::from_millis(200)).then_some(())
        });
        assert!(ready.is_some(), "HTTPS server 未就绪: {}", fs::read_to_string(&log).unwrap_or_default());

        let srv_url = format!("https://127.0.0.1:{port}");
        // 未配 CA 时 CLI 必须拒连内网自签证书
        let no_ca = Command::new(common::cli_bin())
            .args(["devices", "--server", &srv_url])
            .env_remove("CIPHERLANE_CA_CERT")
            .output()
            .expect("CLI 无 CA 连接");
        assert!(!no_ca.status.success(), "无 CA 信任时 CLI 必须拒绝未知 CA 签发的 HTTPS 证书");

        // 配 CIPHERLANE_CA_CERT 后 CLI 必须正常通过 HTTPS 与服务器通信
        let with_ca = Command::new(common::cli_bin())
            .args(["devices", "--server", &srv_url])
            .env("CIPHERLANE_CA_CERT", &ca_cert)
            .output()
            .expect("CLI 带 CA 连接");
        assert!(
            with_ca.status.success(),
            "CLI 带 CIPHERLANE_CA_CERT 应连上 HTTPS 服务: stdout={} stderr={}",
            String::from_utf8_lossy(&with_ca.stdout),
            String::from_utf8_lossy(&with_ca.stderr),
        );
        let log_txt = fs::read_to_string(&log).unwrap_or_default();
        assert!(log_txt.contains("https://127.0.0.1:"), "HTTPS 启动日志应输出 https:// 地址:\n{log_txt}");

        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&dir);
    ok("协议 v3 双向临时公钥（eph/offerEph）+ 可选原生 HTTPS（TLS_CERT/TLS_KEY + CLI CA 信任）通过");
}

