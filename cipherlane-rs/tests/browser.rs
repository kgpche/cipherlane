//! v1.0 浏览器 E2E（Rust 版）—— `test/browser.test.mjs` 19 组场景的逐一对等移植。
//!
//! 运行：
//!   cargo test --manifest-path cipherlane-rs/Cargo.toml --test browser -- --nocapture
//!
//! 设计：
//! - 产品已去 Node：服务器固定为 `common::spawn_server()` 启动的 Rust 二进制（debug 构建由
//!   `CARGO_BIN_EXE_cipherlane` 提供），前端仍是浏览器里的 JS，本文件用 CDP 驱动真实 Chrome。
//! - 每个 `#[test]` 先取 `common::serial()` 跨进程串行锁（cargo 会并行跑 tests/*.rs，且同文件
//!   内测试也并行）；无 Chrome 时打印跳过并正常 return（不能 fail）。
//! - 场景编号与旧 .mjs 的 `ok()` 一一对应，共 19 条断言（见每个测试的函数注释）；
//!   t16（TOFU 重信）、t17（批量越过背压窗口）、t18（发送方释放房间）为 Rust 版新增的回归。
//! - 服务器统一传 `HOST=""`（恢复"回环 + 局域网网卡"自动绑定，链路里 publicOrigin 会升级为
//!   LAN 地址）与 `CIPHERLANE_EXTRA_HOSTS=cipherlane-insecure.test`（第 9 组非安全上下文用假
//!   域名；Chrome 启动参数里已有 host-resolver-rules 映射到 127.0.0.1）。
mod common;

use common::{hex, random_bytes, Cdp, Chrome, Page, Server};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- 通用小工具 ----------

fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn ok(name: &str) {
    println!("  ✓ {name}");
}

fn jstr(s: &str) -> String {
    serde_json::to_string(s).expect("JSON 编码失败")
}

/// 把模板里的 `__TOKEN__` 替换成实际 JS 字面量（调用方用 jstr 保证字符串安全）。
fn js(tmpl: &str, vars: &[(&str, &str)]) -> String {
    let mut out = tmpl.to_string();
    for (k, v) in vars {
        out = out.replace(k, v);
    }
    out
}

fn text_of(sel: &str) -> String {
    format!("document.querySelector('{sel}') ? document.querySelector('{sel}').textContent : null")
}

fn eval_text(cdp: &mut Cdp, p: &Page, expr: &str) -> String {
    match cdp.eval(p, expr) {
        Value::String(s) => s,
        Value::Null => String::new(),
        v => v.to_string(),
    }
}

fn text(cdp: &mut Cdp, p: &Page, sel: &str) -> String {
    eval_text(cdp, p, &text_of(sel))
}

fn eval_bool(cdp: &mut Cdp, p: &Page, expr: &str) -> bool {
    cdp.eval(p, expr).as_bool().unwrap_or(false)
}

fn eval_i64(cdp: &mut Cdp, p: &Page, expr: &str) -> i64 {
    cdp.eval(p, expr).as_i64().unwrap_or(-1)
}

fn eval_f64(cdp: &mut Cdp, p: &Page, expr: &str) -> f64 {
    cdp.eval(p, expr).as_f64().unwrap_or(f64::NAN)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn origin_of(url: &str) -> String {
    match url.strip_prefix("http://") {
        Some(rest) => {
            let hostport = rest.split('/').next().unwrap_or("");
            format!("http://{hostport}")
        }
        None => "null".to_string(),
    }
}

/// 导航并等到"新文档就绪且 origin 匹配"（避免 Page.navigate 返回后仍读到旧文档）。
fn nav(cdp: &mut Cdp, p: &Page, url: &str) {
    cdp.send(Some(&p.sid), "Page.navigate", json!({ "url": url }));
    let origin = origin_of(url);
    let expr = format!(
        "document.readyState === 'complete' && location.origin === {}",
        jstr(&origin)
    );
    cdp.wait_for(p, &expr, 25000, &format!("页面加载 {url}"));
}

/// 启动 Chrome + Rust 服务器 + CDP 连接。无 Chrome 时按策略跳过或失败（见 chrome_or_note）。
fn boot() -> Option<(Server, Chrome, Cdp)> {
    let chrome = common::chrome_or_note("browser 套件")?;
    // HOST="" → 自动绑定 127.0.0.1 + 局域网网卡（与旧 .mjs 的 Node 服务端一致，LAN 链接可达）
    let srv = common::spawn_server(&[
        ("HOST", ""),
        ("CIPHERLANE_EXTRA_HOSTS", "cipherlane-insecure.test"),
    ]);
    let cdp = Cdp::connect(&chrome.ws_url);
    Some((srv, chrome, cdp))
}

/// hidden 不变量：所有带 hidden 的元素计算样式必须是 display:none（历史 P0：自定义 display 覆盖）。
fn hidden_bad(cdp: &mut Cdp, p: &Page) -> Vec<String> {
    let v = cdp.eval(
        p,
        r#"[...document.querySelectorAll('[hidden]')]
  .filter((el) => getComputedStyle(el).display !== 'none')
  .map((el) => el.id || el.className)"#,
    );
    serde_json::from_value(v).unwrap_or_default()
}

fn assert_hidden_ok(cdp: &mut Cdp, p: &Page, when: &str) {
    let bad = hidden_bad(cdp, p);
    if !bad.is_empty() {
        panic!("hidden 属性被 display 覆盖（{when}）: {}", bad.join(","));
    }
}

/// 轮询房间 state 直到服务端回 404 no-room（发送方已删除房间）。
/// 必须比对 error 码：路径写错时服务端同样回 404（not-found），只看状态码会假通过。
/// 异步表达式不能交给 wait_for（它只认同步表达式）。
fn wait_room_gone(cdp: &mut Cdp, p: &Page, room: &str, what: &str) {
    let expr = js(
        r#"fetch('/api/rooms/' + __ROOM__ + '/state').then(async (r) => r.status === 404 && (await r.json()).error === 'no-room')"#,
        &[("__ROOM__", &jstr(room))],
    );
    let mut gone = false;
    for _ in 0..100 {
        if eval_bool(cdp, p, &expr) {
            gone = true;
            break;
        }
        sleep_ms(100);
    }
    assert!(gone, "{what}（房间 {room} 的 state 在 10s 内未变成 404）");
}

// =====================================================================================
// 场景 1/19：公钥指纹显示（32 hex = 128bit TOFU 锚点）
// =====================================================================================
#[test]
fn t01_fingerprint_128bit() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(
        &a,
        r#"document.querySelector('#me-fp') && /^#[0-9a-f]{32}$/.test(document.querySelector('#me-fp').textContent.trim())"#,
        20000,
        "本机指纹显示",
    );
    ok("公钥指纹显示:本机名片 32 位十六进制(128bit)");
}

// =====================================================================================
// 场景 2/19：链接模式文本全链路 + 返回首页 hash 清理 + 延迟邀请补画（回归）
// =====================================================================================
#[test]
fn t02_text_link_and_back_home() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let b = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    nav(&mut cdp, &b, &format!("{s}/"));

    let secret = format!("浏览器 E2E 冒烟 ✅ 中文与 emoji 🚀 {}", hex(&random_bytes(8)));
    cdp.eval(
        &a,
        &format!("document.querySelector('#text').value = {}", jstr(&secret)),
    );
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "生成接收链接",
    );
    let link = text(&mut cdp, &a, "#link");
    nav(&mut cdp, &b, &link);
    cdp.wait_for(&b, "!document.querySelector('#recv-text').hidden", 45000, "接收视图出现");
    let got = text(&mut cdp, &b, "#recv-text");
    if got != secret {
        panic!("文本不一致:\n  期望 {secret:?}\n  实际 {got:?}");
    }
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-text-status').textContent.includes('已解密接收')",
        20000,
        "接收完成状态",
    );
    // ack 凭证闭环：接收方带 proof ack → 发送方轮询本地校验通过
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        20000,
        "发送方凭证校验",
    );

    // 返回首页：hash 清理 + 延迟邀请补画（回归：曾不刷新/不补画）
    cdp.eval(&b, "document.querySelector('#recv-text-back').click()");
    cdp.wait_for(&b, "!document.querySelector('#view-landing').hidden", 20000, "返回首页");
    let hash_now = eval_text(&mut cdp, &b, "location.hash");
    if !hash_now.is_empty() {
        panic!("返回后地址栏 hash 未清除: {hash_now}");
    }
    // 模拟一条在接收视图期间到达的邀请：注入后经 showView 往返，应被补画
    cdp.eval(
        &b,
        r#"(async () => {
  const kp = X25519.genKey()
  const key = X25519.sessionKey(X25519.dh(identity.sk, kp.pk), kp.pk, identity.pk, 'Ab3xYz9kLm')
  const hint = toB64(await sealWith(key, enc.encode(JSON.stringify({ kind: 'text', size: 12 }))))
  incomingOffers.set('fake01', { id: 'fake01', room: 'Ab3xYz9kLm', pub: toB64(kp.pk), hint, from: { ip: '192.168.137.9', name: '延迟到达的邀请' } })
  showView('recv')
  showView('landing')
})()"#,
    );
    cdp.wait_for(&b, "!document.querySelector('#incoming-wrap').hidden", 20000, "延迟邀请区域可见");
    cdp.wait_for(
        &b,
        r#"[...document.querySelectorAll('.o-name')].some((x) => x.textContent.includes('延迟到达的邀请'))"#,
        10000,
        "邀请卡",
    );
    cdp.eval(&b, "incomingOffers.delete('fake01'); renderIncoming()");
    ok("返回首页:hash 清理 + 设备立即刷新 + 延迟邀请补画(回归)");
    assert_hidden_ok(&mut cdp, &b, "返回首页后");
}

// =====================================================================================
// 场景 3/19：协议 v2 错位分片（AAD 绑定位置）必须被拒绝且不 ack
// =====================================================================================
#[test]
fn t03_aad_misplaced_chunk_rejected() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    // 构造端放在"非安全上下文"（假域名）→ 纯 JS AESGCM 可用，与旧 .mjs 一致
    let b = cdp.new_page();
    nav(&mut cdp, &b, &format!("http://cipherlane-insecure.test:{}/", srv.port));

    let setup = cdp.eval(
        &b,
        r#"(async () => {
  const created = await (await fetch('/api/rooms', { method: 'POST' })).json()
  const room = created.room, token = created.token
  const key = crypto.getRandomValues(new Uint8Array(32))
  const meta = { v: 2, type: 'file', name: 'aad-misplaced.bin', mime: 'application/octet-stream', size: CHUNK, count: 2 }
  const AAD = (i) => enc.encode('cipherlane/chunk/v2|' + room + '|' + i)
  const seal = (pt, aadBytes) => AESGCM.seal(key, pt, aadBytes)
  const post = async (bytes) => {
    for (;;) {
      const r = await fetch('/api/rooms/' + room + '/chunk', { method: 'POST', headers: { 'X-Room-Token': token }, body: bytes })
      if (r.status === 429) { await new Promise((res) => setTimeout(res, 100)); continue }
      if (!r.ok) throw new Error('post chunk ' + r.status)
      return
    }
  }
  await post(seal(enc.encode(JSON.stringify(meta)), AAD(0))) // meta 用正确 AAD
  const data = new Uint8Array(CHUNK).fill(7)
  const misplaced = seal(data, AAD(0)) // 故意用 0 号 AAD 放到 1 号位置
  await post(misplaced)
  // 正控：用其原始 AAD(0) 可解 → 失败确实来自位置绑定而非密文损坏
  const controlOk = AESGCM.open(key, misplaced, AAD(0)).length === CHUNK
  // 旧实现（无 AAD）对位置完全盲：旧格式无 AAD 密文在任何 index 都能解
  const blindOk = AESGCM.open(key, seal(data, null)).length === CHUNK
  return { link: publicOrigin() + '/#' + room + '.' + toB64(key), room, controlOk, blindOk }
})()"#,
    );
    if !setup["controlOk"].as_bool().unwrap_or(false) {
        panic!("构造错误:错位密文用其原始 AAD 应可解开");
    }
    if !setup["blindOk"].as_bool().unwrap_or(false) {
        panic!("构造错误:旧无 AAD 格式应能解开（位置盲证明失败）");
    }
    let room = setup["room"].as_str().expect("room").to_string();
    let link = setup["link"].as_str().expect("link").to_string();

    nav(&mut cdp, &b, &link);
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.startsWith('❌')",
        30000,
        "错位分片报错",
    );
    let err_text = text(&mut cdp, &b, "#recv-file-status");
    if err_text.contains("已保存") {
        panic!("错位分片不应被当作成功: {err_text}");
    }
    if !(err_text.contains("GCM") || err_text.contains("解密") || err_text.contains("验签")) {
        panic!("错位分片应以验签失败报错,实际: {err_text}");
    }
    let acked = eval_bool(
        &mut cdp,
        &b,
        &js(
            r#"(async () => (await (await fetch('/api/rooms/__ROOM__/state')).json()).acked)()"#,
            &[("__ROOM__", &room)],
        ),
    );
    if acked {
        panic!("错位分片失败后不应 ack");
    }
    ok("协议 v2 错位分片被拒绝且不 ack（旧无 AAD 实现位置盲：blindOk 已证）");
}

// =====================================================================================
// 场景 4/19：邀请 TOFU —— 发送方公钥变化 → 卡片警示 + 接受前确认（取消不接收）
// =====================================================================================
#[test]
fn t04_offer_tofu_warning() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let b = cdp.new_page();
    nav(&mut cdp, &b, &format!("{s}/"));
    cdp.wait_for(&b, "!document.querySelector('#view-landing').hidden", 20000, "回到首页");
    cdp.eval(
        &b,
        r#"(async () => {
  const room = 'Ab3xYz9kLm'
  const kp = X25519.genKey()
  const key = X25519.sessionKey(X25519.dh(identity.sk, kp.pk), kp.pk, identity.pk, room)
  const hint = await sealWith(key, enc.encode(JSON.stringify({ kind: 'text', size: 3 })))
  const known = knownPubs.load()
  known['192.168.137.9'] = toB64(X25519.genKey().pk) // 记录不同公钥 → 触发变化
  knownPubs.save(known)
  incomingOffers.set('tofu01', { id: 'tofu01', room, pub: toB64(kp.pk), hint: toB64(hint), from: { ip: '192.168.137.9', name: 'TOFU 发送方' } })
  renderIncoming()
})()"#,
    );
    cdp.wait_for(
        &b,
        r#"[...document.querySelectorAll('.o-fp-warn')].some((x) => !x.hidden && x.textContent.includes('公钥已变化'))"#,
        10000,
        "邀请卡片 TOFU 警示",
    );
    cdp.wait_for(&b, "!document.querySelector('.o-accept').disabled", 20000, "预览解密完成");
    cdp.eval(&b, "document.querySelector('.o-accept').click()");
    cdp.wait_for(&b, "!document.querySelector('#modal-mask').hidden", 20000, "邀请 TOFU 确认弹窗");
    let title = text(&mut cdp, &b, "#modal-title");
    if !title.contains("公钥已变化") {
        panic!("邀请确认弹窗应提示公钥变化,实际: {title}");
    }
    cdp.eval(&b, "document.querySelector('#modal-cancel').click()");
    cdp.wait_for(&b, "document.querySelector('#modal-mask').hidden", 6000, "取消弹窗");
    let still = eval_bool(
        &mut cdp,
        &b,
        "incomingOffers.has('tofu01') && !document.querySelector('#view-landing').hidden",
    );
    if !still {
        panic!("取消后邀请应保留且不得进入接收");
    }
    cdp.eval(&b, "incomingOffers.delete('tofu01'); renderIncoming()");
    ok("邀请 TOFU：发送方公钥变化 → 卡片警示 + 接受前确认，取消不接收");
}

// =====================================================================================
// 场景 5/19：定向发送到离线设备 —— 建立失败必须有"返回首页"退路（回归：曾死锁）
// =====================================================================================
#[test]
fn t05_offline_device_has_exit() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    // 等启动心跳落定（#me-fp 在首轮 heartbeat 后才有值），减少 page-load 期
    // `heartbeat().then(refreshDevices)` 的陈旧回调把注入设备覆盖掉的窗口。
    cdp.wait_for(
        &a,
        r#"document.querySelector('#me-fp') && /^#[0-9a-f]{32}$/.test(document.querySelector('#me-fp').textContent.trim())"#,
        20000,
        "首页心跳就绪",
    );
    // 注入幽灵设备 + 选中 + 点击发送放在同一个同步 eval：startSend 在点击处理里同步
    // 捕获 selectedDevice()，此后即使陈旧 refreshDevices 落地也无法改掉本次 target。
    cdp.eval(
        &a,
        r#"(() => {
  // 桩掉心跳设备刷新:注入的幽灵设备若恰逢 5s 心跳,会被真实列表覆盖
  // (selectedDevice 落空走"离线"分支,本场景等待的报错不出现)
  refreshDevices = () => {}
  deviceCache = deviceCache.filter((d) => d.ip !== '10.99.0.5')
  deviceCache.push({ ip: '10.99.0.5', id: 'ghost', name: '幽灵设备', pub: toB64(X25519.genKey().pk) })
  selectedIp = '10.99.0.5'
  renderDevices()
  document.querySelector('#text').value = '去往幽灵设备的消息'
  document.querySelector('#send-text').click()
})()"#,
    );
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('建立密道失败')",
        25000,
        "离线设备报错",
    );
    let cancel_text = text(&mut cdp, &a, "#cancel-send");
    if cancel_text != "返回首页" {
        panic!("失败后取消按钮应为\"返回首页\",实际: {cancel_text}");
    }
    cdp.eval(&a, "document.querySelector('#cancel-send').click()");
    cdp.wait_for(&a, "!document.querySelector('#view-landing').hidden", 20000, "返回首页");
    cdp.eval(
        &a,
        "selectedIp = null; deviceCache = deviceCache.filter((d) => d.ip !== '10.99.0.5'); renderDevices()",
    );
    ok("定向到离线设备:报\"建立密道失败\" + \"返回首页\"可退(回归覆盖)");
}

// =====================================================================================
// 场景 6/19：直发 TOFU —— 目标公钥变化必须先弹确认，取消则绝不发送
// =====================================================================================
#[test]
fn t06_direct_tofu_confirm() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    // 注入"公钥已变化"的设备 + 选中 + 填文本 + 点击发送放在同一个同步 eval：startSend 在点击
    // 处理里同步捕获 selectedDevice()，此后即使陈旧的 refreshDevices 落地也改不掉本次 target。
    //（拆成几次 eval 时，页面启动那一轮还在途的 refreshDevices 可能恰好落在中间、整体替换
    // deviceCache，点击时目标已不在 → 走"设备已离线"分支而不弹确认——实测约 1/6 概率的偶发失败。）
    let warned = eval_i64(
        &mut cdp,
        &a,
        r#"(() => {
  refreshDevices = () => {} // 防后续轮询覆盖注入设备
  const kp = X25519.genKey()
  deviceCache.push({ ip: '10.99.0.6', id: 'tofu', name: 'TOFU设备', pub: toB64(kp.pk) })
  const known = knownPubs.load()
  known['10.99.0.6'] = toB64(X25519.genKey().pk) // 记录一把不同公钥 → 触发变化
  knownPubs.save(known)
  selectedIp = '10.99.0.6'
  renderDevices()
  const warned = document.querySelectorAll('.device.fp-changed').length
  document.querySelector('#text').value = 'TOFU 确认测试'
  document.querySelector('#send-text').click()
  return warned
})()"#,
    );
    if warned < 1 {
        panic!("公钥变化设备卡应有\"⚠ 公钥已变化\"警示");
    }
    cdp.wait_for(&a, "!document.querySelector('#modal-mask').hidden", 20000, "直发 TOFU 确认弹窗");
    let title = text(&mut cdp, &a, "#modal-title");
    if !title.contains("公钥已变化") {
        panic!("确认弹窗应提示公钥变化,实际: {title}");
    }
    cdp.eval(&a, "document.querySelector('#modal-cancel').click()");
    cdp.wait_for(&a, "document.querySelector('#modal-mask').hidden", 6000, "取消关闭弹窗");
    if !eval_bool(&mut cdp, &a, "!document.querySelector('#view-landing').hidden") {
        panic!("取消后应留在首页（不发送）");
    }
    cdp.eval(
        &a,
        "selectedIp = null; deviceCache = deviceCache.filter((d) => d.ip !== '10.99.0.6'); renderDevices()",
    );
    ok("直发 TOFU：公钥变化弹确认，取消后不发送");
}

// =====================================================================================
// 场景 7/19：同序号并发拉取 —— X-Resume 只读回放，双双拿到同一份（回归：曾 500+挂起）
// =====================================================================================
#[test]
fn t07_concurrent_same_index() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    let concurrent = eval_text(
        &mut cdp,
        &a,
        r#"(async () => {
  const r = await fetch('/api/rooms', { method: 'POST' })
  const { room, token } = await r.json()
  const p1 = getChunk(room, 0)   // 分片未投:两个都进长轮询等待
  const p2 = getChunk(room, 0)
  setTimeout(() => fetch('/api/rooms/' + room + '/chunk', {
    method: 'POST', headers: { 'X-Room-Token': token }, body: new Uint8Array([1, 2, 3]),
  }), 500)
  const [a, b] = await Promise.all([p1, p2])
  const same = a.length === b.length && a.every((x, i) => x === b[i])
  return same ? 'same' : 'diff(' + a.length + '/' + b.length + ')'
})()"#,
    );
    if concurrent != "same" {
        panic!("只读回放应返回同一份: {concurrent}");
    }
    ok("同序号并发拉取:X-Resume 只读回放返回同一份数据(回归覆盖)");
}

// =====================================================================================
// 场景 8/19：文件传输全链路 —— 真实 Worker 加密 + 接收方保存完成
// =====================================================================================
#[test]
fn t08_file_roundtrip_worker_pool() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let b = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    let dir = common::unique_dir("e2e-file");
    let file_name = format!("e2e-{}.bin", now_nanos());
    let file_path = dir.join(&file_name);
    fs::write(&file_path, random_bytes(5 * 1024 * 1024)).expect("写测试文件失败");

    cdp.eval(&a, "document.querySelector('#text').value = ''");
    cdp.set_files(&a, "#file", &[file_path.clone()]);
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "文件发送链接",
    );
    let file_link = text(&mut cdp, &a, "#link");
    nav(&mut cdp, &b, &file_link);
    let name_js = js(
        "document.querySelector('#fc-name').textContent === __NAME__",
        &[("__NAME__", &jstr(&file_name))],
    );
    cdp.wait_for(&b, &name_js, 45000, "接收文件卡");
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已保存')",
        90000,
        "文件接收完成",
    );
    // 结构断言：加密确实走了 Worker 池而非静默回退主线程（回退路径数据同样正确，须单独验证）
    let workers = eval_i64(
        &mut cdp,
        &a,
        "performance.getEntriesByType('resource').filter((e) => e.name.includes('crypto-worker.js')).length",
    );
    if workers < 2 {
        panic!("加密未走 Worker 池(实例数 {workers}),疑似静默回退主线程");
    }
    ok(&format!(
        "文件传输全链路:Worker 池加密(×{workers}) → 5MiB 分片 → 接收方保存完成"
    ));
    let _ = fs::remove_file(&file_path);
}

// =====================================================================================
// 场景 9/19：纯 JS AES 降级路径（安全上下文发送 ↔ 非安全上下文接收，逐字一致）
// =====================================================================================
#[test]
fn t09_pure_js_aes_downgrade() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let c = cdp.new_page();
    nav(&mut cdp, &c, &format!("http://cipherlane-insecure.test:{}/", srv.port));
    let ctx = cdp.eval(
        &c,
        "({ subtle: typeof crypto !== 'undefined' && !!crypto.subtle, aesgcm: typeof AESGCM })",
    );
    if ctx["subtle"].as_bool() != Some(false) || ctx["aesgcm"].as_str() != Some("object") {
        panic!("预期非安全上下文(无 subtle、有纯 JS AESGCM),实际: {ctx}");
    }
    nav(&mut cdp, &a, &format!("{s}/"));
    let secret2 = format!("纯 JS AES 降级路径互操作 🐢 {}", hex(&random_bytes(6)));
    cdp.eval(
        &a,
        &format!("document.querySelector('#text').value = {}", jstr(&secret2)),
    );
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "降级路径链接",
    );
    let link = text(&mut cdp, &a, "#link");
    // 强制用假域名 origin 接收：非 localhost 明文 http → 无 crypto.subtle，走纯 JS AES-GCM
    let frag = &link[link.find('#').expect("link 无 fragment")..];
    let link2 = format!("http://cipherlane-insecure.test:{}/{}", srv.port, frag);
    nav(&mut cdp, &c, &link2);
    cdp.wait_for(&c, "!document.querySelector('#recv-text').hidden", 45000, "降级路径接收");
    let got2 = text(&mut cdp, &c, "#recv-text");
    if got2 != secret2 {
        panic!("降级路径文本不一致:\n  期望 {secret2:?}\n  实际 {got2:?}");
    }
    cdp.wait_for(
        &c,
        "document.querySelector('#recv-text-status').textContent.includes('已解密接收')",
        20000,
        "降级路径完成",
    );
    ok("纯 JS AES 降级路径:安全上下文发送 ↔ 非安全上下文接收逐字一致(跨实现互通)");
}

// =====================================================================================
// 场景 10/19：多文件批量 —— 多选 → 链接 → 批量接收（内存模式逐个下载）
// =====================================================================================
#[test]
fn t10_batch_receive() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let b = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    let dir = common::unique_dir("e2e-batch");
    let bf1 = dir.join("batch-a.bin");
    let bf2 = dir.join("batch-b.txt");
    fs::write(&bf1, random_bytes(700000)).expect("写 batch-a 失败"); // 不足一片
    fs::write(&bf2, random_bytes(1000)).expect("写 batch-b 失败");
    cdp.set_files(&a, "#file", &[bf1.clone(), bf2.clone()]); // 多选
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "批量链接",
    );
    let batch_link = text(&mut cdp, &a, "#link");
    nav(&mut cdp, &b, &batch_link);
    cdp.wait_for(
        &b,
        "document.querySelector('#fc-name').textContent === '2 个文件'",
        45000,
        "批量文件卡",
    );
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已接收 2 个文件')",
        45000,
        "批量完成",
    );
    let _ = fs::remove_file(&bf1);
    let _ = fs::remove_file(&bf2);
    ok("多文件批量:双文件选择 → 链接 → 接收完成(内存模式)");
}

// =====================================================================================
// 场景 11/19：断点续传（内存模式）—— 中途重导航 → IDB 记录 → 从断点续传完成
// =====================================================================================
#[test]
fn t11_resume_memory_mode() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let b = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    let dir = common::unique_dir("e2e-resume");
    let rf = dir.join("resume-16m.bin");
    fs::write(&rf, random_bytes(24 * 1024 * 1024)).expect("写续传文件失败");
    cdp.set_files(&a, "#file", &[rf.clone()]);
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "续传链接",
    );
    let rlink = text(&mut cdp, &a, "#link");
    let room = rlink
        .split('#')
        .nth(1)
        .and_then(|x| x.split('.').next())
        .expect("链接缺少 room")
        .to_string();
    nav(&mut cdp, &b, &rlink);
    // 显式轮询（waitFor 对 async 表达式恒真，不适用）
    let mut d = 0i64;
    for _ in 0..300 {
        if d >= 2 {
            break;
        }
        d = eval_i64(
            &mut cdp,
            &b,
            &js(
                r#"(async () => (await resumeDB.get(__ROOM__))?.done || 0)()"#,
                &[("__ROOM__", &jstr(&room))],
            ),
        );
        if d < 2 {
            sleep_ms(150);
        }
    }
    if d < 2 {
        panic!("IDB 进度未达 2 片(实际 {d})");
    }
    // "刷新/崩溃"：关闭接收页再重开同源文档。close 前尽力冻结页面（CDP 失败忽略），
    // 消除"关闭生效前接收方继续推进到完成、IDB 断点记录被删除"的竞态。
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cdp.send(Some(&b.sid), "Page.setWebLifecycleState", json!({ "state": "frozen" }));
    }));
    cdp.close_page(&b);
    let b2 = cdp.new_page();
    nav(&mut cdp, &b2, &rlink);
    cdp.wait_for(
        &b2,
        "document.querySelector('#start-recv').textContent.includes('继续接收')",
        25000,
        "续传按钮",
    );
    let done_at_kill = eval_i64(
        &mut cdp,
        &b2,
        &js(
            r#"(async () => (await resumeDB.get(__ROOM__))?.done || 0)()"#,
            &[("__ROOM__", &jstr(&room))],
        ),
    );
    cdp.eval(&b2, "document.querySelector('#start-recv').click()");
    cdp.wait_for(
        &b2,
        "document.querySelector('#recv-file-status').textContent.includes('已保存')",
        90000,
        "续传完成",
    );
    // 重进后的新文档不应重拉已持久化的分片；i=0 是元信息重读（设计内），排除后首片数据应从断点之后开始
    let min_i = eval_f64(
        &mut cdp,
        &b2,
        r#"Math.min(...performance.getEntriesByType('resource').map((e) => /chunk\?i=(\d+)/.exec(e.name)).filter(Boolean).map((m) => +m[1]).filter((i) => i > 0))"#,
    );
    if !(min_i > done_at_kill as f64) {
        panic!("续传应从第 {} 片开始,实际首拉 i={min_i}", done_at_kill + 1);
    }
    let _ = fs::remove_file(&rf);
    ok(&format!("断点续传:中途重导航 → IDB 记录 → 从第 {min_i} 片续传完成"));
}

// =====================================================================================
// 场景 12/19：身份重置 —— 模态取消无副作用 / 确认后指纹·密钥更换·服务器公钥同步
// =====================================================================================
#[test]
fn t12_identity_reset() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    let sibling = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    nav(&mut cdp, &sibling, &format!("{s}/"));
    // 停掉兄弟页：它与 sidA 同 IP（共享同一设备条目），其心跳会在公钥同步断言窗口内
    // 把 sidA 的新公钥覆盖回旧值；导航到 about:blank 让页面 JS 与心跳确定性停止。
    nav(&mut cdp, &sibling, "about:blank");

    cdp.wait_for(
        &a,
        r#"/^#[0-9a-f]{32}$/.test(document.querySelector('#me-fp').textContent.trim())"#,
        20000,
        "重置前指纹",
    );
    let fp1 = eval_text(&mut cdp, &a, "document.querySelector('#me-fp').textContent.trim()");
    let sk1 = cdp.eval(&a, "localStorage.getItem('cipherlane-sk')");

    // 取消路径：模态出现 → 取消 → 指纹/密钥不变；破坏性操作默认焦点在取消
    cdp.eval(&a, "document.querySelector('#me-reset').click()");
    cdp.wait_for(&a, "!document.querySelector('#modal-mask').hidden", 6000, "模态出现");
    let focused = eval_text(&mut cdp, &a, "document.activeElement.id");
    if focused != "modal-cancel" {
        panic!("破坏性操作默认焦点应在取消,实际: {focused}");
    }
    cdp.eval(&a, "document.querySelector('#modal-cancel').click()");
    cdp.wait_for(&a, "document.querySelector('#modal-mask').hidden", 6000, "模态关闭");
    assert_hidden_ok(&mut cdp, &a, "取消后");
    if eval_text(&mut cdp, &a, "document.querySelector('#me-fp').textContent.trim()") != fp1 {
        panic!("取消不应改变指纹");
    }

    // 确认路径：重置 → reload → 指纹/密钥更换，服务器公钥同步
    cdp.eval(&a, "document.querySelector('#me-reset').click()");
    cdp.wait_for(&a, "!document.querySelector('#modal-mask').hidden", 6000, "模态再次出现");
    cdp.eval(&a, "document.querySelector('#modal-ok').click()");
    let reload_expr = js(
        r#"document.readyState === 'complete' && document.querySelector('#me-fp') && /^#[0-9a-f]{32}$/.test(document.querySelector('#me-fp').textContent.trim()) && document.querySelector('#me-fp').textContent.trim() !== __FP1__"#,
        &[("__FP1__", &jstr(&fp1))],
    );
    cdp.wait_for(&a, &reload_expr, 25000, "reload 后新指纹");
    let sk2 = cdp.eval(&a, "localStorage.getItem('cipherlane-sk')");
    if sk2 == sk1 {
        panic!("密钥未更换");
    }
    let pub_page = eval_text(&mut cdp, &a, "toB64(identity.pk)");
    let mut synced = false;
    for _ in 0..60 {
        let pub_srv = eval_text(
            &mut cdp,
            &a,
            r#"(async () => (await (await fetch('/api/devices')).json()).devices.find((d) => d.ip === '127.0.0.1')?.pub || '')()"#,
        );
        if pub_srv == pub_page {
            synced = true;
            break;
        }
        sleep_ms(250);
    }
    if !synced {
        panic!("服务器公钥未同步为新身份");
    }
    ok("身份重置:模态取消无副作用 / 确认后指纹·密钥更换·服务器公钥同步");
}

// =====================================================================================
// 场景 13/14/15（3 条 ok）：FSA 流式保存 + 续传断点一致性
//   a) userActivation.isActive 是布尔属性，旧 isActive() 必抛 TypeError → FSA 分支死代码
//   b) fs 模式 done 不落盘 → 刷新后按陈旧断点重拉已释放分片 → 410
// 用 OPFS 真实句柄冒充文件选择器结果，让 createWritable/绝对定位写/IDB 句柄持久化真跑。
// =====================================================================================
#[test]
fn t13_fsa_streaming_and_resume() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    let setup = cdp.eval(
        &a,
        r#"(async () => {
  const size = 12 * CHUNK - 12345
  const plain = new Uint8Array(size)
  // getRandomValues 单次上限 64KiB(QuotaExceededError),按 64KiB 循环填满
  for (let off = 0; off < size; off += 65536) crypto.getRandomValues(plain.subarray(off, Math.min(off + 65536, size)))
  const created = await (await fetch('/api/rooms', { method: 'POST' })).json()
  const room = created.room, token = created.token
  const key = crypto.getRandomValues(new Uint8Array(32))
  const meta = { v: 1, type: 'file', name: 'fsa-resume-e2e.bin', mime: 'application/octet-stream', size, count: 13 }
  const seal = async (pt) => {
    const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt'])
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, pt))
    const out = new Uint8Array(12 + ct.length)
    out.set(iv); out.set(ct, 12)
    return out
  }
  const chunks = []
  for (let off = 0; off < size; off += CHUNK) chunks.push(plain.subarray(off, Math.min(off + CHUNK, size)))
  // seq = 分片全局序号（X-Chunk-Seq 幂等序号；meta=0，数据从 1 连续）
  const post = async (seq, bytes) => {
    for (;;) {
      const r = await fetch('/api/rooms/' + room + '/chunk', {
        method: 'POST',
        headers: { 'X-Room-Token': token, 'X-Chunk-Seq': String(seq) },
        body: bytes,
      })
      if (r.status === 429) { await new Promise((res) => setTimeout(res, 100)); continue }
      if (!r.ok) throw new Error('post chunk ' + r.status)
      return
    }
  }
  await post(0, await seal(enc.encode(JSON.stringify(meta))))
  for (let i = 0; i < 9; i++) await post(i + 1, await seal(chunks[i])) // 只投前 9 片:接收方会在第 8 片写出持久化检查点后停住
  const dig = [...new Uint8Array(await crypto.subtle.digest('SHA-256', plain))]
    .map((b) => b.toString(16).padStart(2, '0')).join('')
  window.__fsa = { room, token, rest: chunks.slice(9), nextSeq: 10, post, seal }
  return { link: publicOrigin() + '/#' + room + '.' + toB64(key), room, size, dig }
})()"#,
    );
    let setup_room = setup["room"].as_str().expect("room").to_string();
    let setup_size = setup["size"].as_i64().expect("size");
    let setup_dig = setup["dig"].as_str().expect("dig").to_string();
    let setup_link = setup["link"].as_str().expect("link").to_string();
    let frag = setup_link[setup_link.find('#').expect("link 无 fragment")..].to_string();

    // 每个新文档都注入桩：用 OPFS 里真实 FileSystemFileHandle 冒充选择器结果
    //（可结构化克隆，会被存进 IDB 供刷新后续传）。
    let picker_stub = r#"
(() => {
  const stub = async (opts) => {
    window.__pickerCalls = (window.__pickerCalls || 0) + 1
    window.__pickerName = opts && opts.suggestedName
    const root = await navigator.storage.getDirectory()
    return await root.getFileHandle('fsa-picked.bin', { create: true })
  }
  try { Object.defineProperty(window, 'showSaveFilePicker', { configurable: true, value: stub }) }
  catch { try { window.showSaveFilePicker = stub } catch {} }
})()
"#;
    let d = cdp.new_page();
    cdp.send(
        Some(&d.sid),
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": picker_stub }),
    );
    nav(&mut cdp, &d, &format!("{s}/"));

    // ① 直接回归：属性类型 / 旧写法必抛错 / helper 在手势下为 true
    let act = cdp.eval_gesture(
        &d,
        r#"(() => {
  let oldThrew = false
  try { navigator.userActivation.isActive() } catch { oldThrew = true }
  return { type: typeof navigator.userActivation.isActive, oldThrew, helper: hasUserGesture() }
})()"#,
    );
    if act["type"].as_str() != Some("boolean") {
        panic!("userActivation.isActive 应为布尔属性,实际: {}", act["type"]);
    }
    if !act["oldThrew"].as_bool().unwrap_or(false) {
        panic!("旧写法 isActive() 应抛 TypeError(属性不是方法)");
    }
    if !act["helper"].as_bool().unwrap_or(false) {
        panic!("有用户手势时 hasUserGesture() 应为 true,实际: {}", act["helper"]);
    }
    ok("userActivation 回归:isActive 是布尔属性 → 旧 isActive() 必抛错,hasUserGesture() 手势下为 true");

    // ② 手势内进入接收 → FSA 流式分支必须真的启用（旧代码此处恒走内存模式）
    cdp.eval_gesture(
        &d,
        &format!("(location.hash = {}, 'ok')", jstr(&frag)),
    );
    cdp.wait_for(
        &d,
        "document.querySelector('#fc-name').textContent === 'fsa-resume-e2e.bin'",
        30000,
        "FSA 接收文件卡",
    );
    cdp.wait_for(&d, "window.__pickerCalls >= 1", 20000, "showSaveFilePicker 被调用(FSA 分支启用)");
    cdp.wait_for(&d, "!document.querySelector('#fc-bar-wrap').hidden", 30000, "接收进度条出现");

    let idb_js = js(
        r#"(async () => { const r = await resumeDB.get(__ROOM__); return r ? { mode: r.mode, done: r.done } : null })()"#,
        &[("__ROOM__", &jstr(&setup_room))],
    );
    let mut rec_d = Value::Null;
    let mut rec_done = -1i64;
    let mut rec_mode = String::new();
    for _ in 0..300 {
        rec_d = cdp.eval(&d, &idb_js);
        rec_done = rec_d["done"].as_i64().unwrap_or(-1);
        rec_mode = rec_d["mode"].as_str().unwrap_or("").to_string();
        if rec_done >= 8 {
            break;
        }
        sleep_ms(100);
    }
    if rec_d.is_null() {
        panic!("IDB 无续传记录");
    }
    if rec_mode != "fs" {
        panic!("应走 FSA 流式保存(mode=fs),实际 {rec_mode}(isActive 仍被误判为无手势?)");
    }
    if rec_done < 8 {
        panic!("fs 断点记录未随检查点落盘推进(done={rec_done}),刷新后必回退重拉");
    }
    let mut through = 0i64;
    for _ in 0..200 {
        through = eval_i64(
            &mut cdp,
            &d,
            &js(
                r#"(async () => (await (await fetch('/api/rooms/__ROOM__/state')).json()).through)()"#,
                &[("__ROOM__", &setup_room)],
            ),
        );
        if through >= rec_done + 1 {
            break;
        }
        sleep_ms(50);
    }
    if through > rec_done + 1 {
        panic!("server.through({through}) 越过已持久化断点 done={rec_done}");
    }
    ok(&format!(
        "FSA 断点记录:mode=fs、done={rec_done} 已落盘,server.through={through} ≤ done+1"
    ));

    // ③ 刷新：关掉页面重开同源文档（等价 F5，保留 hash）。旧实现 rec.done=0 →
    //    重进后从第 1 片重拉 → server 410 → "续传按钮"都不会出现。
    cdp.close_page(&d);
    let d2 = cdp.new_page();
    cdp.send(
        Some(&d2.sid),
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": picker_stub }),
    );
    let resume_url = format!("{s}/?resume={}{}", now_nanos(), frag);
    nav(&mut cdp, &d2, &resume_url);
    cdp.wait_for(
        &d2,
        "document.querySelector('#start-recv').textContent.includes('继续接收')",
        25000,
        "续传按钮出现",
    );
    let rec_after = cdp.eval(&d2, &idb_js);
    let after_mode = rec_after["mode"].as_str().unwrap_or("");
    let after_done = rec_after["done"].as_i64().unwrap_or(-1);
    if after_mode != "fs" || after_done < 8 {
        panic!("刷新后 FSA 断点记录丢失: {rec_after}");
    }
    // 发送方补齐剩余分片并置 done，再点"继续接收并保存"
    cdp.eval(
        &a,
        r#"(async () => {
  for (const chunk of window.__fsa.rest) await window.__fsa.post(window.__fsa.nextSeq++, await window.__fsa.seal(chunk))
  await fetch('/api/rooms/' + window.__fsa.room + '/done', { method: 'POST', headers: { 'X-Room-Token': window.__fsa.token } })
})()"#,
    );
    cdp.eval_gesture(&d2, "document.querySelector('#start-recv').click()");
    cdp.wait_for(
        &d2,
        "document.querySelector('#recv-file-status').textContent.includes('已保存')",
        90000,
        "FSA 续传完成",
    );
    let out = cdp.eval(
        &d2,
        r#"(async () => {
  const root = await navigator.storage.getDirectory()
  const f = await (await root.getFileHandle('fsa-picked.bin')).getFile()
  const b = new Uint8Array(await f.arrayBuffer())
  const d = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))]
    .map((x) => x.toString(16).padStart(2, '0')).join('')
  return { size: b.length, dig: d }
})()"#,
    );
    let out_size = out["size"].as_i64().unwrap_or(-1);
    let out_dig = out["dig"].as_str().unwrap_or("");
    if out_size != setup_size || out_dig != setup_dig {
        panic!(
            "FSA 续传后文件内容不完整: size={out_size}/{setup_size} digest一致={}",
            out_dig == setup_dig
        );
    }
    let rec_gone = cdp.eval(
        &d2,
        &js(
            r#"(async () => (await resumeDB.get(__ROOM__)) || null)()"#,
            &[("__ROOM__", &jstr(&setup_room))],
        ),
    );
    if !rec_gone.is_null() {
        panic!("完成后 IDB 断点记录未清理");
    }
    ok(&format!(
        "FSA 刷新续传:保留 {rec_done} 片断点 → 续传后 SHA-256 与原文一致、断点记录已清理"
    ));
    cdp.close_page(&d2);
}

// =====================================================================================
// 场景 16/17/18（3 条 ok）：设备列表差量渲染 / 邀请对账 / X-Chunk-Seq 幂等序号
// =====================================================================================
#[test]
fn t14_diff_render_reconcile_seq_header() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    // 16) 差量渲染：同一设备列表连续 renderDevices 两次，DOM 节点引用必须不变
    let diff = cdp.eval(
        &a,
        r#"(() => {
  window.__origRefresh = refreshDevices
  window.__origDeviceCache = deviceCache
  refreshDevices = () => {} // 隔离 5s 心跳的真实设备刷新
  deviceCache = [
    { ip: '10.88.0.1', id: 'diff1', name: '差量设备甲', pub: toB64(X25519.genKey().pk) },
    { ip: '10.88.0.2', id: 'diff2', name: '差量设备乙', pub: toB64(X25519.genKey().pk) },
  ]
  selectedIp = null
  deviceFilter = ''
  renderDevices()
  const before = [...document.querySelectorAll('#devices .device')]
  const countText = document.querySelector('#devices-count').textContent
  renderDevices()
  const after = [...document.querySelectorAll('#devices .device')]
  const sameNodes = before.length === 2 && after.length === 2 && before.every((el, i) => el === after[i])
  selectedIp = '10.88.0.2'
  renderDevices()
  const sel = document.querySelector('#devices .device.selected')
  const selectedOk = !!sel && sel.querySelector('.d-name').textContent === '差量设备乙'
  deviceCache = window.__origDeviceCache || []
  selectedIp = null
  deviceFilter = ''
  renderDevices()
  refreshDevices = window.__origRefresh
  delete window.__origRefresh
  delete window.__origDeviceCache
  return { sameNodes, countText, selectedOk }
})()"#,
    );
    if !diff["sameNodes"].as_bool().unwrap_or(false) {
        panic!("连续两次 renderDevices 的 DOM 节点引用应保持不变(差量渲染未生效)");
    }
    if !diff["selectedOk"].as_bool().unwrap_or(false) {
        panic!("selectedIp 变化后差量渲染未重建成选中卡片");
    }
    let count_text = diff["countText"].as_str().unwrap_or("");
    if !count_text.contains("2 台在线") {
        panic!("设备计数未更新: {count_text}");
    }
    ok("设备列表差量渲染:签名相同不重建(节点引用不变),选中/计数变化正确重建");

    // 17) 邀请对账：以服务端列表为准删除已消失条目；清空后停止标题闪烁
    let rec = cdp.eval(
        &a,
        r#"(async () => {
  const baseTitle = document.title
  const mk = (id, name, ip) => ({ id, room: 'Ab3xYz9kLm', pub: toB64(X25519.genKey().pk), hint: '', from: { ip, name } })
  const keep = mk('recKeep01', '对账保留', '10.88.1.1')
  const gone = mk('recGone02', '对账删除', '10.88.1.2')
  incomingOffers.clear()
  incomingOffers.set(keep.id, keep)
  incomingOffers.set(gone.id, gone)
  notifyNewOffer('📮 对账测试', 'x') // 先启动标题闪烁(真实场景:新邀请到达)
  const changedKeep = reconcileOffers([keep])   // 服务端只剩 keep → 删除 gone
  const keptOk = incomingOffers.size === 1 && incomingOffers.has(keep.id)
  const changedNoop = reconcileOffers([keep])   // 原有条目不变 → 无变化
  const changedEmpty = reconcileOffers([])      // 服务端已无邀请 → 全清
  const emptyOk = incomingOffers.size === 0
  await new Promise((r) => setTimeout(r, 1100)) // 闪烁若未停,标题会在此窗口内变化
  const stopped = document.title === baseTitle
  renderIncoming()
  return { changedKeep, keptOk, changedNoop, changedEmpty, emptyOk, stopped }
})()"#,
    );
    if !rec["changedKeep"].as_bool().unwrap_or(false) || !rec["keptOk"].as_bool().unwrap_or(false) {
        panic!("reconcileOffers 保留语义错误: {rec}");
    }
    if rec["changedNoop"].as_bool().unwrap_or(false) {
        panic!("reconcileOffers 无变化时应返回 false");
    }
    if !rec["changedEmpty"].as_bool().unwrap_or(false) || !rec["emptyOk"].as_bool().unwrap_or(false) {
        panic!("reconcileOffers([]) 应清空全部并返回 true");
    }
    if !rec["stopped"].as_bool().unwrap_or(false) {
        panic!("邀请清空后标题闪烁未停止: {rec}");
    }
    ok("邀请对账:保留未过期、删除已消失(返回 changed),清空后标题恢复");

    // 18) X-Chunk-Seq：meta=0、文本=1，是超时/429 幂等重投的前提
    let seq_text = format!("X-Chunk-Seq 回归 {}", now_nanos());
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(
        &a,
        r#"/^#[0-9a-f]{8,64}$/.test(document.querySelector('#me-fp').textContent.trim())"#,
        20000,
        "首页就绪",
    );
    cdp.eval(
        &a,
        r#"(() => {
  window.__chunkSeqs = []
  window.__origFetchReal = window.fetch
  window.fetch = function (input, init) {
    try {
      const url = String(input)
      if (init && init.method === 'POST' && url.includes('/api/rooms/') && url.includes('/chunk')) {
        const h = init.headers || {}
        window.__chunkSeqs.push(h['X-Chunk-Seq'] === undefined ? null : String(h['X-Chunk-Seq']))
      }
    } catch {}
    return window.__origFetchReal.call(window, input, init)
  }
  return 'hooked'
})()"#,
    );
    cdp.eval(
        &a,
        &format!("document.querySelector('#text').value = {}", jstr(&seq_text)),
    );
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        25000,
        "序号测试链接",
    );
    let seq_link = text(&mut cdp, &a, "#link");
    let e = cdp.new_page();
    nav(&mut cdp, &e, &seq_link);
    cdp.wait_for(&e, "!document.querySelector('#recv-text').hidden", 45000, "序号测试接收完成");
    let seqs_raw = cdp.eval(
        &a,
        r#"(() => {
  const s = window.__chunkSeqs.slice()
  window.fetch = window.__origFetchReal
  delete window.__origFetchReal
  return s
})()"#,
    );
    let mut uniq: Vec<String> = Vec::new();
    for v in seqs_raw.as_array().cloned().unwrap_or_default() {
        let t = match v {
            Value::String(s) => s,
            Value::Null => "null".to_string(),
            other => other.to_string(),
        };
        if !uniq.contains(&t) {
            uniq.push(t);
        }
    }
    if uniq.len() != 2 || uniq[0] != "0" || uniq[1] != "1" {
        panic!("X-Chunk-Seq 应为 [0,1],实际 {seqs_raw}");
    }
    let seq_got = text(&mut cdp, &e, "#recv-text");
    if seq_got != seq_text {
        panic!("序号测试文本不一致");
    }
    cdp.close_page(&e);
    ok("X-Chunk-Seq:meta=0 / 文本=1 两片请求头序号正确且收端逐字一致");
}

// =====================================================================================
// 场景 19/19：服务器中途下线 —— 建立失败可退（不卡死在无按钮视图）
// =====================================================================================
#[test]
fn t15_server_downtime_has_exit() {
    let _g = common::serial();
    let Some((mut srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/")); // 趁服务器还在先回到首页（之后不再导航，页面操作走内存态）
    srv.stop();
    sleep_ms(300);
    cdp.eval(&a, "document.querySelector('#text').value = '发往已死服务器的消息'");
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('建立密道失败')",
        25000,
        "服务器下线报错",
    );
    cdp.eval(&a, "document.querySelector('#cancel-send').click()");
    cdp.wait_for(&a, "!document.querySelector('#view-landing').hidden", 20000, "返回首页");
    ok("服务器中途下线:报\"建立密道失败\"且可返回(不卡死在无按钮视图)");
}

// =====================================================================================
// 场景 16：TOFU 重信闭环（回归：公钥变化警示曾无消除路径——确认后不回写新公钥，
// 红条永久化且每次直发/接受都重复弹确认）。覆盖两条显式确认路径：
//   a) 直发：公钥变化 → 确认"我已核对" → 新公钥回写 → 红条消除 → 再次直发不再弹
//   b) 邀请：真实服务端邀请（to 自己）→ 警示 → 确认接受 → 接受成功后回写新公钥
// =====================================================================================
#[test]
fn t16_tofu_retrust_closes_the_loop() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(
        &a,
        r#"document.querySelector('#me-fp') && /^#[0-9a-f]{32}$/.test(document.querySelector('#me-fp').textContent.trim())"#,
        20000,
        "首页心跳就绪",
    );
    // 幽灵设备不可达会让直发走失败分支（t05 语义），先打桩防 alert 阻塞主线程
    cdp.eval(&a, "window.alert = () => {}");

    cdp.wait_for(&a, "!devicesInFlight", 5000, "初始设备刷新完成");
    // ---- a) 直发确认后重信 ----
    cdp.eval(
        &a,
        r#"(() => {
  refreshDevices = () => {} // 防轮询覆盖注入设备
  const kp = X25519.genKey()
  window.__tofuPub = toB64(kp.pk)
  deviceCache.push({ ip: '10.99.0.16', id: 'tofu16', name: '重信设备', pub: window.__tofuPub })
  const known = knownPubs.load()
  known['10.99.0.16'] = toB64(X25519.genKey().pk) // 记录一把不同公钥 → 触发警示
  knownPubs.save(known)
  selectedIp = '10.99.0.16'
  renderDevices()
})()"#,
    );
    cdp.wait_for(&a, "document.querySelectorAll('.device.fp-changed').length === 1", 6000, "红条出现");
    cdp.eval(&a, "document.querySelector('#text').value = '重信闭环'");
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    cdp.wait_for(&a, "!document.querySelector('#modal-mask').hidden", 6000, "直发确认弹窗");
    let title = text(&mut cdp, &a, "#modal-title");
    if !title.contains("公钥已变化") {
        panic!("直发确认弹窗应提示公钥变化,实际: {title}");
    }
    cdp.eval(&a, "document.querySelector('#modal-ok').click()");
    cdp.wait_for(&a, "document.querySelector('#modal-mask').hidden", 6000, "确认后弹窗关闭");
    // 确认后新公钥应回写为基准；红条随之消除
    let remembered = eval_text(
        &mut cdp,
        &a,
        "(() => { renderDevices(); return knownPubs.load()['10.99.0.16'] === window.__tofuPub && document.querySelectorAll('.device.fp-changed').length === 0 })()",
    );
    if remembered != "true" {
        panic!("直发确认后应以新公钥重信并消除红条");
    }
    // 收尾第一轮（幽灵设备不可达 → 发送视图报错，返回首页）
    cdp.eval(&a, "document.querySelector('#cancel-send').click()");
    cdp.wait_for(&a, "!document.querySelector('#view-landing').hidden", 20000, "回到首页");
    // 再次直发：公钥已匹配 → 不得再弹确认，直接进入发送流程
    cdp.eval(&a, "document.querySelector('#text').value = '第二次不再确认'");
    cdp.eval(&a, "document.querySelector('#send-text').click()");
    sleep_ms(700);
    if !eval_bool(&mut cdp, &a, "document.querySelector('#modal-mask').hidden && document.querySelector('#view-landing').hidden") {
        panic!("重信后再次直发不应弹确认，应直接进入发送流程");
    }
    cdp.eval(&a, "document.querySelector('#cancel-send').click()");
    cdp.wait_for(&a, "!document.querySelector('#view-landing').hidden", 20000, "回到首页(二)");
    cdp.eval(&a, "selectedIp = null; deviceCache = deviceCache.filter((d) => d.ip !== '10.99.0.16'); renderDevices()");

    // ---- b) 真实服务端邀请：确认接受后重信 ----
    // 在服务器上建真实房间并给"自己"(127.0.0.1)投递邀请：accept API 会真正成功，
    // 从而覆盖"接受成功后才回写"的分支（t04 式 fake 邀请 accept 必失败，测不到这里）
    cdp.eval(
        &a,
        r#"(async () => {
  const r = await (await fetch('/api/rooms', { method: 'POST' })).json()
  window.__offerRoom = r.room
  window.__offerToken = r.token
  const kp = X25519.genKey()
  window.__offerPub = toB64(kp.pk)
  const key = X25519.sessionKey(X25519.dh(identity.sk, kp.pk), kp.pk, identity.pk, r.room)
  const hint = await sealWith(key, enc.encode(JSON.stringify({ kind: 'text', size: 3 })))
  const known = knownPubs.load()
  known['127.0.0.1'] = toB64(X25519.genKey().pk) // 自身 IP 预置不同公钥 → 邀请触发警示
  knownPubs.save(known)
  const resp = await fetch('/api/rooms/' + r.room + '/offer', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Room-Token': r.token },
    body: JSON.stringify({ to: '127.0.0.1', pub: toB64(kp.pk), hint: toB64(hint) }),
  })
  window.__offerPosted = resp.status
})()"#,
    );
    cdp.wait_for(&a, "window.__offerPosted === 200", 10000, "邀请投递成功");
    // 页面轮询拾取邀请 → 警示文案出现（from.ip=127.0.0.1 与预置记录不一致）
    cdp.wait_for(
        &a,
        r#"[...document.querySelectorAll('.o-fp-warn')].some((x) => !x.hidden && x.textContent.includes('公钥已变化'))"#,
        20000,
        "邀请卡片 TOFU 警示",
    );
    cdp.wait_for(&a, "!document.querySelector('.o-accept').disabled", 20000, "预览解密完成");
    cdp.eval(&a, "document.querySelector('.o-accept').click()");
    cdp.wait_for(&a, "!document.querySelector('#modal-mask').hidden", 6000, "邀请确认弹窗");
    cdp.eval(&a, "document.querySelector('#modal-ok').click()");
    cdp.wait_for(&a, "document.querySelector('#modal-mask').hidden", 6000, "接受后弹窗关闭");
    // 接受成功 → 新公钥回写。注意 remember 在 await api(accept) 之后才执行（模态关闭
    // 早于它），必须轮询等待而不是立刻断言，否则套件负载下会抢跑
    cdp.wait_for(
        &a,
        "knownPubs.load()['127.0.0.1'] === window.__offerPub",
        10000,
        "邀请接受成功后以新公钥重信",
    );
    // 清理：删房间让挂起的接收流程拿到 410 退出（alert 已打桩）
    cdp.eval(
        &a,
        "fetch('/api/rooms/' + window.__offerRoom, { method: 'DELETE', headers: { 'X-Room-Token': window.__offerToken } })",
    );
    ok("TOFU 重信闭环:直发/邀请确认后回写新公钥、红条消除、不再重复确认");
}

// =====================================================================================
// 场景 17（Rust 版新增）：批量接收越过背压窗口（回归：>63 片的批量曾卡死在窗口边缘）
//   页面拉分片恒带 X-Resume（只读回放、不释放）；批量接收若不报 progress，发送方投满服务端
//   64 片窗口后被永久 429，接收方又在等下一片——双方互等到房间被空闲回收。
//   70 片数据 + 1 片 meta = 71 片 > 窗口 64。接收端用 OPFS 真实目录句柄冒充目录选择器
//   （Chromium 流式落盘路径），避免内存模式逐个触发 70 次下载。
// =====================================================================================
#[test]
fn t17_batch_beyond_backpressure_window() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    // 70 个 1MiB 文件（内容为同一随机块：页面内按 SHA-256 与 Rust 侧计算值核对）
    let dir = common::unique_dir("e2e-batch70");
    let block = random_bytes(1024 * 1024);
    let mut files = Vec::new();
    for i in 0..70 {
        let p = dir.join(format!("b{i:02}.bin"));
        fs::write(&p, &block).expect("写批量测试文件");
        files.push(p);
    }
    cdp.set_files(&a, "#file", &files);
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        60000,
        "批量链接",
    );
    let link = text(&mut cdp, &a, "#link");
    let frag = link[link.find('#').expect("链接无 fragment")..].to_string();

    // 接收端：目录选择器桩 + 手势进入接收 → 走流式落盘路径
    let dir_stub = r#"
(() => {
  const stub = async () => {
    const root = await navigator.storage.getDirectory()
    return await root.getDirectoryHandle('t17-batch', { create: true })
  }
  try { Object.defineProperty(window, 'showDirectoryPicker', { configurable: true, value: stub }) }
  catch { try { window.showDirectoryPicker = stub } catch {} }
})()
"#;
    let b = cdp.new_page();
    cdp.send(
        Some(&b.sid),
        "Page.addScriptToEvaluateOnNewDocument",
        json!({ "source": dir_stub }),
    );
    nav(&mut cdp, &b, &format!("{s}/"));
    cdp.eval_gesture(&b, &format!("(location.hash = {}, 'ok')", jstr(&frag)));

    // 修复前：双方停在 63MiB（服务端 posted=64、through=0），直到超时
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已接收 70 个文件')",
        120000,
        "越过背压窗口的批量接收",
    );
    let status = text(&mut cdp, &b, "#recv-file-status");
    assert!(
        status.contains("已写入所选目录"),
        "应走目录流式落盘路径，实际: {status}"
    );
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        30000,
        "发送方凭证校验",
    );
    // 目录内 70 个文件；抽查一个的内容与原文一致
    let got = cdp.eval(
        &b,
        r#"(async () => {
  const root = await navigator.storage.getDirectory()
  const d = await root.getDirectoryHandle('t17-batch')
  let n = 0, dig = ''
  for await (const [name, h] of d.entries()) {
    if (h.kind !== 'file') continue
    n++
    if (name === 'b00.bin') {
      const buf = new Uint8Array(await (await h.getFile()).arrayBuffer())
      dig = [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map((x) => x.toString(16).padStart(2, '0')).join('')
    }
  }
  return { n, dig }
})()"#,
    );
    assert_eq!(got["n"].as_i64(), Some(70), "目录内应落盘 70 个文件: {got}");
    let want = hex(&Sha256::digest(&block));
    assert_eq!(got["dig"].as_str(), Some(want.as_str()), "落盘内容应与原文一致");
    let _ = fs::remove_dir_all(&dir);
    ok("批量接收越过背压窗口:70 片批量（71 片 > 窗口 64）流式落盘完成，内容一致，ack 凭证闭环");
}

// =====================================================================================
// 场景 18（Rust 版新增）：发送方释放房间（回归：残留房间占着 per-IP 96MiB 字节配额）
//   a) 传输完成且 ack 凭证校验通过 → 发送方删除房间（state → 404）
//   b) 没有有效凭证的 ack（可能是伪造）→ 不删房间，留给服务端 2 分钟宽限
//   c) 发送中途页面卸载（关标签页/刷新/跳走）→ beforeunload 以 keepalive 请求删除在途房间
// =====================================================================================
#[test]
fn t18_sender_releases_room() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let room_of = |link: &str| {
        link.split('#')
            .nth(1)
            .and_then(|x| x.split('.').next())
            .expect("链接缺少 room")
            .to_string()
    };
    // 起一个发送页并等到接收链接出现
    let start_send = |cdp: &mut Cdp, f: &std::path::Path| -> (Page, String) {
        let p = cdp.new_page();
        nav(cdp, &p, &format!("{s}/"));
        cdp.set_files(&p, "#file", &[f.to_path_buf()]);
        cdp.eval(&p, "document.querySelector('#file').onchange()");
        cdp.wait_for(
            &p,
            "document.querySelector('#link').textContent.startsWith('http')",
            30000,
            "接收链接",
        );
        let room = room_of(&text(cdp, &p, "#link"));
        (p, room)
    };

    let dir = common::unique_dir("e2e-release");
    let f = dir.join("release.bin");
    fs::write(&f, random_bytes(3 * 1024 * 1024)).expect("写测试文件");

    // ---- a) 完成且凭证校验通过 → 删除 ----
    let (a, room_a) = start_send(&mut cdp, &f);
    let link = text(&mut cdp, &a, "#link");
    let b = cdp.new_page();
    nav(&mut cdp, &b, &link); // 链接模式无手势 → 内存模式；下载由测试基建统一拒绝
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已保存')",
        60000,
        "接收完成",
    );
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        30000,
        "发送方凭证校验",
    );
    wait_room_gone(&mut cdp, &a, &room_a, "完成后房间应被发送方删除");
    ok("发送方释放房间:完成后删除（state → 404）");

    // ---- b) 没有有效凭证的 ack → 保留 ----
    let (d, room_d) = start_send(&mut cdp, &f);
    cdp.wait_for(
        &d,
        "document.querySelector('#send-status').textContent.includes('已全部发出')",
        60000,
        "分片投完（伪造 ack 场景）",
    );
    // 只知道房间号的第三方发一个不带凭证的 ack
    let acked = eval_i64(
        &mut cdp,
        &a,
        &js(
            r#"fetch('/api/rooms/' + __ROOM__ + '/ack', { method: 'POST' }).then((r) => r.status)"#,
            &[("__ROOM__", &jstr(&room_d))],
        ),
    );
    assert_eq!(acked, 200, "无凭证 ack 应被服务端接受（由发送方本地识别）");
    cdp.wait_for(
        &d,
        "document.querySelector('#send-status').textContent.includes('无有效凭证')",
        20000,
        "发送方识别出无凭证 ack",
    );
    sleep_ms(1500); // 给可能发出的删除请求留足时间
    let still = eval_i64(
        &mut cdp,
        &a,
        &js(
            r#"fetch('/api/rooms/' + __ROOM__ + '/state').then((r) => r.status)"#,
            &[("__ROOM__", &jstr(&room_d))],
        ),
    );
    assert_eq!(still, 200, "无有效凭证的 ack 不应删除房间（真正的接收方可能还在收）");
    // 收尾：这个房间由测试手动删除
    cdp.eval(
        &d,
        "fetch(`/api/rooms/${sendState.room}`, { method: 'DELETE', headers: { 'X-Room-Token': sendState.token } }); sendState.active = false; 'ok'",
    );
    ok("发送方释放房间:无有效凭证的 ack 不删房间（保留服务端宽限）");

    // ---- c) 页面卸载 → 删除在途房间 ----
    let (c, room_c) = start_send(&mut cdp, &f);
    // 等发送方投完全部分片：此后它只会一直"等待接收方打开链接"，直到房间被清扫
    cdp.wait_for(
        &c,
        "document.querySelector('#send-status').textContent.includes('已全部发出')",
        60000,
        "分片投完（卸载场景）",
    );
    nav(&mut cdp, &c, "about:blank"); // 真正离开页面 → beforeunload
    wait_room_gone(&mut cdp, &a, &room_c, "页面卸载后在途房间应被删除");
    let _ = fs::remove_dir_all(&dir);
    ok("发送方释放房间:页面卸载时经 beforeunload 删除在途房间");
}

// =====================================================================================
// 场景 19（Rust 版新增）：明文 http 主路径——纯 JS AES + worker 池 + 内存模式，多分片文件
//   用户在局域网里用 http://<IP> 打开页面时必然是非安全上下文：加解密走纯 JS AES，没有
//   用户手势时落盘走内存模式。这条真实主路径此前只有两个小文本场景覆盖。收发两端都放在
//   非安全上下文（假域名），20MiB 出头 = 21 片：越过流水线深度（3）与两个内存模式断点
//   检查点（第 8、16 片）。用 URL.createObjectURL 钩子截获最终下载的 Blob，在页面内用
//   纯 JS SHA-256 与 Rust 侧计算值比对；并断言完成后断点记录与分片段已清干净。
// =====================================================================================
#[test]
fn t19_plain_http_pure_js_multichunk() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let base = format!("http://cipherlane-insecure.test:{}", srv.port);

    let dir = common::unique_dir("e2e-insecure");
    let data = random_bytes(20 * 1024 * 1024 + 12345); // 21 片（末片不满）
    let f = dir.join("plain-http.bin");
    fs::write(&f, &data).expect("写测试文件");

    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{base}/"));
    let ctx = cdp.eval(&a, "({ subtle: !!crypto.subtle, aesgcm: typeof AESGCM })");
    assert_eq!(ctx["subtle"], json!(false), "发送端应在非安全上下文（走纯 JS AES）: {ctx}");
    assert_eq!(ctx["aesgcm"], json!("object"), "纯 JS AESGCM 应可用: {ctx}");
    cdp.set_files(&a, "#file", &[f.clone()]);
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(
        &a,
        "document.querySelector('#link').textContent.startsWith('http')",
        30000,
        "链接（纯 JS 加密）",
    );
    let link = text(&mut cdp, &a, "#link");
    assert!(link.starts_with(&format!("{base}/#")), "非回环 origin 下链接不应被改写: {link}");
    let room = link
        .split('#')
        .nth(1)
        .and_then(|x| x.split('.').next())
        .expect("链接缺少 room")
        .to_string();

    // 接收端：在 app.js 之前挂钩，截获内存模式最终创建的下载 Blob（下载本身由测试基建拒绝）
    let hook = r#"
(() => {
  const orig = URL.createObjectURL.bind(URL)
  window.__blobs = []
  URL.createObjectURL = (blob) => { window.__blobs.push(blob); return orig(blob) }
})()
"#;
    let b = cdp.new_page();
    cdp.send(Some(&b.sid), "Page.addScriptToEvaluateOnNewDocument", json!({ "source": hook }));
    nav(&mut cdp, &b, &link); // 无手势 → 内存模式
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已保存')",
        180000,
        "纯 JS 路径接收完成",
    );
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        60000,
        "发送方凭证校验",
    );
    let got = cdp.eval(
        &b,
        r#"(async () => {
  const bytes = new Uint8Array(await window.__blobs[window.__blobs.length - 1].arrayBuffer())
  const dig = Array.from(SHA256.hash(bytes), (x) => x.toString(16).padStart(2, '0')).join('')
  const room = location.hash.slice(1).split('.')[0]
  const keys = await new Promise((res) => {
    const rq = indexedDB.open('cipherlane-resume', 1)
    rq.onsuccess = () => {
      const db = rq.result
      const r = db.transaction('transfers').objectStore('transfers').getAllKeys()
      r.onsuccess = () => { res(r.result); db.close() }
    }
  })
  return { size: bytes.length, dig, rec: (await resumeDB.get(room)) || null, keys }
})()"#,
    );
    assert_eq!(got["size"].as_u64(), Some(data.len() as u64), "接收长度应与原文一致: {got}");
    let want = hex(&Sha256::digest(&data));
    assert_eq!(got["dig"].as_str(), Some(want.as_str()), "纯 JS 路径收到的内容应与原文逐字节一致");
    assert!(got["rec"].is_null(), "完成后断点记录应已删除: {got}");
    let leftover: Vec<String> = got["keys"]
        .as_array()
        .map(|ks| ks.iter().filter_map(|k| k.as_str().map(String::from)).filter(|k| k.starts_with(&room)).collect())
        .unwrap_or_default();
    assert!(leftover.is_empty(), "完成后该房间的断点记录与分片段应全部删除，残留: {leftover:?}");
    let _ = fs::remove_dir_all(&dir);
    ok("明文 http 主路径:纯 JS AES 收发 21 片 + 内存模式 2 个断点检查点，内容逐字节一致，断点记录清理干净");
}

/// 给 FSA 续传场景预置一个"发了一半"的房间：真实服务端房间 + 12MiB 出头（13 片）的 v2 加密
/// 分片，只投 0 号 meta 与前 9 片数据，其余留在页面变量里由测试决定何时补投。
/// 返回 { room, frag, size, dig }。
fn post_fsa_fixture(cdp: &mut Cdp, p: &Page) -> Value {
    cdp.eval(
        p,
        r#"(async () => {
  const size = 12 * CHUNK - 12345
  const plain = new Uint8Array(size)
  // getRandomValues 单次上限 64KiB(QuotaExceededError),按 64KiB 循环填满
  for (let off = 0; off < size; off += 65536) crypto.getRandomValues(plain.subarray(off, Math.min(off + 65536, size)))
  const created = await (await fetch('/api/rooms', { method: 'POST' })).json()
  const room = created.room, token = created.token
  const key = crypto.getRandomValues(new Uint8Array(32))
  const meta = { v: 2, type: 'file', name: 'fsa-resume-e2e.bin', mime: 'application/octet-stream', size, count: 13 }
  const seal = async (pt, i) => {
    const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt'])
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aad = enc.encode('cipherlane/chunk/v2|' + room + '|' + i)
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, k, pt))
    const out = new Uint8Array(12 + ct.length)
    out.set(iv); out.set(ct, 12)
    return out
  }
  const chunks = []
  for (let off = 0; off < size; off += CHUNK) chunks.push(plain.subarray(off, Math.min(off + CHUNK, size)))
  const post = async (seq, bytes) => {
    for (;;) {
      const r = await fetch('/api/rooms/' + room + '/chunk', {
        method: 'POST', headers: { 'X-Room-Token': token, 'X-Chunk-Seq': String(seq) }, body: bytes,
      })
      if (r.status === 429) { await new Promise((res) => setTimeout(res, 100)); continue }
      if (!r.ok) throw new Error('post chunk ' + r.status)
      return
    }
  }
  await post(0, await seal(enc.encode(JSON.stringify(meta)), 0))
  for (let i = 0; i < 9; i++) await post(i + 1, await seal(chunks[i], i + 1))
  const dig = [...new Uint8Array(await crypto.subtle.digest('SHA-256', plain))].map((x) => x.toString(16).padStart(2, '0')).join('')
  window.__fxAll = window.__fxAll || []
  window.__fxAll.push({ room, token, rest: chunks.slice(9), nextSeq: 10, post, seal })
  return { n: window.__fxAll.length - 1, frag: '#' + room + '.' + toB64(key), room, size, dig }
})()"#,
    )
}

/// 用 OPFS 里的真实文件句柄冒充"保存文件"选择器的结果。
/// `tag` 为空：始终给同一个文件（续传场景）；否则每次给一个名字里带 `tag` 的新文件。
fn save_file_picker_stub(tag: &str) -> String {
    let name = if tag.is_empty() { "'fsa-picked.bin'".to_string() } else { format!("'fsa-fresh-{tag}.bin'") };
    format!(
        r#"
(() => {{
  const stub = async () => {{
    const root = await navigator.storage.getDirectory()
    return await root.getFileHandle({name}, {{ create: true }})
  }}
  try {{ Object.defineProperty(window, 'showSaveFilePicker', {{ configurable: true, value: stub }}) }}
  catch {{ try {{ window.showSaveFilePicker = stub }} catch {{}} }}
}})()
"#
    )
}

/// 列出 OPFS 根目录里名字以 `prefix` 开头的文件及其字节数。
fn opfs_files(cdp: &mut Cdp, p: &Page, prefix: &str) -> Vec<(String, u64)> {
    let v = cdp.eval(
        p,
        &js(
            r#"(async () => {
  const root = await navigator.storage.getDirectory()
  const out = []
  for await (const [name, h] of root.entries()) {
    if (h.kind !== 'file' || !name.startsWith(__PREFIX__)) continue
    out.push([name, (await h.getFile()).size])
  }
  return out
})()"#,
            &[("__PREFIX__", &jstr(prefix))],
        ),
    );
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|e| (e[0].as_str().unwrap_or("").to_string(), e[1].as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default()
}

/// OPFS 根目录里某个文件的 SHA-256（页面在安全上下文，用 WebCrypto 算）。
fn opfs_sha256(cdp: &mut Cdp, p: &Page, name: &str) -> Option<String> {
    cdp.eval(
        p,
        &js(
            r#"(async () => {
  const root = await navigator.storage.getDirectory()
  const h = await root.getFileHandle(__NAME__)
  const buf = new Uint8Array(await (await h.getFile()).arrayBuffer())
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map((x) => x.toString(16).padStart(2, '0')).join('')
})()"#,
            &[("__NAME__", &jstr(name))],
        ),
    )
    .as_str()
    .map(String::from)
}

// =====================================================================================
// 场景 20（Rust 版新增）：续传没接上时必须从头收，不能在空文件里留空洞
//   FSA 续传记录存在（done=8），但原文件句柄已失效（文件被移走/删除，或授权被拒）→
//   回落到重新选一个保存位置。旧代码在这种情况下没有把断点归零：新的空文件从第 9 片的
//   位置开始写，开头 8MiB 是空洞，而总长度仍然对得上，完整性校验发现不了（静默损坏）。
//   现在断点归零、从头收：
//   a) 服务端还留着前面的分片 → 完整重收，内容与原文一致
//   b) 前面的分片已按进度释放 → 重拉第 1 片得到明确的 410 报错，用户知道要让发送方重发，
//      而不是拿到一个坏文件
// =====================================================================================
#[test]
fn t20_failed_resume_restarts_from_zero() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));

    // 跑一遍"流式接收到第 8 片检查点 → 关页 → 原句柄授权被拒 + 新空文件 → 点继续"。
    // 返回 (第二轮结束时的状态文案, 第二轮新建的文件 [(名字, 字节数)], 原文摘要, 原文长度, 新文件摘要)。
    // released：第一轮的进度上报是否送达服务端（送达 = 前 8 片已释放）。
    fn run(
        cdp: &mut Cdp,
        s: &str,
        a: &Page,
        released: bool,
    ) -> (String, Vec<(String, u64)>, String, u64, Option<String>) {
        let fx = post_fsa_fixture(cdp, a);
        let n = fx["n"].as_u64().expect("fixture n");
        let room = fx["room"].as_str().expect("room").to_string();
        let frag = fx["frag"].as_str().expect("frag").to_string();
        let dig = fx["dig"].as_str().expect("dig").to_string();
        let size = fx["size"].as_u64().expect("size");

        // 第一轮：流式接收写到第 8 片的检查点后停住（后续分片还没投）
        let d = cdp.new_page();
        cdp.send(
            Some(&d.sid),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": save_file_picker_stub("") }),
        );
        if !released {
            // 模拟进度上报在网络上丢了：服务端不知道接收方已经落盘，前 8 片不会释放
            cdp.send(
                Some(&d.sid),
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": r#"
(() => {
  const of = window.fetch.bind(window)
  window.fetch = (input, init) => {
    const url = typeof input === 'string' ? input : (input && input.url) || ''
    if (url.includes('/progress')) return Promise.resolve(new Response('{}', { status: 200 }))
    return of(input, init)
  }
})()"# }),
            );
        }
        nav(cdp, &d, &format!("{s}/"));
        cdp.eval_gesture(&d, &format!("(location.hash = {}, 'ok')", jstr(&frag)));
        let idb_js = js(
            r#"(async () => { const r = await resumeDB.get(__ROOM__); return r ? { mode: r.mode, done: r.done } : null })()"#,
            &[("__ROOM__", &jstr(&room))],
        );
        let mut rec = Value::Null;
        for _ in 0..300 {
            rec = cdp.eval(&d, &idb_js);
            if rec["done"].as_i64().unwrap_or(-1) >= 8 {
                break;
            }
            sleep_ms(100);
        }
        assert_eq!(rec["mode"].as_str(), Some("fs"), "应走 FSA 流式保存并留下断点记录: {rec}");
        assert!(rec["done"].as_i64().unwrap_or(-1) >= 8, "断点记录应推进到 8: {rec}");
        // 进度上报是发后不管的：关页之前先确认服务端进度确实是 9，消除竞态
        let through_js = js(
            r#"fetch('/api/rooms/' + __ROOM__ + '/state').then((r) => r.json()).then((x) => x.through)"#,
            &[("__ROOM__", &jstr(&room))],
        );
        if released {
            let mut through = -1;
            for _ in 0..200 {
                through = eval_i64(cdp, &d, &through_js);
                if through >= 9 {
                    break;
                }
                sleep_ms(50);
            }
            assert!(through >= 9, "进度上报应已送达服务端（through={through}）");
        }
        cdp.close_page(&d);
        let through = eval_i64(cdp, a, &through_js);
        assert_eq!(through, if released { 9 } else { 0 }, "关页后服务端进度应与预期一致");

        // 第二轮：原文件句柄已失效（文件被移走/删除后 createWritable 报 NotFoundError）+
        // 保存选择器给一个全新的空文件。只让第一次 createWritable 失败——那是对旧句柄的续传尝试；
        // 之后对新文件的 createWritable 照常工作
        let deny = r#"
(() => {
  const orig = FileSystemFileHandle.prototype.createWritable
  let n = 0
  FileSystemFileHandle.prototype.createWritable = function (...args) {
    if (n++ === 0) return Promise.reject(new DOMException('原文件已不在', 'NotFoundError'))
    return orig.apply(this, args)
  }
})()
"#;
        let tag = now_nanos().to_string();
        let d2 = cdp.new_page();
        for src in [deny.to_string(), save_file_picker_stub(&tag)] {
            cdp.send(Some(&d2.sid), "Page.addScriptToEvaluateOnNewDocument", json!({ "source": src }));
        }
        nav(cdp, &d2, &format!("{s}/?r={}{}", now_nanos(), frag));
        cdp.wait_for(
            &d2,
            "document.querySelector('#start-recv').textContent.includes('继续接收')",
            25000,
            "续传按钮出现",
        );
        cdp.eval_gesture(&d2, "document.querySelector('#start-recv').click()");
        // 发送方补齐剩余分片：旧代码会带着空洞"成功"；新代码要么完整重收，要么在重拉第 1 片时得到 410
        cdp.eval(
            a,
            &js(
                r#"(async () => {
  const fx = window.__fxAll[__N__]
  for (const chunk of fx.rest) {
    const seq = fx.nextSeq++
    await fx.post(seq, await fx.seal(chunk, seq))
  }
  await fetch('/api/rooms/' + fx.room + '/done', { method: 'POST', headers: { 'X-Room-Token': fx.token } })
})()"#,
                &[("__N__", &n.to_string())],
            ),
        );
        cdp.wait_for(
            &d2,
            "(() => { const t = document.querySelector('#recv-file-status').textContent; return t.includes('已保存') || t.startsWith('❌') })()",
            60000,
            "第二轮接收结束",
        );
        let status = text(cdp, &d2, "#recv-file-status");
        let fresh = opfs_files(cdp, &d2, &format!("fsa-fresh-{tag}"));
        let got_dig = fresh.first().and_then(|(name, _)| opfs_sha256(cdp, &d2, name));
        (status, fresh, dig, size, got_dig)
    }

    // ---- a) 前面的分片还在：从头完整重收，内容必须与原文一致 ----
    let (status, fresh, dig, size, got) = run(&mut cdp, &s, &a, false);
    assert!(status.contains("已保存"), "分片仍在时应完整重收并成功: {status}");
    assert_eq!(fresh.len(), 1, "第二轮应新建一个保存文件: {fresh:?}");
    assert_eq!(fresh[0].1, size, "新文件长度应与原文一致: {fresh:?}");
    assert_eq!(got.as_deref(), Some(dig.as_str()), "重收的文件开头不能是空洞（内容应与原文一致）");
    ok("续传没接上且分片仍在:断点归零完整重收，内容与原文一致");

    // ---- b) 前面的分片已释放：明确报错，新文件里一个字节都不写 ----
    let (status, fresh, _, _, _) = run(&mut cdp, &s, &a, true);
    assert!(
        status.starts_with("❌") && !status.contains("已保存"),
        "分片已释放时应明确报错，而不是报成功: {status}"
    );
    for (name, bytes) in &fresh {
        assert_eq!(*bytes, 0, "新开的空文件不应被写入任何字节: {name}");
    }
    ok("续传没接上且分片已释放:重拉第 1 片得到明确报错，不在空文件里留空洞后报成功");
}

// =====================================================================================
// 场景 21（Rust 版新增）：断点记录的清理
//   a) 房间已不在服务器上的记录（空闲清扫 / 发送方已删）永远续不上，启动时删除——
//      内存模式下那是已下载的那部分文件，以前会一直留在 IndexedDB 里
//   b) 删除按键区间覆盖全部分片段；旧布局（分片内嵌单条记录）一并覆盖
//   c) 房间仍然存在的记录必须保留
// =====================================================================================
#[test]
fn t21_stale_resume_records_pruned() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let p = cdp.new_page();
    nav(&mut cdp, &p, &format!("{s}/"));
    let seeded = cdp.eval(
        &p,
        r#"(async () => {
  const created = await (await fetch('/api/rooms', { method: 'POST' })).json()
  const meta = { size: 100, count: 20, name: 'x.bin' }
  // 失效记录（新布局：断点记录 + 两段分片）与旧布局记录：房间号在服务器上都不存在
  await resumeDB.append('Stale00001', { room: 'Stale00001', mode: 'mem', done: 8, meta, segments: 1 }, 0, [new Uint8Array(1024 * 1024)])
  await resumeDB.append('Stale00001', { room: 'Stale00001', mode: 'mem', done: 16, meta, segments: 2 }, 1, [new Uint8Array(1024 * 1024)])
  await resumeDB.set('Legacy0001', { room: 'Legacy0001', mode: 'mem', done: 8, meta, parts: [new Uint8Array(4096)] })
  // 有效记录：房间还在
  await resumeDB.set(created.room, { room: created.room, mode: 'fs', done: 0, meta })
  return created
})()"#,
    );
    let live = seeded["room"].as_str().expect("room").to_string();
    let token = seeded["token"].as_str().expect("token").to_string();

    let gone = |cdp: &mut Cdp, room: &str| {
        eval_bool(
            cdp,
            &p,
            &js(
                r#"(async () => (await resumeDB.get(__ROOM__)) == null)()"#,
                &[("__ROOM__", &jstr(room))],
            ),
        )
    };
    let rooms_left = |cdp: &mut Cdp| {
        eval_text(cdp, &p, "(async () => JSON.stringify(await resumeDB.rooms()))()")
    };
    // 重新加载页面 → 启动时清理
    nav(&mut cdp, &p, &format!("{s}/?r={}", now_nanos()));
    let mut pruned = false;
    for _ in 0..100 {
        if gone(&mut cdp, "Stale00001") && gone(&mut cdp, "Legacy0001") {
            pruned = true;
            break;
        }
        sleep_ms(100);
    }
    assert!(
        pruned,
        "房间已不存在的断点记录（含旧布局）应在启动时被清理；仍存在的记录: {}",
        rooms_left(&mut cdp)
    );
    sleep_ms(1500); // 给清理留足时间后再验证"有效记录没被误删"
    let state = cdp.eval(
        &p,
        &js(
            r#"(async () => ({ live: await resumeDB.get(__ROOM__), staleParts: (await resumeDB.parts('Stale00001')).length }))()"#,
            &[("__ROOM__", &jstr(&live))],
        ),
    );
    assert_eq!(state["staleParts"].as_u64(), Some(0), "失效记录的分片段应一并删除: {state}");
    assert_eq!(state["live"]["done"].as_i64(), Some(0), "房间仍然存在的记录必须保留: {state}");

    // 房间被删除后，对应记录在下一次启动时清掉
    let st = eval_i64(
        &mut cdp,
        &p,
        &js(
            r#"fetch('/api/rooms/' + __ROOM__, { method: 'DELETE', headers: { 'X-Room-Token': __TOKEN__ } }).then((r) => r.status)"#,
            &[("__ROOM__", &jstr(&live)), ("__TOKEN__", &jstr(&token))],
        ),
    );
    assert_eq!(st, 200, "删除仍存在的房间");
    nav(&mut cdp, &p, &format!("{s}/?r={}", now_nanos()));
    let mut live_gone = false;
    for _ in 0..100 {
        if gone(&mut cdp, &live) {
            live_gone = true;
            break;
        }
        sleep_ms(100);
    }
    assert!(live_gone, "房间删除后其断点记录应在下次启动时被清理");
    ok("断点记录清理:失效记录（含分片段与旧布局）启动时删除，房间仍在的记录保留");
}

// =====================================================================================
// 场景 22：P0/P1 综合回归
//   a) makeSpeed 在高速分片（间隔 <250ms）下必须输出正速率（修复 last 无条件重置导致永远为 0）
//   b) 批量接收含单个 ≥64 MiB 大文件（66 MiB + 1 KiB）越过 64 片背压窗口不死锁
//   c) index.html 重置按钮 title 完整、panel.html 无损坏方块 Logo/过期 Node 文案
//   d) sanitizeFileName 剥离 RTLO 与 Windows 保留名，同时保留括号与多语种字符
//   e) 设备搜索框内粘贴不被全局 paste 劫持；renderIncoming 增量更新不丢现有节点
// =====================================================================================
#[test]
fn t22_p0_p1_regressions() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();

    // (a, c, d, e) 前端逻辑、DOM 与面板校验
    let p = cdp.new_page();
    nav(&mut cdp, &p, &format!("{s}/"));
    let checks = cdp.eval(
        &p,
        r##"(async () => {
  // 1) makeSpeed 高速调用（每 20ms 推进 1MiB，累计 >300ms）必须返回 >0
  const sp = makeSpeed()
  let lastSp = 0
  for (let i = 1; i <= 16; i++) {
    lastSp = sp(i * 1024 * 1024)
    await new Promise((r) => setTimeout(r, 20))
  }
  // 2) index.html #me-reset title 完整（引号未截断）
  const resetTitle = document.querySelector('#me-reset').getAttribute('title') || ''
  // 3) sanitizeFileName 安全与多语种兼容
  const fnRtlo = sanitizeFileName('invoice_\u202efdp.exe')
  const fnWin = sanitizeFileName('CON.txt')
  const fnParen = sanitizeFileName('photo (1).jpg')
  const fnJp = sanitizeFileName('日本語.txt')
  // 4) panel.html 无过期 Node 文案与实心遮盖方块
  const panelHtml = await (await fetch('/panel')).text()
  // 5) renderIncoming 差量保留已有 DOM 节点
  incomingOffers.clear()
  const o1 = { id: 'diffOff1', room: 'Ab3xYz9kL1', pub: toB64(X25519.genKey().pk), hint: '', from: { ip: '10.88.2.1', name: '甲' } }
  const o2 = { id: 'diffOff2', room: 'Ab3xYz9kL2', pub: toB64(X25519.genKey().pk), hint: '', from: { ip: '10.88.2.2', name: '乙' } }
  incomingOffers.set(o1.id, o1)
  renderIncoming()
  const node1Before = document.querySelector('#incoming .offer')
  incomingOffers.set(o2.id, o2)
  renderIncoming()
  const node1After = document.querySelector('#incoming .offer[data-offer-id="diffOff1"]')
  incomingOffers.clear()
  renderIncoming()
  return {
    speedPositive: lastSp > 1024 * 1024,
    resetTitleOk: resetTitle.includes('公钥已变化') && resetTitle.includes('警示'),
    fnRtloNoBidi: !fnRtlo.includes('\u202e'),
    fnWin,
    fnParen,
    fnJp,
    panelNoNode: !panelHtml.includes('Node'),
    panelHasSlit: panelHtml.includes('cl-slit-p') && !panelHtml.includes('rx="3" fill="#37D4A0" mask="url(#s)"'),
    incomingKept: !!node1Before && node1Before === node1After,
  }
})()"##,
    );
    assert_eq!(checks["speedPositive"].as_bool(), Some(true), "makeSpeed 高速分片应返回正速率: {checks}");
    assert_eq!(checks["resetTitleOk"].as_bool(), Some(true), "#me-reset title 不应被引号截断: {checks}");
    assert_eq!(checks["fnRtloNoBidi"].as_bool(), Some(true), "文件名应剥离 RTLO 字符: {checks}");
    assert_eq!(checks["fnWin"].as_str(), Some("_CON.txt"), "Windows 保留名应加前缀: {checks}");
    assert_eq!(checks["fnParen"].as_str(), Some("photo (1).jpg"), "括号不应被破坏: {checks}");
    assert_eq!(checks["fnJp"].as_str(), Some("日本語.txt"), "国际字符不应被破坏: {checks}");
    assert_eq!(checks["panelNoNode"].as_bool(), Some(true), "panel.html 不应残留 Node 文案: {checks}");
    assert_eq!(checks["panelHasSlit"].as_bool(), Some(true), "panel.html Logo SVG 应已修复: {checks}");
    assert_eq!(checks["incomingKept"].as_bool(), Some(true), "renderIncoming 应差量保留已有节点: {checks}");

    // (b) 批量接收含单个 66 MiB 文件（> 64 片背压窗口）+ 1 个小文件：验证分片循环内进度上报不死锁
    let dir = common::unique_dir("e2e-batch-single66");
    let big = dir.join("big66.bin");
    let small = dir.join("note.txt");
    let big_bytes = vec![0x5Au8; 66 * 1024 * 1024 + 123];
    fs::write(&big, &big_bytes).expect("写 66MiB 文件");
    fs::write(&small, b"hello-after-big66").expect("写小文件");

    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.set_files(&a, "#file", &[big, small]);
    cdp.eval(&a, "document.querySelector('#file').onchange()");
    cdp.wait_for(&a, "document.querySelector('#link').textContent.startsWith('http')", 60000, "大单文件批量链接");
    let link = text(&mut cdp, &a, "#link");
    let frag = link[link.find('#').expect("fragment")..].to_string();

    let dir_stub = r#"
(() => {
  const stub = async () => {
    const root = await navigator.storage.getDirectory()
    return await root.getDirectoryHandle('t22-batch66', { create: true })
  }
  try { Object.defineProperty(window, 'showDirectoryPicker', { configurable: true, value: stub }) }
  catch { try { window.showDirectoryPicker = stub } catch {} }
})()
"#;
    let b = cdp.new_page();
    cdp.send(Some(&b.sid), "Page.addScriptToEvaluateOnNewDocument", json!({ "source": dir_stub }));
    nav(&mut cdp, &b, &format!("{s}/"));
    cdp.eval_gesture(&b, &format!("(location.hash = {}, 'ok')", jstr(&frag)));
    cdp.wait_for(&b, "!document.querySelector('#recv-file-layout').hidden", 20000, "接收布局");
    cdp.wait_for(
        &b,
        "document.querySelector('#recv-file-status').textContent.includes('已接收 2 个文件')",
        120000,
        "含 66MiB 单文件的批量接收完成（无 64 片背压死锁）",
    );
    let b_status = text(&mut cdp, &b, "#recv-file-status");
    assert!(b_status.contains("已写入所选目录"), "应走目录流式落盘路径，实际: {b_status}");
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        30000,
        "发送端收到凭证校验通过 ack",
    );
    let _ = fs::remove_dir_all(&dir);
    ok("P0/P1 综合回归：makeSpeed/66MiB 单文件批量无死锁/文件名净化/面板修复/增量邀请渲染全绿");
}

// =====================================================================================
// 场景 23：P2 演进综合回归
//   a) 协议 v3 双向临时密钥前向保密（EE+ES+SS）+ hint AAD：双源页面真机直发文本端到端
//   b) 纯 JS Store-ZIP 打包（buildZipBlob）：PKZIP 头/UTF-8 标志/CRC32/嵌套路径/重名去重
//   c) 深浅主题切换持久化（#theme-toggle ↔ localStorage）与纯内存会话历史（写入 + 清空）
// =====================================================================================
#[test]
fn t23_p2_fs_zip_theme_history() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let port = srv.port;
    let origin_a = format!("http://127.0.0.1:{port}");
    let origin_b = format!("http://localhost:{port}");

    // (a) 协议 v3 双向 FS 设备直发：两个独立 origin 各自持有独立 X25519 身份，同走真服务器
    let a = cdp.new_page();
    let b = cdp.new_page();
    nav(&mut cdp, &a, &format!("{origin_a}/"));
    // 停掉 A 的周期心跳，避免覆写 127.0.0.1 在服务端登记的 B 设备 secret
    cdp.eval(&a, "heartbeat = async () => {}");
    nav(&mut cdp, &b, &format!("{origin_b}/"));
    cdp.wait_for(&b, "!!my.secret && !!my.ip", 15000, "接收端 B 上线");
    let b_pub = eval_text(&mut cdp, &b, "toB64(identity.pk)");

    // 确认页面 A 发起设备直发走的是协议 v3（携带 eph），页面 B 接受返回 offerEph 并解出完整文本
    let secret_msg = "密道 v3 前向保密实测 🔐 EE+ES+SS";
    cdp.eval(
        &a,
        &js(
            r#"(() => { startSend('text', __MSG__, { ip: '127.0.0.1', name: '终端B', pub: __PUB__ }); return true })()"#,
            &[("__MSG__", &jstr(secret_msg)), ("__PUB__", &jstr(&b_pub))],
        ),
    );
    cdp.wait_for(
        &b,
        "document.querySelector('#incoming .offer .o-accept') && !document.querySelector('#incoming .offer .o-accept').disabled",
        25000,
        "B 收到 v3 邀请并解密 hint 预览",
    );
    // 验证 B 收到的邀请确实带有 eph（协议 v3），且预览正确显示文本；记下该邀请用于后续防复活回归验证
    let offer_v3_ok = eval_bool(
        &mut cdp,
        &b,
        "(() => { const o = [...incomingOffers.values()][0]; window.__acceptedOffer = o; return !!(o && o.eph && o._v3); })()",
    );
    assert!(offer_v3_ok, "设备直发邀请应携带发送方临时公钥 eph 并进入 v3 状态");

    cdp.eval(&b, "document.querySelector('#incoming .offer .o-accept').click()");
    cdp.wait_for(&b, "!document.querySelector('#recv-text').hidden", 25000, "B 接收解密文本");
    assert_eq!(text(&mut cdp, &b, "#recv-text"), secret_msg, "v3 双向 FS 接收文本必须逐字一致");
    cdp.wait_for(
        &a,
        "document.querySelector('#send-status').textContent.includes('凭证校验通过')",
        25000,
        "A 收到凭证校验通过 ack",
    );
    // 回归：模拟在途 GET /api/offers 旧快照在 accept 之后到达，然后接收端点击「返回」回首页——
    // 已接受的邀请绝不可被复活，首页 #incoming-wrap 必须保持隐藏且卡片数为 0
    cdp.eval(&b, "reconcileOffers([window.__acceptedOffer])");
    cdp.eval(&b, "document.querySelector('#recv-text-back').click()");
    cdp.wait_for(&b, "!document.querySelector('#view-landing').hidden", 10000, "B 返回首页");
    let recv_back_clean = cdp.eval(
        &b,
        r#"({
  wrapHidden: document.querySelector('#incoming-wrap').hidden,
  mapSize: incomingOffers.size,
  domCards: document.querySelectorAll('#incoming .offer').length,
})"#,
    );
    assert_eq!(recv_back_clean["wrapHidden"].as_bool(), Some(true), "接收完返回首页 #incoming-wrap 必须隐藏: {recv_back_clean}");
    assert_eq!(recv_back_clean["mapSize"].as_u64(), Some(0), "已接受邀请不可被在途轮询复活进 incomingOffers: {recv_back_clean}");
    assert_eq!(recv_back_clean["domCards"].as_u64(), Some(0), "首页不应残留已接收的邀请卡片: {recv_back_clean}");

    // (c) 会话历史：A 和 B 的纯内存会话记录都应记录本次传输，点击清空后隐藏
    cdp.eval(&a, "document.querySelector('#cancel-send').click()");
    cdp.wait_for(&a, "!document.querySelector('#view-landing').hidden", 10000, "A 返回首页");
    let hist_check = cdp.eval(
        &a,
        r#"(() => {
  const beforeHidden = document.querySelector('#history-wrap').hidden
  const beforeCount = document.querySelectorAll('#history-list .history-item').length
  const hasCopy = !!document.querySelector('#history-list .history-copy')
  document.querySelector('#history-clear').click()
  return {
    beforeHidden,
    beforeCount,
    hasCopy,
    afterHidden: document.querySelector('#history-wrap').hidden,
    afterCount: document.querySelectorAll('#history-list .history-item').length,
  }
})()"#,
    );
    assert_eq!(hist_check["beforeHidden"].as_bool(), Some(false), "发送完成后历史区应显示: {hist_check}");
    assert!(hist_check["beforeCount"].as_u64().unwrap_or(0) >= 1, "历史应至少有 1 条: {hist_check}");
    assert_eq!(hist_check["hasCopy"].as_bool(), Some(true), "文本历史条目应提供复制按钮: {hist_check}");
    assert_eq!(hist_check["afterHidden"].as_bool(), Some(true), "点击清空后历史区应隐藏: {hist_check}");
    assert_eq!(hist_check["afterCount"].as_u64(), Some(0), "清空后历史列表应为空: {hist_check}");

    // (b + c) buildZipBlob 标准 PKZIP 结构 + 主题切换持久化
    let zip_and_theme = cdp.eval(
        &a,
        r##"(async () => {
  const e1 = enc.encode('hello-zip-1')
  const e2 = enc.encode('中文内容-2')
  const e3 = enc.encode('dup-content-3')
  const blob = buildZipBlob([
    { path: 'docs/readme.txt', parts: [e1], size: e1.length },
    { path: 'docs/笔记.txt', parts: [e2], size: e2.length },
    { path: 'docs/readme.txt', parts: [e3], size: e3.length },
  ])
  const buf = new Uint8Array(await blob.arrayBuffer())
  const dv = new DataView(buf.buffer)
  // 解析全部 Local File Header（检验 magic / UTF-8 flag / method=0 / 内容一致 / 重名去重）
  let off = 0
  const names = []
  const bodies = []
  while (off + 4 <= buf.length && dv.getUint32(off, true) === 0x04034b50) {
    const flags = dv.getUint16(off + 6, true)
    const method = dv.getUint16(off + 8, true)
    const sz = dv.getUint32(off + 18, true)
    const nlen = dv.getUint16(off + 26, true)
    const xlen = dv.getUint16(off + 28, true)
    if (flags !== 0x0800 || method !== 0) throw new Error('bad zip flags/method')
    const name = dec.decode(buf.subarray(off + 30, off + 30 + nlen))
    const body = dec.decode(buf.subarray(off + 30 + nlen + xlen, off + 30 + nlen + xlen + sz))
    names.push(name)
    bodies.push(body)
    off += 30 + nlen + xlen + sz
  }
  const hasCD = dv.getUint32(off, true) === 0x02014b50
  const eocdOff = buf.length - 22
  const hasEOCD = dv.getUint32(eocdOff, true) === 0x06054b50
  const entryCount = dv.getUint16(eocdOff + 10, true)

  // 主题切换
  const t0 = document.documentElement.dataset.theme
  document.querySelector('#theme-toggle').click()
  const t1 = document.documentElement.dataset.theme
  const saved1 = store.get('cipherlane-theme')
  document.querySelector('#theme-toggle').click()
  const t2 = document.documentElement.dataset.theme
  return { names, bodies, hasCD, hasEOCD, entryCount, t0, t1, t2, saved1 }
})()"##,
    );
    assert_eq!(
        zip_and_theme["names"],
        json!(["docs/readme.txt", "docs/笔记.txt", "docs/readme (2).txt"]),
        "ZIP 路径应保留子目录并对重名去重: {zip_and_theme}"
    );
    assert_eq!(
        zip_and_theme["bodies"],
        json!(["hello-zip-1", "中文内容-2", "dup-content-3"]),
        "ZIP 解包字节应逐字一致: {zip_and_theme}"
    );
    assert_eq!(zip_and_theme["hasCD"].as_bool(), Some(true), "应含 Central Directory: {zip_and_theme}");
    assert_eq!(zip_and_theme["hasEOCD"].as_bool(), Some(true), "应含 EOCD: {zip_and_theme}");
    assert_eq!(zip_and_theme["entryCount"].as_u64(), Some(3), "EOCD 条目数应为 3: {zip_and_theme}");
    assert_ne!(zip_and_theme["t0"], zip_and_theme["t1"], "点击主题按钮应切换主题: {zip_and_theme}");
    assert_eq!(zip_and_theme["t1"], zip_and_theme["saved1"], "主题偏好应持久化: {zip_and_theme}");
    assert_eq!(zip_and_theme["t0"], zip_and_theme["t2"], "再次点击应切回原主题: {zip_and_theme}");

    ok("P2 演进回归：协议 v3 双向 FS 端到端 / Store-ZIP 打包结构 / 主题切换 / 内存会话历史全绿");
}

// =====================================================================================
// 场景 24：首页「扫码访问」二维码弹窗 + 扫码自动选中（/?to=<ip>）
//   a) 127.0.0.1 且无 LAN_HINT 时不生成坏二维码，给出明确局域网提示
//   b) 127.0.0.1 且有 LAN_HINT 时自动升级为局域网地址并渲染 SVG 二维码；非回环本机附带 ?to=<my.ip>
//   c) 弹窗开启期间新设备加入时实时给出上线提示；按 Escape 正常关闭
//   d) 访问 /?to=<ip> 立即清理地址栏查询串，待目标上线后自动选中一次，手动取消不再反复选中
// =====================================================================================
#[test]
fn t24_me_qr_modal_and_auto_select() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let port = srv.port;

    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(&a, "!!my.ip", 15000, "等待本机上线");

    let modal_checks = cdp.eval(
        &a,
        &js(
            r##"(async () => {
  const mask = document.querySelector('#qr-modal-mask')
  const code = document.querySelector('#qr-modal-code')
  const err = document.querySelector('#qr-modal-err')
  const urlEl = document.querySelector('#qr-modal-url')
  const liveEl = document.querySelector('#qr-modal-live')
  const btn = document.querySelector('#me-qr')
  const closeBtn = document.querySelector('#qr-modal-close')

  // 停掉后台轮询干扰以便确定性验证弹窗逻辑
  const origRefreshLan = refreshLanHint
  const origRefreshDev = refreshDevices
  refreshLanHint = async () => {}
  refreshDevices = async () => {}

  // (a) 回环且无 LAN_HINT：不画 127.0.0.1 二维码，展示告警
  LAN_HINT = null
  btn.click()
  await new Promise((r) => setTimeout(r, 40))
  const noLanState = {
    open: !mask.hidden,
    codeHidden: code.hidden,
    errVisible: !err.hidden && err.textContent.includes('局域网地址'),
  }
  closeBtn.click()

  // (b1) 回环 + 有 LAN_HINT：升级为 http://192.168.137.91:<port>/（不含 127.0.0.1）
  LAN_HINT = '192.168.137.91'
  btn.click()
  await new Promise((r) => setTimeout(r, 40))
  const lanUpgraded = {
    open: !mask.hidden,
    hasSvg: !code.hidden && !!code.querySelector('svg.qr'),
    url: urlEl.textContent,
  }
  closeBtn.click()

  // (b2 + c) 非回环局域网 IP：附带 ?to=<my.ip>，且新设备加入时实时提示上线 + Esc 关闭
  const origIp = my.ip
  my.ip = '192.168.137.95'
  btn.click()
  await new Promise((r) => setTimeout(r, 40))
  const withToUrl = urlEl.textContent
  const beforeLive = liveEl.textContent
  const kp = X25519.genKey()
  deviceCache.push({ ip: '192.168.137.108', id: 'phone1', name: '测试手机', pub: toB64(kp.pk) })
  renderDevices()
  const afterLiveText = liveEl.textContent
  const afterLiveOk = liveEl.classList.contains('ok')
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
  const closedByEsc = mask.hidden

  my.ip = origIp
  deviceCache = deviceCache.filter((d) => d.ip !== '192.168.137.108')
  refreshLanHint = origRefreshLan
  refreshDevices = origRefreshDev
  return { noLanState, lanUpgraded, withToUrl, beforeLive, afterLiveText, afterLiveOk, closedByEsc }
})()"##,
            &[],
        ),
    );
    assert_eq!(modal_checks["noLanState"]["open"].as_bool(), Some(true), "无 LAN 弹窗应打开: {modal_checks}");
    assert_eq!(modal_checks["noLanState"]["codeHidden"].as_bool(), Some(true), "无 LAN 不应画 127.0.0.1 二维码: {modal_checks}");
    assert_eq!(modal_checks["noLanState"]["errVisible"].as_bool(), Some(true), "无 LAN 应提示局域网地址: {modal_checks}");
    assert_eq!(modal_checks["lanUpgraded"]["hasSvg"].as_bool(), Some(true), "有 LAN_HINT 应渲染 QR SVG: {modal_checks}");
    assert_eq!(
        modal_checks["lanUpgraded"]["url"].as_str(),
        Some(format!("http://192.168.137.91:{port}/").as_str()),
        "回环打开应升级为局域网根地址: {modal_checks}"
    );
    assert_eq!(
        modal_checks["withToUrl"].as_str(),
        Some(format!("http://192.168.137.91:{port}/?to=192.168.137.95").as_str()),
        "局域网本机应生成带 ?to=<my.ip> 的扫码地址: {modal_checks}"
    );
    assert_eq!(modal_checks["afterLiveOk"].as_bool(), Some(true), "新设备上线后实时提示应高亮: {modal_checks}");
    assert!(
        modal_checks["afterLiveText"].as_str().unwrap_or("").contains("测试手机"),
        "实时提示应包含新上线设备名: {modal_checks}"
    );
    assert_eq!(modal_checks["closedByEsc"].as_bool(), Some(true), "Escape 应关闭扫码弹窗: {modal_checks}");

    // (d) 扫码端打开 /?to=10.88.9.9：立即清理地址栏查询串，目标上线后自动选中一次，手点取消后不再复选
    let b = cdp.new_page();
    nav(&mut cdp, &b, &format!("{s}/?to=10.88.9.9"));
    let auto_sel = cdp.eval(
        &b,
        r##"(() => {
  refreshDevices = async () => {}
  const searchAfterLoad = location.search
  const kp = X25519.genKey()
  deviceCache.push({ ip: '10.88.9.9', id: 'pc9', name: '目标电脑超长名称测试-MacBookPro', pub: toB64(kp.pk) })
  renderDevices()
  const firstSelected = selectedIp
  const card = document.querySelector('.device.selected')
  const cardSelected = !!card
  const shortFp = card ? card.querySelector('.d-fp').textContent : ''
  const targetBarVisible = !document.querySelector('#selected-target').hidden
  const fullFpShown = document.querySelector('#st-fp').textContent.replace(/[^0-9a-f]/gi, '')
  const expectedFp = fpOf(toB64(kp.pk))
  // 通过安全条的「取消」按钮取消选中，再重渲染：不应重新强制选中，且安全条应隐藏
  document.querySelector('#st-clear').click()
  const afterDeselect = selectedIp
  const targetBarHiddenAfter = document.querySelector('#selected-target').hidden
  renderDevices()
  const afterRerender = selectedIp
  return {
    searchAfterLoad, firstSelected, cardSelected, shortFp,
    targetBarVisible, fullFpMatch: fullFpShown === expectedFp,
    afterDeselect, targetBarHiddenAfter, afterRerender,
  }
})()"##,
    );
    assert_eq!(auto_sel["searchAfterLoad"].as_str(), Some(""), "加载后应立即清理地址栏 ?to= 参数: {auto_sel}");
    assert_eq!(auto_sel["firstSelected"].as_str(), Some("10.88.9.9"), "目标上线后应自动选中: {auto_sel}");
    assert_eq!(auto_sel["cardSelected"].as_bool(), Some(true), "设备卡片应处于 selected 状态: {auto_sel}");
    assert!(
        auto_sel["shortFp"].as_str().unwrap_or("").starts_with('#')
            && auto_sel["shortFp"].as_str().unwrap_or("").contains('…'),
        "紧凑设备卡片应展示精简指纹 #xxxx…xxxx: {auto_sel}"
    );
    assert_eq!(auto_sel["targetBarVisible"].as_bool(), Some(true), "选中设备时安全条应显示: {auto_sel}");
    assert_eq!(auto_sel["fullFpMatch"].as_bool(), Some(true), "安全条应展示完整 32 位 128bit 指纹: {auto_sel}");
    assert!(auto_sel["afterDeselect"].is_null(), "点击取消应取消选中: {auto_sel}");
    assert_eq!(auto_sel["targetBarHiddenAfter"].as_bool(), Some(true), "取消选中后安全条应隐藏: {auto_sel}");
    assert!(auto_sel["afterRerender"].is_null(), "取消后再次刷新不得反复强制选中: {auto_sel}");

    ok("首页扫码访问弹窗 + 紧凑横向胶囊卡与选中安全码条全绿");
}

// 场景 25：扫码弹窗多地址选择（多网卡 / 多网段）+ 同源多标签设备密钥收敛
//   背景：电脑同时接路由器（有线）和别人的热点（Wi-Fi）时有两个局域网地址，手机只连得通
//   其中一个；手机换了网络后原来那个地址就打不开了，以前界面上没有任何别的地址可选。
//   a) 只有一个局域网地址：与以前完全一样，不出现地址选择行
//   b) 两个地址：出现可点选的地址行（单选语义）；默认选"已有其他设备在线的那个网段"，
//      都没有时退回服务端首选；点击切换后二维码与地址随之更新；类型不同时显示标注，相同则不显示
//   c) 弹窗开启期间地址列表变化（换网后消失的地址）由定时刷新对齐：消失的选中项自动回退
//   d) 同源另一个标签页重新注册轮换了设备密钥：/api/offers 的 401 先采用共享存储里的新密钥，
//      不再清空重注册把对方踢下线（实测此前同一地址 32 秒内被重注册 12 次）
// =====================================================================================
#[test]
fn t25_qr_modal_multi_lan_and_shared_secret() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let port = srv.port;

    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(&a, "!!my.ip", 15000, "等待本机上线");

    let m = cdp.eval(
        &a,
        &js(
            r##"(async () => {
  const mask = document.querySelector('#qr-modal-mask')
  const nets = document.querySelector('#qr-modal-nets')
  const list = document.querySelector('#qr-modal-net-list')
  const code = document.querySelector('#qr-modal-code')
  const urlEl = document.querySelector('#qr-modal-url')
  const tip = document.querySelector('#qr-modal-tip')
  const btn = document.querySelector('#me-qr')
  const closeBtn = document.querySelector('#qr-modal-close')

  // 屏障：首个心跳会在内部触发一次真实 refreshLanHint（不 await，回包比 my.ip 晚几毫秒才写入
  // LAN_HINT / LAN_LIST）。先串行等两次真实刷新落地再打桩，否则那次回包会在断言途中把状态
  // 覆盖回真实值。再按住 5s 定时心跳（heartbeat 的防重入守卫）：它一 tick 就把 my.ip 改回真实值。
  await refreshLanHint()
  await refreshLanHint()
  heartbeatInFlight = true
  // 停掉后台轮询干扰，地址列表完全由下面的赋值驱动，结果确定
  const origRefreshLan = refreshLanHint
  const origRefreshDev = refreshDevices
  refreshLanHint = async () => {}
  refreshDevices = async () => {}
  const origIp = my.ip
  const origCache = deviceCache.slice()
  const origHint = LAN_HINT
  const origList = LAN_LIST.slice()
  const wait = (ms) => new Promise((r) => setTimeout(r, ms))
  const open = async () => { btn.click(); await wait(60) }
  const chips = () => [...list.querySelectorAll('.qr-net')].map((b) => ({
    ip: b.dataset.ip,
    sel: b.classList.contains('selected'),
    aria: b.getAttribute('aria-checked'),
    kind: b.querySelector('.qr-net-kind').textContent,
  }))
  const chip = (ip) => list.querySelector(`.qr-net[data-ip="${ip}"]`)
  const tipMulti = () => tip.textContent.includes('多个局域网地址')

  my.ip = '192.168.137.95'
  deviceCache.length = 0

  // (a) 单地址：没有地址选择行，文案与以前一致
  LAN_HINT = '192.168.137.91'
  LAN_LIST = [{ ip: '192.168.137.91', kind: 'wifi' }]
  await open()
  const single = { netsHidden: nets.hidden, noChips: list.children.length === 0, url: urlEl.textContent, tipMulti: tipMulti() }
  closeBtn.click()
  await wait(20)

  // (b1) 两个地址、没有别的设备在线：默认服务端首选；类型不同 → 显示标注
  LAN_LIST = [{ ip: '192.168.137.91', kind: 'wifi' }, { ip: '192.168.1.118', kind: 'wired' }]
  await open()
  const noEvidence = { netsVisible: !nets.hidden, chips: chips(), url: urlEl.textContent, tipMulti: tipMulti() }
  // (b2) 点另一个地址：选中态 / 单选语义 / 二维码 / 地址一起切换
  chip('192.168.1.118').click()
  await wait(30)
  const switched = { chips: chips(), url: urlEl.textContent, hasSvg: !code.hidden && !!code.querySelector('svg.qr') }
  closeBtn.click()
  await wait(20)

  // (b3) 另一个网段上有设备在线：默认选那个网段的地址（而不是服务端首选）
  deviceCache.push({ ip: '192.168.1.7', id: 'win', name: '另一网段的电脑', pub: toB64(X25519.genKey().pk) })
  await open()
  const withEvidence = { chips: chips(), url: urlEl.textContent }
  closeBtn.click()
  await wait(20)
  deviceCache.length = 0

  // (b4) 两个地址类型相同（两张有线网卡）：不显示类型标注
  LAN_HINT = '10.0.0.2'
  LAN_LIST = [{ ip: '10.0.0.2', kind: 'wired' }, { ip: '10.0.1.2', kind: 'wired' }]
  await open()
  const sameKind = { chips: chips() }
  closeBtn.click()
  await wait(20)

  // (c) 选中的地址在弹窗开启期间消失：定时刷新对齐后回退到仅剩的那个
  LAN_HINT = '192.168.137.91'
  LAN_LIST = [{ ip: '192.168.137.91', kind: 'wifi' }, { ip: '192.168.1.118', kind: 'wired' }]
  await open()
  chip('192.168.1.118').click()
  const beforeShrink = { url: urlEl.textContent, netsVisible: !nets.hidden }
  LAN_LIST = [{ ip: '192.168.137.91', kind: 'wifi' }]
  await wait(3400) // 弹窗定时器第 3s 那一拍对齐地址列表
  const afterShrink = { url: urlEl.textContent, netsHidden: nets.hidden, noChips: list.children.length === 0, stillOpen: !mask.hidden }
  closeBtn.click()
  await wait(20)

  // ---- (d) 同源多标签密钥收敛：回到真实联网状态 ----
  refreshLanHint = origRefreshLan
  refreshDevices = origRefreshDev
  my.ip = origIp
  deviceCache.length = 0
  deviceCache.push(...origCache)
  LAN_HINT = origHint
  LAN_LIST = origList.slice()
  // 定时心跳仍按住，下面的序列不受它干扰
  // 模拟同源另一个标签页重新注册：服务端轮换密钥，共享存储里是新值，本页内存里是旧值
  const real = my.secret
  const reReg = await (await fetch('/api/presence', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: my.name, pub: toB64(identity.pk) }),
  })).json()
  store.set('cipherlane-secret', reReg.secret)
  const staleStatus = (await fetch('/api/offers', { headers: { 'X-Device-Secret': real } })).status
  const beforeAdopt = my.secret
  const changed = adoptSharedSecret()
  const unchanged = adoptSharedSecret()
  heartbeatInFlight = false
  await heartbeat() // 用采用来的密钥心跳：服务端认可则原样返回、不再轮换
  const secret = {
    rotated: reReg.secret !== real,
    staleStatus,
    changed: changed === (beforeAdopt !== reReg.secret),
    unchanged,
    adoptedIsCurrent: my.secret === reReg.secret,
    hbKeepsSecret: store.get('cipherlane-secret') === reReg.secret,
  }
  return { single, noEvidence, switched, withEvidence, sameKind, beforeShrink, afterShrink, secret }
})()"##,
            &[],
        ),
    );

    assert_eq!(m["single"]["netsHidden"].as_bool(), Some(true), "单地址不应出现地址选择行: {m}");
    assert_eq!(m["single"]["noChips"].as_bool(), Some(true), "单地址不应渲染地址按钮: {m}");
    assert_eq!(m["single"]["tipMulti"].as_bool(), Some(false), "单地址文案不应提多个地址: {m}");
    assert_eq!(
        m["single"]["url"].as_str(),
        Some(format!("http://192.168.137.91:{port}/?to=192.168.137.95").as_str()),
        "单地址仍按原规则生成扫码地址: {m}"
    );

    let chips_of = |k: &str| -> Vec<(String, bool, String, String)> {
        m[k]["chips"]
            .as_array()
            .expect("chips 数组")
            .iter()
            .map(|c| {
                (
                    c["ip"].as_str().unwrap_or("").to_string(),
                    c["sel"].as_bool().unwrap_or(false),
                    c["aria"].as_str().unwrap_or("").to_string(),
                    c["kind"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    };
    assert_eq!(m["noEvidence"]["netsVisible"].as_bool(), Some(true), "多地址应显示地址选择行: {m}");
    assert_eq!(m["noEvidence"]["tipMulti"].as_bool(), Some(true), "多地址提示应说明按手机所在网络选择: {m}");
    assert_eq!(
        chips_of("noEvidence"),
        vec![
            ("192.168.137.91".into(), true, "true".into(), "Wi-Fi/热点".into()),
            ("192.168.1.118".into(), false, "false".into(), "有线/路由器".into()),
        ],
        "无其他设备在线时默认选服务端首选，并按类型标注: {m}"
    );
    assert_eq!(
        m["noEvidence"]["url"].as_str(),
        Some(format!("http://192.168.137.91:{port}/?to=192.168.137.95").as_str()),
        "多地址默认项的扫码地址: {m}"
    );
    assert_eq!(
        chips_of("switched"),
        vec![
            ("192.168.137.91".into(), false, "false".into(), "Wi-Fi/热点".into()),
            ("192.168.1.118".into(), true, "true".into(), "有线/路由器".into()),
        ],
        "点击后选中态与 aria-checked 应切到被点的地址: {m}"
    );
    assert_eq!(
        m["switched"]["url"].as_str(),
        Some(format!("http://192.168.1.118:{port}/?to=192.168.137.95").as_str()),
        "切换地址后扫码地址应随之更新: {m}"
    );
    assert_eq!(m["switched"]["hasSvg"].as_bool(), Some(true), "切换后二维码仍应渲染: {m}");
    assert_eq!(
        chips_of("withEvidence"),
        vec![
            ("192.168.137.91".into(), false, "false".into(), "Wi-Fi/热点".into()),
            ("192.168.1.118".into(), true, "true".into(), "有线/路由器".into()),
        ],
        "另一个网段有设备在线时默认选那个网段: {m}"
    );
    assert_eq!(
        m["withEvidence"]["url"].as_str(),
        Some(format!("http://192.168.1.118:{port}/?to=192.168.137.95").as_str()),
        "默认项应是有设备在线的网段地址: {m}"
    );
    assert_eq!(
        chips_of("sameKind"),
        vec![
            ("10.0.0.2".into(), true, "true".into(), String::new()),
            ("10.0.1.2".into(), false, "false".into(), String::new()),
        ],
        "类型相同时不显示类型标注: {m}"
    );

    assert_eq!(m["beforeShrink"]["netsVisible"].as_bool(), Some(true), "收缩前应有两个地址可选: {m}");
    assert_eq!(
        m["beforeShrink"]["url"].as_str(),
        Some(format!("http://192.168.1.118:{port}/?to=192.168.137.95").as_str()),
        "收缩前选中的应是被点的那一项: {m}"
    );
    assert_eq!(m["afterShrink"]["stillOpen"].as_bool(), Some(true), "地址列表变化不应关闭弹窗: {m}");
    assert_eq!(m["afterShrink"]["netsHidden"].as_bool(), Some(true), "只剩一个地址后选择行应隐藏: {m}");
    assert_eq!(m["afterShrink"]["noChips"].as_bool(), Some(true), "只剩一个地址后不应残留地址按钮: {m}");
    assert_eq!(
        m["afterShrink"]["url"].as_str(),
        Some(format!("http://192.168.137.91:{port}/?to=192.168.137.95").as_str()),
        "选中的地址消失后应回退到仅剩的那个: {m}"
    );

    let sec = &m["secret"];
    assert_eq!(sec["rotated"].as_bool(), Some(true), "同 IP 重新注册应轮换密钥（前提）: {m}");
    assert_eq!(sec["staleStatus"].as_i64(), Some(401), "旧密钥此时应已失效: {m}");
    assert_eq!(sec["changed"].as_bool(), Some(true), "adoptSharedSecret 仅在共享值不同时报变化: {m}");
    assert_eq!(sec["unchanged"].as_bool(), Some(false), "再次采用同一密钥不应报变化: {m}");
    assert_eq!(sec["adoptedIsCurrent"].as_bool(), Some(true), "应采用共享存储里的新密钥: {m}");
    assert_eq!(sec["hbKeepsSecret"].as_bool(), Some(true), "采用来的密钥应被服务端认可（心跳不触发轮换）: {m}");

    ok("扫码弹窗多地址选择（默认项 / 切换 / 标注 / 列表收缩）+ 同源多标签密钥收敛全绿");
}

// =====================================================================================
// 场景 26：链接模式多网卡切换 + 控制面板多网卡芯片展示
//   a) 链接模式发文字时多网卡显示 #link-nets 切换条，点击切换仅替换 host，保持同一 #<room>.<key> 并重绘二维码
//   b) 控制面板 /panel 在 lans.length >= 2 时展示所有监听网卡的可点击入口，单网卡时隐藏
// =====================================================================================
#[test]
fn t26_link_mode_and_panel_multi_nic() {
    let _g = common::serial();
    let Some((srv, _chrome, mut cdp)) = boot() else { return };
    let s = srv.url();
    let port = srv.port;

    // (a) 链接模式多网卡地址切换
    let a = cdp.new_page();
    nav(&mut cdp, &a, &format!("{s}/"));
    cdp.wait_for(&a, "!!my.ip", 15000, "等待本机上线");

    let link_res = cdp.eval(
        &a,
        r##"(async () => {
  await refreshLanHint()
  await refreshLanHint()
  heartbeatInFlight = true
  refreshLanHint = async () => {}
  refreshDevices = async () => {}
  deviceCache.length = 0
  selectedIp = null
  LAN_HINT = '192.168.1.118'
  LAN_LIST = [
    { ip: '192.168.1.118', kind: 'wired' },
    { ip: '192.168.137.91', kind: 'wifi' },
  ]
  const ta = document.querySelector('#text')
  ta.value = 'multi-nic-link-mode-test'
  ta.dispatchEvent(new Event('input'))
  document.querySelector('#send-text').click()
  for (let i = 0; i < 80; i++) {
    if (!document.querySelector('#link-row').hidden && document.querySelector('#link').textContent.includes('#')) break
    await new Promise((r) => setTimeout(r, 50))
  }
  const nets = document.querySelector('#link-nets')
  const list = document.querySelector('#link-net-list')
  const linkEl = document.querySelector('#link')
  const qrEl = document.querySelector('#qr')
  const beforeUrl = linkEl.textContent
  const beforeHash = beforeUrl.slice(beforeUrl.indexOf('#'))
  const chipsBefore = [...list.querySelectorAll('.qr-net')].map((b) => ({
    ip: b.dataset.ip,
    sel: b.classList.contains('selected'),
    kind: b.querySelector('.qr-net-kind').textContent,
  }))
  const second = list.querySelector('.qr-net[data-ip="192.168.137.91"]')
  if (second) second.click()
  const afterUrl = linkEl.textContent
  const afterHash = afterUrl.slice(afterUrl.indexOf('#'))
  const hasQr = !!qrEl.querySelector('svg')
  const chipsAfter = [...list.querySelectorAll('.qr-net')].map((b) => ({
    ip: b.dataset.ip,
    sel: b.classList.contains('selected'),
  }))
  // 取消本次传输释放房间
  document.querySelector('#cancel-send').click()
  return {
    netsVisible: !nets.hidden,
    beforeUrl,
    afterUrl,
    sameFragment: beforeHash.length > 10 && beforeHash === afterHash,
    hasQr,
    chipsBefore,
    chipsAfter,
  }
})()"##,
    );
    assert_eq!(link_res["netsVisible"].as_bool(), Some(true), "链接模式多网卡应显示地址切换行: {link_res}");
    assert!(
        link_res["beforeUrl"].as_str().unwrap_or("").starts_with(&format!("http://192.168.1.118:{port}/#")),
        "默认链接应使用首选网卡: {link_res}"
    );
    assert!(
        link_res["afterUrl"].as_str().unwrap_or("").starts_with(&format!("http://192.168.137.91:{port}/#")),
        "切换网卡后链接应更新为另一张网卡: {link_res}"
    );
    assert_eq!(link_res["sameFragment"].as_bool(), Some(true), "切换网卡不得更换 room/key 片段: {link_res}");
    assert_eq!(link_res["hasQr"].as_bool(), Some(true), "切换网卡后应保持二维码渲染: {link_res}");
    assert_eq!(
        link_res["chipsBefore"][0]["ip"].as_str(),
        Some("192.168.1.118"),
        "首个芯片应为首选网卡: {link_res}"
    );
    assert_eq!(
        link_res["chipsAfter"][1]["sel"].as_bool(),
        Some(true),
        "点击后第二张网卡应处于选中态: {link_res}"
    );
    assert!(hidden_bad(&mut cdp, &a).is_empty(), "首页 hidden 不变量不得被破坏");

    // (b) 控制面板 /panel 多网卡芯片展示与单网卡隐藏
    let p = cdp.new_page();
    nav(&mut cdp, &p, &format!("{s}/panel"));
    let panel_res = cdp.eval(
        &p,
        r##"(() => {
  renderLanList([
    { ip: '192.168.1.118', kind: 'wired' },
    { ip: '192.168.137.91', kind: 'wifi' },
  ])
  const wrap = document.querySelector('#lan-list-wrap')
  const multiVisible = !wrap.hidden
  const chips = [...document.querySelectorAll('#lan-list .lan-chip')].map((a) => ({
    href: a.getAttribute('href'),
    text: a.textContent,
  }))
  renderLanList([{ ip: '192.168.1.118', kind: 'wired' }])
  const singleHidden = wrap.hidden
  const singleCount = document.querySelectorAll('#lan-list .lan-chip').length
  return { multiVisible, chips, singleHidden, singleCount }
})()"##,
    );
    assert_eq!(panel_res["multiVisible"].as_bool(), Some(true), "面板多网卡时应展示全部局域网入口: {panel_res}");
    assert_eq!(
        panel_res["chips"][0]["href"].as_str(),
        Some(format!("http://192.168.1.118:{port}/").as_str()),
        "第一张网卡芯片 href: {panel_res}"
    );
    assert_eq!(
        panel_res["chips"][1]["href"].as_str(),
        Some(format!("http://192.168.137.91:{port}/").as_str()),
        "第二张网卡芯片 href: {panel_res}"
    );
    assert!(
        panel_res["chips"][0]["text"].as_str().unwrap_or("").contains("有线/路由器")
            && panel_res["chips"][1]["text"].as_str().unwrap_or("").contains("Wi-Fi/热点"),
        "多类型网卡芯片应带类型标注: {panel_res}"
    );
    assert_eq!(panel_res["singleHidden"].as_bool(), Some(true), "单网卡时面板入口应隐藏: {panel_res}");
    assert_eq!(panel_res["singleCount"].as_i64(), Some(0), "单网卡时不应残留芯片: {panel_res}");
    assert!(hidden_bad(&mut cdp, &p).is_empty(), "面板 hidden 不变量不得被破坏");

    ok("链接模式多网卡切换 + 控制面板多网卡入口全绿");
}
