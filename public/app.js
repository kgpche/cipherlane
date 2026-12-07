/* cipherlane · 密道 —— 前端逻辑
 *
 * 两种模式：
 *   - 设备直发：一个局域网 IP = 一台终端（名字 + 几何头像 + X25519 身份密钥）。
 *     选设备 → 邀请（hint 预览加密）→ 对方接受 → X25519 派生房间密钥传输。
 *   - 链接模式：随机密钥藏 URL #fragment，零知识中继（跨网段 / 经聊天工具）。
 *
 * 加密层自动选择：
 *   - 安全上下文（localhost / https）→ 原生 WebCrypto
 *   - 局域网 http（非安全上下文，无 crypto.subtle）→ 纯 JS AES-256-GCM（aesgcm.js）
 * 两条路径线上格式一致：IV(12) || 密文 || TAG(16)
 */
'use strict'

const CHUNK = 1024 * 1024 // 1 MiB 明文分片
const $ = (s) => document.querySelector(s)
const enc = new TextEncoder()
const dec = new TextDecoder()
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

const subtle = typeof crypto !== 'undefined' && crypto.subtle ? crypto.subtle : null

// ---------- 工具 ----------
function toB64(bytes) {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000)
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000))
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function fromB64(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4) s += '='
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
const concat = (a, b) => {
  const o = new Uint8Array(a.length + b.length)
  o.set(a)
  o.set(b, a.length)
  return o
}
function fmtBytes(n) {
  if (n < 1024) return n + ' B'
  const u = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1024; i++ } while (n >= 1024 && i < u.length - 1)
  return n.toFixed(1) + ' ' + u[i]
}
function makeSpeed() {
  let last = null, ema = 0
  return (bytes) => {
    const now = performance.now()
    if (!last) {
      last = { b: bytes, t: now }
      return 0
    }
    const dt = (now - last.t) / 1000
    if (dt >= 0.25) {
      const inst = (bytes - last.b) / dt
      ema = ema ? ema * 0.7 + inst * 0.3 : inst
      last = { b: bytes, t: now }
    }
    return ema
  }
}
function fmtEta(remainBytes, bps) {
  if (!bps || bps <= 0 || remainBytes <= 0) return ''
  const s = Math.ceil(remainBytes / bps)
  if (s < 60) return ` · 约 ${s} 秒`
  const m = Math.floor(s / 60), r = s % 60
  return m < 60 ? ` · 约 ${m} 分 ${r} 秒` : ` · 约 ${Math.floor(m / 60)} 时 ${m % 60} 分`
}
function fmtFpGrouped(fp) {
  return fp.replace(/(.{4})(?=.)/g, '$1 ')
}
function fmtFpDisplay(fp) {
  return fmtFpGrouped(fp.slice(0, 16)) + ' · ' + fmtFpGrouped(fp.slice(16))
}
function fmtFpShort(fp) {
  return '#' + fp.slice(0, 4) + '…' + fp.slice(-4)
}
const uiToast = (() => {
  let timer = null
  return (msg, cls = '', ms = 3200) => {
    const el = $('#toast')
    if (!el) return
    el.textContent = msg
    el.className = 'toast' + (cls ? ' ' + cls : '')
    el.hidden = false
    if (timer) clearTimeout(timer)
    timer = setTimeout(() => { el.hidden = true; timer = null }, ms)
  }
})()
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); return true } catch {}
  try {
    const ta = document.createElement('textarea')
    ta.value = t
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    ta.remove()
    return ok
  } catch { return false }
}
// 新鲜用户手势：UserActivation.isActive 是只读布尔属性（不是方法，调用会抛 TypeError），
// 且个别嵌入式 webview 的 userActivation 实现不完整。两处接收入口共用同一兜底。
function hasUserGesture() {
  try {
    return !!(navigator.userActivation && navigator.userActivation.isActive)
  } catch { return false }
}

// ---------- 主题切换（浅色 / 深色，跟随系统默认，偏好存 localStorage） ----------
const ICON_SUN = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
const ICON_MOON = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
function resolveTheme() {
  const saved = store.get('cipherlane-theme')
  if (saved === 'light' || saved === 'dark') return saved
  try { return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark' } catch { return 'dark' }
}
function applyTheme(theme) {
  const t = theme === 'light' ? 'light' : 'dark'
  document.documentElement.dataset.theme = t
  const btn = $('#theme-toggle')
  if (btn) {
    btn.innerHTML = t === 'light' ? ICON_MOON : ICON_SUN
    btn.title = t === 'light' ? '切换到深色主题' : '切换到浅色主题'
    btn.setAttribute('aria-label', btn.title)
  }
}

// ---------- 本次会话传输记录（纯内存，不落盘，关闭标签页即清空） ----------
const HISTORY_MAX = 30
const sessionHistory = []
function fmtClock(d = new Date()) {
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0')
}
function addHistory({ dir, label, size = 0, peer = null, text = null }) {
  sessionHistory.unshift({ dir, label, size, peer, text, time: fmtClock() })
  if (sessionHistory.length > HISTORY_MAX) sessionHistory.length = HISTORY_MAX
  renderHistory()
}
function renderHistory() {
  const wrap = $('#history-wrap')
  const list = $('#history-list')
  if (!wrap || !list) return
  wrap.hidden = sessionHistory.length === 0
  list.innerHTML = ''
  for (const it of sessionHistory) {
    const row = document.createElement('div')
    row.className = 'history-item'
    const tag = document.createElement('span')
    tag.className = 'history-tag' + (it.dir === 'in' ? ' in' : '')
    tag.textContent = it.dir === 'in' ? '接收' : '发送'
    const body = document.createElement('span')
    body.className = 'history-body'
    const peerPart = it.peer ? ` · ${it.peer}` : ''
    body.textContent = `${it.label}（${fmtBytes(it.size)}${peerPart}）`
    body.title = body.textContent
    const tm = document.createElement('span')
    tm.className = 'dim'
    tm.textContent = it.time
    row.append(tag, body, tm)
    if (typeof it.text === 'string' && it.text.length > 0) {
      const btn = document.createElement('button')
      btn.type = 'button'
      btn.className = 'btn history-copy'
      btn.textContent = '复制'
      btn.onclick = async () => {
        const ok = await copyText(it.text)
        btn.textContent = ok ? '已复制 ✓' : '失败'
        setTimeout(() => { btn.textContent = '复制' }, 1400)
      }
      row.appendChild(btn)
    }
    list.appendChild(row)
  }
}

// ---------- 纯 JS 标准 Store-ZIP 打包（零压缩直接拼接分片，保留子目录结构，避免移动端多文件下载被拦截） ----------
const CRC32_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let i = 0; i < 256; i++) {
    let c = i
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
    t[i] = c >>> 0
  }
  return t
})()
function crc32Parts(parts) {
  let crc = 0xffffffff
  for (const chunk of parts) {
    for (let i = 0; i < chunk.length; i++) crc = (crc >>> 8) ^ CRC32_TABLE[(crc ^ chunk[i]) & 0xff]
  }
  return (crc ^ 0xffffffff) >>> 0
}
function dedupZipPath(rawPath, seen) {
  let p = rawPath || 'file'
  if (!seen.has(p)) { seen.add(p); return p }
  const slash = p.lastIndexOf('/')
  const dir = slash >= 0 ? p.slice(0, slash + 1) : ''
  const base = slash >= 0 ? p.slice(slash + 1) : p
  const dot = base.lastIndexOf('.')
  const stem = dot > 0 ? base.slice(0, dot) : base
  const ext = dot > 0 ? base.slice(dot) : ''
  for (let n = 2; ; n++) {
    const cand = `${dir}${stem} (${n})${ext}`
    if (!seen.has(cand)) { seen.add(cand); return cand }
  }
}
// entries: [{ path: string, parts: Uint8Array[], size: number }] → Blob (application/zip) | null（超 ZIP32 上限时返回 null）
function buildZipBlob(entries) {
  if (!entries.length || entries.length > 0xffff) return null
  const now = new Date()
  const dosTime = ((now.getHours() & 31) << 11) | ((now.getMinutes() & 63) << 5) | ((now.getSeconds() >> 1) & 31)
  const dosDate = ((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()
  const out = []
  const central = []
  const seen = new Set()
  let offset = 0
  let cdSize = 0
  for (const e of entries) {
    const nameBytes = enc.encode(dedupZipPath(e.path, seen))
    const size = e.size >>> 0
    if (nameBytes.length > 0xffff || e.size > 0xffffffff || offset + 30 + nameBytes.length + e.size > 0xffffffff) {
      return null
    }
    const crc = crc32Parts(e.parts)
    const lh = new Uint8Array(30 + nameBytes.length)
    const lv = new DataView(lh.buffer)
    lv.setUint32(0, 0x04034b50, true) // PK\x03\x04
    lv.setUint16(4, 20, true)         // version needed 2.0
    lv.setUint16(6, 0x0800, true)     // UTF-8 filename flag
    lv.setUint16(8, 0, true)          // Store (no compression)
    lv.setUint16(10, dosTime, true)
    lv.setUint16(12, dosDate, true)
    lv.setUint32(14, crc, true)
    lv.setUint32(18, size, true)
    lv.setUint32(22, size, true)
    lv.setUint16(26, nameBytes.length, true)
    lv.setUint16(28, 0, true)
    lh.set(nameBytes, 30)
    out.push(lh)
    for (const part of e.parts) out.push(part)

    const ch = new Uint8Array(46 + nameBytes.length)
    const cv = new DataView(ch.buffer)
    cv.setUint32(0, 0x02014b50, true) // PK\x01\x02
    cv.setUint16(4, 20, true)         // version made by
    cv.setUint16(6, 20, true)         // version needed
    cv.setUint16(8, 0x0800, true)     // UTF-8
    cv.setUint16(10, 0, true)         // Store
    cv.setUint16(12, dosTime, true)
    cv.setUint16(14, dosDate, true)
    cv.setUint32(16, crc, true)
    cv.setUint32(20, size, true)
    cv.setUint32(24, size, true)
    cv.setUint16(28, nameBytes.length, true)
    cv.setUint16(30, 0, true)
    cv.setUint16(32, 0, true)
    cv.setUint16(34, 0, true)
    cv.setUint16(36, 0, true)
    cv.setUint32(38, 0, true)
    cv.setUint32(42, offset >>> 0, true)
    ch.set(nameBytes, 46)
    central.push(ch)
    cdSize += ch.length
    offset += lh.length + size
  }
  if (offset + cdSize + 22 > 0xffffffff) return null
  const eocd = new Uint8Array(22)
  const ev = new DataView(eocd.buffer)
  ev.setUint32(0, 0x06054b50, true)   // PK\x05\x06
  ev.setUint16(4, 0, true)
  ev.setUint16(6, 0, true)
  ev.setUint16(8, entries.length, true)
  ev.setUint16(10, entries.length, true)
  ev.setUint32(12, cdSize >>> 0, true)
  ev.setUint32(16, offset >>> 0, true)
  ev.setUint16(20, 0, true)
  for (const ch of central) out.push(ch)
  out.push(eocd)
  return new Blob(out, { type: 'application/zip' })
}

// ---------- 几何头像（avatar.js，单色相 Bauhaus 构图） ----------
const avatarSvg = (seed, size) => Avatar.svg(seed, size)

// ---------- 公钥指纹（TOFU：首次使用即信任，此后变化即警示） ----------
// SHA256 前 16 字节（128bit / 32 hex）十六进制，供双方人工口头比对；指纹不匹配 = 有人调包了公钥
function fpOf(pubB64) {
  const h = SHA256.hash(fromB64(pubB64)).subarray(0, 16)
  return Array.from(h, (b) => b.toString(16).padStart(2, '0')).join('')
}
const knownPubs = {
  load() { try { return JSON.parse(store.get('cipherlane-pubs') || '{}') } catch { return {} } },
  save(m) { store.set('cipherlane-pubs', JSON.stringify(m)) },
  // 人工核对后的重信（覆盖写）：以新公钥为基准，红条消除、后续不再重复弹确认。
  // 只有"我已核对"的显式确认路径可调用；轮询/首见仍走 seenPub（只记不覆盖）。
  remember(ip, pubB64) {
    const known = this.load()
    if (known[ip] === pubB64) return
    known[ip] = pubB64
    this.save(known)
  },
}
// TOFU 记录：首次见即记录；已记录时返回是否与本次公钥一致（不覆盖旧记录）
function seenPub(ip, pubB64) {
  const known = knownPubs.load()
  if (!known[ip]) {
    known[ip] = pubB64
    knownPubs.save(known)
    return true
  }
  return known[ip] === pubB64
}

// ---------- 分片位置绑定（协议 v2）：AAD = UTF-8("cipherlane/chunk/v2|" + room + "|" + index) ----------
// 与 cli.rs 的构造必须逐字节一致；index 十进制无补零。旧发送端（meta.v=1）不带 AAD。
function chunkAAD(room, index) {
  return enc.encode('cipherlane/chunk/v2|' + room + '|' + index)
}
// 协议 v3 邀请预览 AAD（与数据分片密钥、AAD 双重域隔离）
function hintAAD(room) {
  return enc.encode('cipherlane/hint/v3|' + room)
}

// ---------- 加密层（AES-GCM，双路径） ----------
// 密钥按次传输经参数传递（不做全局状态：同页并发收发会互相污染对方的密钥）
async function sealWith(rawKey, pt, aad) {
  if (subtle) {
    const k = await subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt', 'decrypt'])
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const params = { name: 'AES-GCM', iv }
    if (aad) params.additionalData = aad
    const ct = new Uint8Array(await subtle.encrypt(params, k, pt))
    return concat(iv, ct)
  }
  return AESGCM.seal(rawKey, pt, aad)
}
async function unsealWith(rawKey, packed, aad) {
  if (subtle) {
    const k = await subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt', 'decrypt'])
    const iv = packed.subarray(0, 12)
    const ct = packed.subarray(12)
    const params = { name: 'AES-GCM', iv, ...(aad ? { additionalData: aad } : {}) }
    return new Uint8Array(await subtle.decrypt(params, k, ct))
  }
  return AESGCM.open(rawKey, packed, aad)
}
// ---------- 加密 RPC：分片加解密走 Worker 池（不卡进度条、多核并行），不可用/崩溃回退主线程 ----------
const cryptoRPC = (() => {
  let pool = null // null=未初始化；[]=不可用（回退主线程）
  const pending = new Map()
  let seq = 0
  let next = 0
  function ensure() {
    if (pool !== null) return pool
    try {
      // 纯 JS AES 路径（明文 http 非安全上下文）单 worker 仅 ~8MB/s，多核池线性提速
      const n = Math.max(1, Math.min(4, navigator.hardwareConcurrency || 2))
      const ws = []
      const onmessage = (e) => {
        const p = pending.get(e.data.id)
        if (!p) return
        pending.delete(e.data.id)
        if (e.data.ok) p.resolve(new Uint8Array(e.data.data))
        else p.reject(new Error(e.data.error || 'crypto worker error'))
      }
      for (let k = 0; k < n; k++) {
        const w = new Worker('/crypto-worker.js')
        w.onmessage = onmessage
        w.onerror = () => {
          // 任一 worker 异常即整池退役（脚本加载失败等通常全员失败），回退主线程
          for (const x of ws) { try { x.terminate() } catch {} }
          pool = []
          for (const p of pending.values()) p.reject(new Error('crypto worker 异常'))
          pending.clear()
        }
        ws.push(w)
      }
      pool = ws
    } catch { pool = [] }
    return pool
  }
  async function call(op, key, data, aad) {
    const ws = ensure()
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data)
    const fallback = () => (op === 'seal' ? sealWith(key, bytes, aad) : unsealWith(key, bytes, aad))
    if (!ws.length) return fallback()
    const w = ws[next++ % ws.length] // 轮转分发：各分片相互独立，无需保序
    // aad 以 ArrayBuffer 传给 worker（可能为 null）；构造器输入保证视图覆盖整个 buffer
    const aadBuf = aad
      ? (aad.byteOffset === 0 && aad.byteLength === aad.buffer.byteLength ? aad.buffer : aad.slice().buffer)
      : null
    try {
      return await new Promise((resolve, reject) => {
        const id = ++seq
        pending.set(id, { resolve, reject })
        // 输入不 transfer（保留主线程副本供回退），输出由 worker 零拷贝回传
        w.postMessage({ id, op, key, data: bytes, aad: aadBuf })
      })
    } catch (e) {
      if (pool !== null && pool.length === 0) return fallback() // 池已退役（onerror 已重置 pool）
      throw e
    }
  }
  return call
})()
const sealRPC = (key, pt, aad) => cryptoRPC('seal', key, pt, aad)
const unsealRPC = (key, packed, aad) => cryptoRPC('unseal', key, packed, aad)

// ack 密钥凭证：SHA256(key ‖ 标签 ‖ 房间号)。无密钥者算不出、服务器只转存不验证，
// 发送方取回后本地比对即可分辨伪造 ack（与 cli.mjs 的 node:crypto 构造逐字节一致）
function ackProofOf(key, room) {
  const bytes = concat(key, enc.encode('cipherlane/ack/v1|' + room))
  return Array.from(SHA256.hash(bytes), (b) => b.toString(16).padStart(2, '0')).join('')
}

// ---------- API ----------
// 带超时的 fetch：连接"停滞"（既不返回也不报错）时中断重连，而非无限挂起。
// 只对超时重试；快速失败（拒连等）与用户取消原样上抛。
async function fetchT(url, opts, ms) {
  const ctl = new AbortController()
  const follow = () => ctl.abort()
  if (opts.signal) {
    if (opts.signal.aborted) throw new DOMException('Aborted', 'AbortError')
    opts.signal.addEventListener('abort', follow)
  }
  const timer = setTimeout(() => ctl.abort(new DOMException('timeout', 'TimeoutError')), ms)
  try {
    return await fetch(url, { ...opts, signal: ctl.signal })
  } finally {
    clearTimeout(timer)
    if (opts.signal) opts.signal.removeEventListener('abort', follow)
  }
}
// 统一 API 超时：服务端卡住时不再无限挂起（心跳/轮询会不断叠加连接）。
// 默认 10s，调用方可传第三参覆盖（如长轮询 35s）。
async function api(path, opts = {}, ms = 10_000) {
  const r = await fetchT(path, opts, ms)
  if (!r.ok) {
    const e = new Error((await r.json().catch(() => ({}))).error || r.status)
    e.status = r.status
    throw e
  }
  return r
}
// 瞬时网络错误重试退避（抗移动 Wi-Fi / 热点 1~3 秒闪断）：
// postChunk 有幂等 X-Chunk-Seq、续传 getChunk 有 X-Resume 只读回放，重试安全；
// 设备直发 getChunk 若服务端已消费则会返回明确 410 快速报错，绝不静默损坏。
const NET_RETRY_MS = [600, 1500, 3000]
// seq = 分片全局序号（0=元信息，数据片从 1 连续）。X-Chunk-Seq 用于幂等重投：
// 超时/429/瞬时断网重试复用同一 seq，服务端可识别"已收下但响应丢失"的重复投递；409 = 服务端
// 计数与客户端不一致（out-of-order），必须明确报错让用户重发，绝不能隐式重排。
async function postChunk(room, token, bytes, seq, signal) {
  let netErrs = 0
  for (;;) {
    let r
    try {
      r = await fetchT(`/api/rooms/${room}/chunk`, {
        method: 'POST',
        headers: {
          'X-Room-Token': token,
          ...(seq === undefined || seq === null ? {} : { 'X-Chunk-Seq': String(seq) }),
        },
        body: bytes,
        signal,
      }, 30_000)
      netErrs = 0
    } catch (e) {
      if (signal && signal.aborted) throw new Error('已取消')
      if (e && e.name === 'TimeoutError') { await sleep(500); continue } // 连接停滞:重连重投(同一 seq)
      if (netErrs < NET_RETRY_MS.length) { await sleep(NET_RETRY_MS[netErrs++]); continue }
      throw e
    }
    if (r.status === 409) {
      // out-of-order:服务端已收序号与本次不一致。绝不隐式重排(会让后续分片全部错位)。
      let detail = ''
      try { detail = (await r.json()).error || '' } catch {}
      throw new Error('服务器分片计数不同步，请重新发送' + (detail ? `（${detail}）` : ''))
    }
    if (r.status === 429) {
      await sleep(250) // 背压：接收方还没跟上（重投同一 seq）
      continue
    }
    if (!r.ok) throw new Error('发送失败 ' + r.status)
    return (await r.json()).index
  }
}
let chunkReqSeq = 0
async function getChunk(room, i, signal, resumable = true) {
  let netErrs = 0
  for (;;) {
    // 分片一次性消费：URL 带唯一序号 + cache:'no-store'，确保并发同序号请求
    // 各自独立到达服务器（否则浏览器/代理可能合并 in-flight 请求，把同一份
    // 响应发给两个等待者，绕过服务端的先到先得语义）
    let r
    try {
      // 超时给足长轮询余量（服务端 25s 到期返回 408 后客户端本就重试）
      // 仅链接模式带 X-Resume（可续传/只读回放）；设备直发不续传，走经典取走即焚
      const headers = resumable ? { 'X-Resume': '1' } : {}
      r = await fetchT(`/api/rooms/${room}/chunk?i=${i}&n=${chunkReqSeq++}`, { signal, cache: 'no-store', headers }, 35_000)
      netErrs = 0
    } catch (e) {
      if (signal && signal.aborted) throw new Error('已取消')
      if (e && e.name === 'TimeoutError') continue // 连接停滞:重连再等
      if (netErrs < NET_RETRY_MS.length) { await sleep(NET_RETRY_MS[netErrs++]); continue }
      throw e
    }
    if (r.status === 408) continue // 长轮询到期，立刻重试继续等
    if (r.status === 429) { await sleep(500); continue } // 并发长轮询上限:稍候重试
    if (r.status === 409) throw new Error('此链接正被另一个接收方使用')
    if (r.status === 404) throw new Error('链接无效或已过期')
    if (r.status === 410) throw new Error('此链接已被使用、已过期，或发送方已中断')
    if (!r.ok) throw new Error('网络错误 ' + r.status)
    return new Uint8Array(await r.arrayBuffer())
  }
}

// ---------- 流水线（收发共用）----------
// 明文 http 是非安全上下文，没有 crypto.subtle，加解密走纯 JS AES：单片（1MiB）约 60ms，
// 而加解密 worker 是一个池子，多让几片同时在途就多几个 worker 干活。此前的调用方式一次只
// 等一片，4 个 worker 里只有 1 个在干活（实测纯 JS 接收约 16MiB/s）。下面两个流水线各保持
// PIPE_DEPTH 路"准备"在途：下一片的加解密与本片的写盘/投递重叠（实测接收约 32MiB/s）。
// 取 3 而不是 4，卡在浏览器的 HTTP/1.1 每主机 6 条连接上限上：同一个浏览器里同时开发送页
// 与接收页时，接收页 3 路预取（等还没投递的分片时是挂起的长轮询）+ 接收页 1 条邀请长轮询
// + 发送页 1 条邀请长轮询 + 发送页 1 条分片投递 = 6，正好用满。取 4 时发送页的投递请求
// 排在队尾永远发不出去，而那些长轮询又在等它投递的分片——开头就死锁（实测，100% 复现）。
const PIPE_DEPTH = 3
// 断点检查点粒度（片）：每收这么多片持久化一次，崩溃后最多重拉这么多。
const PERSIST_EVERY = 8

// 接收流水线：返回 next()，按序 resolve 第 from … from+count-1 片的明文，排空后 resolve null。
// 网络预取掩盖无线网往返（服务端支持按序号乱序拉取；串行"拉一片等一片"每片空转一个 RTT），
// 字节一到就在 worker 里开始解密。GCM 验签失败会在 await nextPt() 处抛出。
function chunkStream(room, key, signal, useAAD, from, count, resumable = true) {
  const queue = []
  let k = from
  const end = from + count
  const pump = () => {
    while (queue.length < PIPE_DEPTH && k < end) {
      const i = k++
      const p = getChunk(room, i, signal, resumable)
        .then((packed) => unsealRPC(key, packed, useAAD ? chunkAAD(room, i) : null))
      p.catch(() => {}) // 未消费的预取在中断/失败时不成为 unhandledrejection
      queue.push(p)
    }
  }
  return async () => {
    pump()
    if (!queue.length) return null
    const p = queue.shift()
    pump() // 调用方写盘期间保持预取满员（本片的网络请求已经结束，不占连接）
    return p
  }
}

// 发送流水线：make 对每一项做可并行的准备（读切片 + 加密），consume 按原序等待结果并投递。
// 准备阶段的失败只在轮到它时才抛出：之前的分片照常投完，之后的不再开始。
async function orderedPipeline(items, make, consume) {
  const queue = []
  let next = 0
  const pump = () => {
    while (queue.length < PIPE_DEPTH && next < items.length) {
      const p = make(items[next], next)
      p.catch(() => {}) // 未被消费的准备步骤失败时不成为 unhandledrejection
      queue.push(p)
      next++
    }
  }
  for (let i = 0; i < items.length; i++) {
    pump()
    const ready = queue.shift() // 先出队再等待，等待与投递期间其余项继续准备
    pump()
    await consume(await ready, i)
  }
}

// ---------- 断点续传记录（IndexedDB,零依赖;明文 http 下同样可用） ----------
// 链接模式接收方的进度:done = 已持久化的最后数据分片序号(0 = 尚无);
// FSA 模式存目录内文件句柄(可结构化克隆),内存模式把已收到的分片存进 IDB(磁盘支撑)。
// 键布局（同一个 object store）：
//   <room>             断点记录：mode / done / meta / handle / segments（不含分片本体）
//   <room>#<8 位段号>   内存模式的一段分片（每段 PERSIST_EVERY 片，按段追加）
// 旧布局把"到目前为止的全部分片"内嵌在断点记录里、每个检查点整条重写，耗时随文件大小平方
// 增长（实测内存模式 400MiB：57s，关掉断点只要 5s）。现在每个检查点只追加新落定的一段。
const resumeDB = (() => {
  const open = () => new Promise((res, rej) => {
    const rq = indexedDB.open('cipherlane-resume', 1)
    rq.onupgradeneeded = () => rq.result.createObjectStore('transfers')
    rq.onsuccess = () => res(rq.result)
    rq.onerror = () => rej(rq.error)
  })
  const tx = async (mode, fn) => {
    try {
      const db = await open()
      return await new Promise((res, rej) => {
        const t = db.transaction('transfers', mode)
        const r = fn(t.objectStore('transfers'))
        t.oncomplete = () => { res(r && r.result); db.close() }
        // 事务失败会依次触发 error 与 abort；个别中止路径只有 abort——两者都要接住，
        // 否则这个 await 永远不返回，整条接收流水线就停在检查点上
        t.onerror = () => { rej(t.error); db.close() }
        t.onabort = () => { rej(t.error || new Error('IDB 事务中止')); db.close() }
      })
    } catch { return undefined } // IDB 不可用(隐私模式等)→ 静默退化为不可续传
  }
  const segRange = (room) => IDBKeyRange.bound(`${room}#`, `${room}#￿`) // 段键定长补零：字典序 = 段号序
  const isRoomKey = (k) => typeof k === 'string' && !k.includes('#') // 断点记录的键就是房间号本身；段键一定带 '#'
  return {
    get: (room) => tx('readonly', (st) => st.get(room)),
    set: (room, rec) => tx('readwrite', (st) => st.put(rec, room)),
    // 追加第 n 段分片并更新断点记录（同一事务：要么都落盘，要么都不）
    append: (room, rec, n, parts) => tx('readwrite', (st) => {
      st.put({ parts }, `${room}#${String(n).padStart(8, '0')}`)
      st.put(rec, room)
    }),
    parts: async (room) => {
      const segs = await tx('readonly', (st) => st.getAll(segRange(room)))
      return Array.isArray(segs) ? segs.flatMap((s) => s.parts || []) : null
    },
    // 删除断点记录及其全部分片段（按键区间，不必知道段数；旧布局的单条记录一并覆盖）
    del: (room) => tx('readwrite', (st) => { st.delete(room); st.delete(segRange(room)) }),
    rooms: async () => {
      const keys = await tx('readonly', (st) => st.getAllKeys())
      return Array.isArray(keys) ? keys.filter(isRoomKey) : []
    },
  }
})()

// 启动时清理永远续不上的断点记录：房间已不在服务器上（空闲清扫 / 发送方已删 / 服务器重启过）
// 的记录再也不会被用到，却一直占着 IndexedDB——内存模式下那就是已下载的那部分文件。
// 只在服务器明确回答 no-room 时删除；服务器不可达时原样保留。
async function pruneResumeRecords() {
  for (const room of await resumeDB.rooms()) {
    try {
      const r = await fetchT(`/api/rooms/${room}/state`, {}, 10_000)
      if (r.status === 404 && (await r.json()).error === 'no-room') await resumeDB.del(room)
    } catch { /* 服务器不可达：保留 */ }
  }
}

// progress 上报(可续传模式):滞后一片提交(同 CLI 语义);旧服务器 404 → 静默禁用
const progressPost = (() => {
  const dead = new Set()
  return (room, through) => {
    if (dead.has(room)) return
    fetchT(`/api/rooms/${room}/progress`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ through }),
    }, 10_000).then((r) => { if (r.status === 404 || r.status === 409) dead.add(room) }).catch(() => {})
  }
})()

// ---------- 应用内确认弹窗(替代原生 confirm) ----------
// 破坏性操作的默认焦点在"取消"(回车不会误确认),Esc/点遮罩 = 取消；Tab 焦点陷阱 + 关闭还原焦点
function uiConfirm({ title, body, okText = '确定', danger = false }) {
  return new Promise((resolve) => {
    const mask = $('#modal-mask')
    const ok = $('#modal-ok')
    const cancel = $('#modal-cancel')
    const prevFocus = document.activeElement
    $('#modal-title').textContent = title
    $('#modal-body').textContent = body
    ok.textContent = okText
    ok.className = 'btn' + (danger ? ' danger' : ' primary')
    mask.hidden = false
    cancel.focus()
    let done = false
    const close = (v) => {
      if (done) return
      done = true
      mask.hidden = true
      ok.onclick = cancel.onclick = null
      mask.onclick = null
      document.removeEventListener('keydown', onKey)
      try { if (prevFocus && typeof prevFocus.focus === 'function') prevFocus.focus() } catch {}
      resolve(v)
    }
    const onKey = (e) => {
      if (e.key === 'Escape') { close(false); return }
      if (e.key === 'Tab') {
        e.preventDefault()
        ;(document.activeElement === cancel ? ok : cancel).focus()
      }
    }
    ok.onclick = () => close(true)
    cancel.onclick = () => close(false)
    mask.onclick = (e) => { if (e.target === mask) close(false) }
    document.addEventListener('keydown', onKey)
  })
}

// ---------- 视图 ----------
function showView(name) {
  for (const v of ['landing', 'send', 'recv']) $('#view-' + v).hidden = v !== name
  if (name === 'landing') {
    // 清掉残留的接收链接(#ROOM.KEY):避免复制地址栏带出过期链接;replaceState 不触发 hashchange
    if (location.hash.length > 1) history.replaceState(null, '', location.pathname)
    // 立即刷新设备列表(不等 5s 心跳);补画收发期间到达的邀请
    // (pollOffers 在非首页时有意跳过渲染,返回时在此补上)
    refreshDevices()
    renderIncoming()
  }
}
const setBar = (id, pct, instant = false) => {
  const el = $('#' + id)
  const clamped = Math.max(0, Math.min(1, pct))
  el.classList.toggle('instant', instant || clamped === 0 || clamped >= 1)
  el.style.width = (clamped * 100).toFixed(1) + '%'
}
const setStatus = (id, text, cls) => {
  const el = $('#' + id)
  el.textContent = text
  el.className = 'status' + (cls ? ' ' + cls : '')
}

// ---------- 设备身份 / 在线状态 ----------
function guessName() {
  const ua = navigator.userAgent
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android'
    : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS X/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux' : '未知系统'
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera'
    : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox'
    : /Safari\//.test(ua) ? 'Safari' : '浏览器'
  return br + ' · ' + os
}
const store = {
  get(k) { try { return localStorage.getItem(k) } catch { return null } },
  set(k, v) { try { localStorage.setItem(k, v) } catch {} },
}

// X25519 长期身份密钥（本浏览器唯一；localStorage 不可用时退化为内存）
const identity = (() => {
  const saved = store.get('cipherlane-sk')
  if (saved) {
    try {
      const sk = fromB64(saved)
      if (sk.length === 32) return { sk, pk: X25519.publicFromSecret(sk) }
    } catch {}
  }
  const kp = X25519.genKey()
  store.set('cipherlane-sk', toB64(kp.sk))
  return kp
})()

const my = {
  name: store.get('cipherlane-name') || guessName(),
  ip: null,
  secret: store.get('cipherlane-secret') || null, // 存 localStorage：同浏览器多标签共享，避免互踩轮换
}

// 设备密钥在同源标签页之间经 localStorage 共享，而服务端一个 IP 只认最后一次注册的密钥：
// 别的标签页刚重新注册过，本页内存里的旧值就失效了（/api/offers 回 401）。此时若各自清空
// 重注册，两边会互相把对方踢下线、无休止地轮换（实测同一地址 32 秒内被重注册 12 次）。
// 所以收到 401 先采用共享存储里的最新值，它也不行才真的重注册。返回本次是否发生了变化。
function adoptSharedSecret() {
  const shared = store.get('cipherlane-secret')
  if (!shared) return false
  const changed = shared !== my.secret
  my.secret = shared
  return changed
}
let selectedIp = null       // 设备直发的目标
let deviceCache = []        // 最近一次设备列表

// 心跳防重入：上一次请求未完成（服务端卡住）时跳过本次 5s tick，避免每 5s 叠加一条
// 挂起连接、最终耗尽浏览器同源连接池（≤6 条）导致整页所有请求排队。
let heartbeatInFlight = false
let hbFailStreak = 0
let renderedMeIp = null

function syncMeCard() {
  if (!my.ip) return
  if (renderedMeIp !== my.ip) {
    renderedMeIp = my.ip
    $('#me-avatar').innerHTML = avatarSvg(my.ip, 36)
    $('#me-ip').textContent = my.ip
  }
  const fpEl = $('#me-fp')
  if (!fpEl.textContent) {
    fpEl.textContent = '#' + fpOf(toB64(identity.pk))
    fpEl.title = '点击复制本机公钥指纹（对方设备卡上显示的应与此一致）'
  }
}

async function refreshLanHint() {
  try {
    const j = await (await fetchT('/api/version', {}, 5_000)).json()
    LAN_HINT = j.lan || null
    LAN_LIST = parseLanList(j.lans)
  } catch {}
}

async function heartbeat() {
  if (heartbeatInFlight) return
  heartbeatInFlight = true
  try {
    const r = await api('/api/presence', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(my.secret ? { 'X-Device-Secret': my.secret } : {}),
      },
      body: JSON.stringify({ name: my.name, pub: toB64(identity.pk) }),
    })
    const j = await r.json()
    const ipChanged = my.ip !== j.ip
    const wasOffline = hbFailStreak >= 2
    hbFailStreak = 0
    $('#offline-banner').hidden = true
    my.ip = j.ip
    my.secret = j.secret
    store.set('cipherlane-secret', j.secret)
    syncMeCard()
    if (wasOffline || ipChanged || !LAN_HINT) refreshLanHint()
  } catch {
    hbFailStreak++
    if (hbFailStreak >= 2) $('#offline-banner').hidden = false
  } finally { heartbeatInFlight = false }
}

// 设备列表刷新：同样防重入（5s 心跳 + showView 都会触发），并带超时
let devicesInFlight = false
async function refreshDevices() {
  if (devicesInFlight) return
  devicesInFlight = true
  try {
    const j = await (await fetchT('/api/devices', {}, 10_000)).json()
    deviceCache = j.devices || []
    renderDevices()
  } catch {} finally { devicesInFlight = false }
}

let deviceFilter = '' // 设备搜索:名称 / IP 子串,空 = 全部

let deviceSig = '' // 已渲染设备列表签名：相同则跳过 DOM 重建（5s 心跳不再清空卡片/丢焦点）

// 扫码直达自动选中目标（/?to=<ip>）：读入后立即从地址栏剥离，保持收藏 URL 干净；不跳过 TOFU
let pendingSelectIp = null
let pendingSelectDeadline = 0
;(() => {
  try {
    const params = new URLSearchParams(location.search)
    const to = (params.get('to') || '').trim()
    if (params.has('to')) {
      if (/^[0-9a-fA-F:.]{2,45}$/.test(to)) {
        pendingSelectIp = to
        pendingSelectDeadline = Date.now() + 20_000
      }
      params.delete('to')
      const qs = params.toString()
      const clean = location.pathname + (qs ? '?' + qs : '') + location.hash
      history.replaceState(null, '', clean)
    }
  } catch {}
})()

// 首页「扫码访问」弹窗状态
let qrModalOpen = false
let qrBaselineIps = new Set()
let qrPollTimer = null
function updateQrModalLive(allOthers) {
  if (!qrModalOpen) return
  const el = $('#qr-modal-live')
  if (!el) return
  const joined = allOthers.filter((d) => !qrBaselineIps.has(d.ip))
  el.hidden = false
  if (joined.length) {
    el.className = 'qr-modal-live ok'
    const names = joined.map((d) => d.name || d.ip).join('、')
    el.textContent = `✓ 新设备已上线：${names}（可关闭窗口开始传输）`
  } else {
    el.className = 'qr-modal-live dim'
    el.textContent = allOthers.length
      ? `当前其他在线设备：${allOthers.length} 台（等待新设备扫码加入…）`
      : '等待手机扫码加入在线设备列表…'
  }
}

function renderDevices() {
  const wrap = $('#devices-wrap')
  const box = $('#devices')
  // 按名称本地化排序(zh 拼序,中英混排稳定):首见顺序无规律,设备多了找不到了
  const collator = new Intl.Collator('zh', { numeric: true, sensitivity: 'base' })
  const all = deviceCache.filter((d) => d.ip !== my.ip)
  updateQrModalLive(all)
  // 扫码直达自动选中（单次消费；之后用户可自由切换/取消）
  if (pendingSelectIp) {
    if (Date.now() > pendingSelectDeadline || (my.ip && pendingSelectIp === my.ip)) {
      pendingSelectIp = null
    } else {
      const hit = all.find((d) => d.ip === pendingSelectIp)
      if (hit) {
        selectedIp = hit.ip
        pendingSelectIp = null
        uiToast(`已自动选中 ${hit.name || hit.ip}`, 'ok', 2600)
      }
    }
  }
  const kw = deviceFilter.trim().toLowerCase()
  const others = (kw
    ? all.filter((d) => (d.name || '').toLowerCase().includes(kw) || d.ip.includes(kw))
    : all
  ).sort((a, b) => collator.compare(a.name || '', b.name || '') || (a.ip < b.ip ? -1 : 1))
  if (selectedIp && !all.some((d) => d.ip === selectedIp)) selectedIp = null
  // 公钥变更检测（TOFU）：首见公钥记档（对全部设备，含被过滤的）；之后不一致则持续警示且不覆盖记录
  const known = knownPubs.load()
  let dirty = false
  for (const d of all) {
    if (!known[d.ip] || known[d.ip] === d.pub) { if (known[d.ip] !== d.pub) { known[d.ip] = d.pub; dirty = true } }
  }
  if (dirty) knownPubs.save(known)
  // 差量渲染签名：覆盖一切影响 DOM 的输入（排序后设备的 ip/name/pub、公钥变化标记、
  // 选中项、搜索词）。搜索框显隐/计数/空态均由这些派生，签名相同 = DOM 已最新。
  const sig = [
    my.ip || '', // 自身 IP 变化会改变“排除自己”的过滤结果
    selectedIp || '',
    deviceFilter,
    all.length,
    others.length,
    others.map((d) => `${d.ip}\u0000${d.name || ''}\u0000${d.pub}\u0000${known[d.ip] && known[d.ip] !== d.pub ? '1' : '0'}`).join('\n'),
  ].join('\u0001')
  if (sig === deviceSig && box.childElementCount) {
    // 数据未变：不重建，键盘焦点/横滑位置/悬停状态全部保留；仅补一次布局相关的横滑提示
    requestAnimationFrame(() => wrap.classList.toggle('scrollable', box.scrollWidth > box.clientWidth + 8))
    return
  }
  deviceSig = sig
  const scrollLeft = box.scrollLeft // 心跳刷新/选中重渲染不打断横滑位置
  box.innerHTML = ''
  // 搜索框只在设备多时出现(>6 台),少设备时它是噪音
  $('#device-search').hidden = all.length <= 6
  $('#devices-count').textContent = others.length
    ? kw ? `· ${others.length}/${all.length} 台` : `· ${others.length} 台在线`
    : ''
  const empty = $('#devices-empty')
  empty.hidden = all.length > 0 && others.length > 0
  if (all.length > 0 && others.length === 0) empty.textContent = `没有匹配「${deviceFilter.trim()}」的设备`
  else empty.textContent = '同一局域网的设备打开本页后会出现在这里；点击选中即可直发，无需传递链接。'
  const CHECK_SVG = '<svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3.2 8.5 6.5 11.8 12.8 4.6"/></svg>'
  for (const d of others) {
    const changed = known[d.ip] && known[d.ip] !== d.pub
    const fullFp = fpOf(d.pub)
    const nameTxt = d.name || '未命名设备'
    const card = document.createElement('button')
    card.type = 'button'
    card.className = 'device' + (d.ip === selectedIp ? ' selected' : '') + (changed ? ' fp-changed' : '')
    card.setAttribute('aria-pressed', d.ip === selectedIp ? 'true' : 'false')
    card.title = changed
      ? `${nameTxt} (${d.ip}) · ⚠ 公钥已变化\n新安全码：${fmtFpDisplay(fullFp)}`
      : `${nameTxt} (${d.ip})\n完整安全码：${fmtFpDisplay(fullFp)}`
    card.innerHTML = `${avatarSvg(d.ip, 36)}<span class="d-body"><span class="d-name"></span><span class="d-ip"></span><span class="d-fp${changed ? ' warn' : ''}"></span></span><span class="d-check" aria-hidden="true">${CHECK_SVG}</span>`
    card.querySelector('.d-name').textContent = nameTxt
    card.querySelector('.d-ip').textContent = d.ip
    card.querySelector('.d-fp').textContent = changed ? '⚠ 公钥已变化' : fmtFpShort(fullFp)
    card.onclick = () => {
      pendingSelectIp = null
      selectedIp = selectedIp === d.ip ? null : d.ip
      renderDevices()
    }
    box.appendChild(card)
  }
  box.scrollLeft = scrollLeft
  requestAnimationFrame(() => wrap.classList.toggle('scrollable', box.scrollWidth > box.clientWidth + 8))
  updateModeHint()
}

// 设备搜索:输入即过滤;回车选中(唯一/首个)匹配
{
  const input = $('#device-search')
  input.oninput = () => { deviceFilter = input.value; renderDevices() }
  input.onkeydown = (e) => {
    if (e.key !== 'Enter') return
    const kw = deviceFilter.trim().toLowerCase()
    const hit = deviceCache.find((d) => d.ip !== my.ip && kw && (
      (d.name || '').toLowerCase().includes(kw) || d.ip.includes(kw)))
    if (hit) { selectedIp = hit.ip; renderDevices(); input.blur() }
  }
}
// 桌面滚轮在该行上转横向滚动(触摸设备天然横滑,无需处理)
$('#devices').addEventListener('wheel', (e) => {
  const box = e.currentTarget
  if (box.scrollWidth <= box.clientWidth) return
  e.preventDefault()
  box.scrollLeft += e.deltaY + e.deltaX
}, { passive: false })

function selectedDevice() {
  return deviceCache.find((d) => d.ip === selectedIp && d.ip !== my.ip) || null
}
function updateModeHint() {
  const dev = selectedDevice()
  $('#mode-hint').innerHTML = dev
    ? `发送目标：<b></b>（点击设备卡片可取消）`
    : `未选设备 → 生成接收链接。在页面任意位置 <code>Ctrl+V</code> 可直接粘贴发送。`
  if (dev) {
    const b = $('#mode-hint').querySelector('b')
    b.textContent = (dev.name || '未命名设备') + ' (' + dev.ip + ')'
  }
  const bar = $('#selected-target')
  if (!bar) return
  bar.hidden = !dev
  if (!dev) return
  const known = knownPubs.load()
  const changed = !!(known[dev.ip] && known[dev.ip] !== dev.pub)
  const fullFp = fpOf(dev.pub)
  bar.classList.toggle('warn', changed)
  $('#st-name').textContent = dev.name || '未命名设备'
  $('#st-ip').textContent = dev.ip
  $('#st-fp-label').textContent = changed ? '⚠ 公钥已变化 · 新安全码' : '安全码'
  const fpEl = $('#st-fp')
  fpEl.textContent = fmtFpDisplay(fullFp)
  fpEl.onclick = async () => {
    const ok = await copyText('#' + fullFp)
    uiToast(ok ? `已复制对方指纹：${fmtFpDisplay(fullFp)}` : '复制指纹失败', ok ? 'ok' : 'err', 4000)
  }
  $('#st-clear').onclick = () => {
    pendingSelectIp = null
    selectedIp = null
    renderDevices()
  }
}

// ---------- 收到的邀请 ----------
const incomingOffers = new Map() // id → offer
// 本地已处理（已接受 / 已拒绝）的邀请墓碑集：防止在途的 GET /api/offers 旧快照把刚点过的邀请复活回首页
const handledOffers = new Set()
function markOfferHandled(id) {
  if (!id) return
  handledOffers.add(id)
  if (handledOffers.size > 200) handledOffers.delete(handledOffers.values().next().value)
}

function renderIncoming() {
  const wrap = $('#incoming-wrap')
  const box = $('#incoming')
  wrap.hidden = incomingOffers.size === 0
  // 差量对账 DOM：保留仍在列表中的邀请卡片，避免新邀请到达时丢失点击或重复解密已有预览
  for (const el of [...box.children]) {
    const id = el.dataset.offerId
    if (!id || !incomingOffers.has(id)) el.remove()
  }
  const existing = new Set([...box.children].map((el) => el.dataset.offerId))
  for (const o of incomingOffers.values()) {
    if (existing.has(o.id)) continue
    const card = document.createElement('div')
    card.className = 'offer'
    card.dataset.offerId = o.id
    card.innerHTML = `${avatarSvg(o.from.ip || '?', 40)}
      <div class="o-body">
        <div class="o-title"><b class="o-name"></b><span class="o-ip"></span><span class="o-fp dim"></span></div>
        <div class="o-preview dim"></div>
        <div class="o-fp-warn err" hidden></div>
        <div class="o-error err" hidden></div>
      </div>
      <div class="o-actions">
        <button type="button" class="btn primary o-accept">接受</button>
        <button type="button" class="btn o-reject">拒绝</button>
      </div>`
    card.querySelector('.o-name').textContent = o.from.name || '未知设备'
    card.querySelector('.o-ip').textContent = ' @ ' + (o.from.ip || '?')
    const oFp = card.querySelector('.o-fp')
    oFp.textContent = '#' + fpOf(o.pub)
    oFp.title = '发送方公钥指纹'
    card.querySelector('.o-preview').textContent = '正在解密预览…'
    const acceptBtn = card.querySelector('.o-accept')
    acceptBtn.disabled = true // 预览解密成功后才可接受
    previewOffer(o, card).then(() => { if (o._ready) acceptBtn.disabled = false })
    acceptBtn.onclick = () => acceptOffer(o)
    card.querySelector('.o-reject').onclick = () => rejectOffer(o)
    box.appendChild(card)
  }
}

// 用会话密钥解密邀请预览（文件名 / 大小 / 类型），服务器全程只见密文
// 协议 v3（带 eph）：独立 hintKeyV3 + hintAAD，接受后再协商双向临时密钥 EE；无 eph 时兼容旧发送端 v1
async function previewOffer(o, card) {
  try {
    const theirPub = fromB64(o.pub)
    let info
    if (o.eph) {
      const senderEph = fromB64(o.eph)
      const sharedSS = X25519.dh(identity.sk, theirPub)
      const sharedES = X25519.dh(identity.sk, senderEph)
      const hKey = X25519.hintKeyV3(sharedSS, sharedES, theirPub, identity.pk, senderEph, o.room)
      info = JSON.parse(dec.decode(await unsealWith(hKey, fromB64(o.hint), hintAAD(o.room))))
      o._v3 = { sharedSS, sharedES, theirPub, senderEph }
      o._ready = true
    } else {
      const key = X25519.sessionKey(X25519.dh(identity.sk, theirPub), theirPub, identity.pk, o.room)
      info = JSON.parse(dec.decode(await unsealWith(key, fromB64(o.hint))))
      o._key = key
      o._ready = true
    }
    // TOFU：首次见记录；与记录不一致则持续警示，且接受前必须二次确认
    const same = seenPub(o.from.ip, o.pub)
    o._fpChanged = !same
    if (!same) {
      const warn = card.querySelector('.o-fp-warn')
      warn.hidden = false
      warn.textContent = '⚠ 发送方公钥已变化（此前记录的公钥不同），可能有人调包'
      card.classList.add('fp-changed')
    }
    const p = card.querySelector('.o-preview')
    p.textContent = info.kind === 'text'
      ? '📝 一段文本 · ' + fmtBytes(info.size || 0)
      : info.kind === 'batch'
        ? '🗂 ' + (info.count || '?') + ' 个文件 · ' + fmtBytes(info.size || 0)
        : '📄 ' + sanitizeFileName(info.name || '未命名文件') + ' · ' + fmtBytes(info.size || 0)
  } catch {
    card.querySelector('.o-preview').hidden = true
    const err = card.querySelector('.o-error')
    err.hidden = false
    err.textContent = '预览解密失败（邀请可能被篡改），建议拒绝'
    card.querySelector('.o-accept').disabled = true
  }
}

async function rejectOffer(o) {
  adoptSharedSecret() // 用共享存储里的最新密钥发请求（别的标签页可能刚轮换过）
  markOfferHandled(o.id)
  incomingOffers.delete(o.id)
  if (incomingOffers.size === 0) notifyNewOffer.stop()
  renderIncoming()
  api(`/api/offers/${o.id}/reject`, { method: 'POST', headers: { 'X-Device-Secret': my.secret } }).catch(() => {})
}

async function acceptOffer(o) {
  if (!o._ready) return
  adoptSharedSecret() // 用共享存储里的最新密钥发请求（别的标签页可能刚轮换过）
  // TOFU：发送方公钥与此前记录不一致时，接受前必须二次确认（防服务器调包公钥）
  if (o._fpChanged) {
    const go = await uiConfirm({
      title: '⚠ 发送方公钥已变化',
      body: '该设备此前记录的公钥与本次邀请不同。可能是对方重置了身份密钥，也可能是有人在调包公钥（中间人）。请先与对方当面/口头核对指纹，确认无误后再继续。',
      okText: '我已核对，仍要接收',
      danger: true,
    })
    if (!go) return
  }
  // 先记入已处理墓碑并移除卡片：避免双击重复接受，也杜绝在途 GET /api/offers 旧快照把该邀请复活回首页
  markOfferHandled(o.id)
  incomingOffers.delete(o.id)
  if (incomingOffers.size === 0) notifyNewOffer.stop()
  renderIncoming()
  let roomKey = o._key
  let acceptOpts = { method: 'POST', headers: { 'X-Device-Secret': my.secret } }
  if (o._v3) {
    // 协议 v3：生成本次接收临时密钥对，回传公钥完成双向 EE+ES+SS 前向保密协商
    const recvEph = X25519.genKey()
    const sharedEE = X25519.dh(recvEph.sk, o._v3.senderEph)
    roomKey = X25519.sessionKeyV3(
      sharedEE, o._v3.sharedSS, o._v3.sharedES,
      o._v3.theirPub, identity.pk, o._v3.senderEph, recvEph.pk, o.room,
    )
    acceptOpts = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Device-Secret': my.secret },
      body: JSON.stringify({ eph: toB64(recvEph.pk) }),
    }
  }
  try {
    await api(`/api/offers/${o.id}/accept`, acceptOpts)
  } catch (e) {
    // 非 410（例如瞬时网络失败）时解除墓碑，允许后续轮询重新拉回重试
    if (!String(e && e.message || '').includes('410')) handledOffers.delete(o.id)
    uiToast('接受失败：' + e.message, 'err')
    return
  }
  // 已人工核对且接受成功：以本次邀请的公钥为新基准重信（取消/接受失败不记），
  // 该设备的"⚠ 公钥已变化"红条随之消除
  if (o._fpChanged) knownPubs.remember(o.from.ip, o.pub)
  const from = o.from ? { ...o.from, fp: fpOf(o.pub) } : null
  receiveInto(o.room, roomKey, from)
}

// 邀请对账：以服务端返回的完整列表为准，删除本端已不存在（过期/被拒/已接受）的条目；
// 同时过滤本端已处理（handledOffers）的条目，防止在途轮询旧快照复活已接受/已拒绝的邀请。
// 返回是否有变化（pollOffers 据此重渲染；也被浏览器回归测试直接调用）。
function reconcileOffers(list) {
  const valid = (Array.isArray(list) ? list : []).filter((o) => o && o.id && !handledOffers.has(o.id))
  const alive = new Set(valid.map((o) => o.id))
  let changed = false
  for (const id of [...incomingOffers.keys()]) {
    if (!alive.has(id)) { incomingOffers.delete(id); changed = true }
  }
  for (const o of valid) {
    if (!incomingOffers.has(o.id)) {
      incomingOffers.set(o.id, o)
      changed = true
      notifyNewOffer('📮 密道 · 收到传输请求', `${(o.from && o.from.name) || '未知设备'}（${(o.from && o.from.ip) || '?'}）想发给你内容`)
    }
  }
  // 邀请清空 = 没有待处理请求：停止标题闪烁（否则会一直闪到切走标签页）
  if (incomingOffers.size === 0) notifyNewOffer.stop()
  if (changed && !$('#view-landing').hidden) renderIncoming()
  return changed
}

// 长轮询本机邀请（任意视图期间都保持监听，回到首页即可看到）
async function pollOffers() {
  for (;;) {
    if (!my.secret) { await sleep(1000); continue }
    const t0 = Date.now()
    try {
      // 长轮询：无待处理邀请时服务端阻塞至多 25s（新邀请即时唤醒）；有待处理邀请时服务端会立即返回，
      // 按耗时节流到 ≥1s 间隔，避免待确认期间高频空转刷爆 /api/offers 并与 accept/reject 竞态
      const r = await fetchT('/api/offers', { headers: { 'X-Device-Secret': my.secret } }, 35_000)
      if (r.status === 401) {
        // 先采用共享存储里的最新密钥（同源别的标签页刚轮换过，见 adoptSharedSecret）；它也不行才清空重注册
        if (adoptSharedSecret()) continue
        my.secret = null; await heartbeat(); continue
      }
      if (!r.ok) { await sleep(2000); continue }
      const j = await r.json()
      reconcileOffers(j.offers || [])
      const elapsed = Date.now() - t0
      if (elapsed < 1000) await sleep(1000 - elapsed)
    } catch { await sleep(2000) }
  }
}

// ---------- 到货提醒：系统通知（localhost/https）+ 标题闪烁（任何环境）+ 震动（移动端） ----------
const notifyNewOffer = (() => {
  let flashTimer = null
  const origTitle = document.title
  const stopFlash = () => {
    if (flashTimer) { clearInterval(flashTimer); flashTimer = null; document.title = origTitle }
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden) stopFlash() })
  const notify = (title, body) => {
    try {
      if ('Notification' in window && Notification.permission === 'granted') {
        const n = new Notification(title, { body, tag: 'cipherlane-offer' })
        n.onclick = () => { window.focus(); n.close() }
      }
    } catch {}
    try { navigator.vibrate && navigator.vibrate([120, 60, 120]) } catch {}
    if (!flashTimer) {
      let on = false
      flashTimer = setInterval(() => {
        document.title = (on = !on) ? '📮 收到传输请求！' : origTitle
      }, 900)
    }
  }
  // 邀请清空时由 reconcileOffers 调用，恢复原标题并停掉闪烁定时器
  notify.stop = stopFlash
  return notify
})()
// 首次点击时申请通知权限（局域网 http 无 Notification API 时静默跳过）
document.addEventListener('click', function askOnce() {
  document.removeEventListener('click', askOnce)
  try {
    if ('Notification' in window && Notification.permission === 'default') Notification.requestPermission()
  } catch {}
})

// ---------- 发送 ----------
// 发送中房间的句柄。传输有了结果（发送方已观测到带凭证的 ack / 拒绝 / 中断 / 失败）时
// 主动删除房间，立即释放服务端内存与该 IP 的字节配额——否则要等空闲清扫（ack 后 2 分钟、
// 无人接收 15 分钟），期间这笔滞留密文一直算在发送方 IP 的 96MiB 配额里，同一台机器的
// 下一次大文件发送会被背压卡住且没有任何报错。
// active：房间仍在途（卸载页面时需要删）；stopPoll：取消发送时停状态轮询。
const sendState = { stopPoll: null, abort: null, room: null, token: null, active: false }

// 删除发送方自己建的房间（幂等；房间已不存在时服务端回 404，忽略即可）。
// keepalive：beforeunload 期间页面脚本即将停止，普通请求可能被浏览器直接丢弃，
// keepalive 请求会在页面卸载后继续发出。
function releaseRoom(keepalive = false) {
  if (!sendState.room) return
  fetch(`/api/rooms/${sendState.room}`, {
    method: 'DELETE', headers: { 'X-Room-Token': sendState.token }, keepalive,
  }).catch(() => {})
  sendState.active = false
}
function abortActiveSend() {
  if (sendState.abort) {
    const fn = sendState.abort
    sendState.abort = null
    fn()
  }
}
// 页面真正卸载（关标签页 / 刷新 / 跳走）：在途传输的房间随发送方一起消失，不留 15 分钟的
// 孤儿房间。用 beforeunload 而不是 pagehide：pagehide 还会在页面进入往返缓存时触发
//（部分移动浏览器切换应用或标签页就是这种情况，页面并没有真正离开），在那里删房间会误杀
// "切出去粘贴链接"的发送方的传输。系统直接回收后台标签页时两个事件都不保证触发，属尽力而为。
window.addEventListener('beforeunload', () => { if (sendState.active) releaseRoom(true) })

const FILES_MAX = 256
// 服务端单房间背压窗口（cipherlane-rs/src/main.rs 的 ROOM_CHUNKS_BUF，片数含 0 号 meta）。
// 整批放不进窗口时，批量接收必须边收边报进度，见 doReceiveBatch。
const ROOM_WINDOW = 64
const dataChunkCount = (n) => (n === 0 ? 0 : Math.ceil(n / CHUNK))

async function startSend(kind, payload, target) {
  // kind: 'file' | 'text' | 'batch'；payload: File | string | [{file, rel}]；target: 设备对象（null = 链接模式）
  // 已选设备但此刻拿不到（刚掉线）→ 明确报错，绝不静默降级成链接模式
  if (!target && selectedIp) {
    uiToast('所选设备已离线，请重新选择（本次未发送）', 'warn')
    selectedIp = null
    renderDevices()
    refreshDevices()
    return
  }
  if (kind === 'batch' && payload.length > FILES_MAX) {
    uiToast(`文件数超过上限 ${FILES_MAX}（当前 ${payload.length}），请分批发送`, 'warn')
    return
  }
  // TOFU（设备直发）：目标公钥与此前记录不一致时，投递前必须二次确认（防服务器调包公钥）
  if (target) {
    const known = knownPubs.load()
    if (known[target.ip] && known[target.ip] !== target.pub) {
      const go = await uiConfirm({
        title: '⚠ 目标设备公钥已变化',
        body: `设备 ${target.ip} 此前记录的公钥与当前不同。可能是对方重置了身份密钥，也可能是有人在调包公钥（中间人）。请先与对方当面/口头核对指纹 #${fpOf(target.pub)}，确认无误后再发送。`,
        okText: '我已核对，仍要发送',
        danger: true,
      })
      if (!go) return
      // 已人工核对：以本次发送实际使用的公钥为新基准重信，红条消除、下次不再重复确认
      knownPubs.remember(target.ip, target.pub)
    } else if (!known[target.ip]) {
      seenPub(target.ip, target.pub)
    }
  }
  showView('send')
  const isText = kind === 'text'
  const isBatch = kind === 'batch'
  const size = isBatch ? payload.reduce((n, x) => n + x.file.size, 0)
    : isText ? enc.encode(payload).length : payload.size
  const name = isBatch ? null : isText ? null : payload.name
  const mime = isBatch ? null : isText ? null : payload.type || 'application/octet-stream'
  const manifest = isBatch
    ? payload.map((x) => ({ name: x.rel, size: x.file.size, count: dataChunkCount(x.file.size) }))
    : null
  const dataChunks = isBatch ? manifest.reduce((n, m) => n + m.count, 0)
    : isText ? 1 : Math.ceil(size / CHUNK)
  const count = 1 + dataChunks // 0 号是加密元信息

  $('#send-title').textContent = target
    ? `📤 发送给 ${target.name || '未命名设备'}`
    : isText ? '📤 发送文本（链接模式）'
    : isBatch ? `📤 发送 ${manifest.length} 个文件（链接模式）`
    : '📤 发送文件（链接模式）'
  $('#send-target').hidden = !target
  if (target) {
    $('#send-target').innerHTML = `${avatarSvg(target.ip, 30)} <b class="st-name"></b> <span class="dim st-ip"></span>`
    $('#send-target').querySelector('.st-name').textContent = target.name || '未命名设备'
    $('#send-target').querySelector('.st-ip').textContent = '@ ' + target.ip
  }
  setStatus('send-status', '⚙️ 正在建立密道…', 'warn')

  // 先绑定取消按钮：建立阶段任何一步失败都必须保证有退路
  let room = null, token = null
  let finished = false
  sendState.room = null
  sendState.token = null
  sendState.active = false
  const ctl = new AbortController()
  const cancelBtn = $('#cancel-send')
  cancelBtn.className = 'btn danger'
  cancelBtn.textContent = '取消发送'
  const doAbortSend = () => {
    finished = true
    ctl.abort()
    if (sendState.stopPoll) { sendState.stopPoll(); sendState.stopPoll = null }
    if (room) api(`/api/rooms/${room}`, { method: 'DELETE', headers: { 'X-Room-Token': token } }).catch(() => {})
    sendState.active = false
    sendState.abort = null
  }
  sendState.abort = doAbortSend
  cancelBtn.onclick = () => {
    doAbortSend()
    showView('landing')
  }

  let link = null
  let key = null
  let v3Send = null // 协议 v3：暂存发送方临时密钥与 ES/SS，待对方 accept 返回 offerEph 后完成 EE 派生
  try {
    // 建房 + 协商密钥（密钥只存在于双方浏览器内存；定向模式使用协议 v3 双向临时密钥前向保密）
    ;({ room, token } = await (await api('/api/rooms', { method: 'POST', signal: ctl.signal })).json())
    sendState.room = room
    sendState.token = token
    sendState.active = true
    if (target) {
      const theirPub = fromB64(target.pub)
      const senderEph = X25519.genKey()
      const sharedSS = X25519.dh(identity.sk, theirPub)
      const sharedES = X25519.dh(senderEph.sk, theirPub)
      const hKey = X25519.hintKeyV3(sharedSS, sharedES, identity.pk, theirPub, senderEph.pk, room)
      const hintInfo = isBatch ? { kind, count: manifest.length, size } : { kind, name: isText ? null : name, size }
      const hint = toB64(await sealWith(hKey, enc.encode(JSON.stringify(hintInfo)), hintAAD(room)))
      v3Send = { senderEph, sharedSS, sharedES, theirPub }
      await api(`/api/rooms/${room}/offer`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Room-Token': token },
        body: JSON.stringify({ to: target.ip, pub: toB64(identity.pk), eph: toB64(senderEph.pk), hint }),
        signal: ctl.signal,
      })
      setStatus('send-status', `🟡 等待 ${target.name || '对方'} 接受…`, 'warn')
    } else {
      key = new Uint8Array(32)
      crypto.getRandomValues(key)
      link = publicOrigin() + '/#' + room + '.' + toB64(key)
      setStatus('send-status', '🟡 等待接收方打开链接…', 'warn')
    }
  } catch (e) {
    if (ctl.signal.aborted) return
    // 房间可能已建好而后续一步（如投递邀请）失败：不留空房间
    releaseRoom()
    setStatus('send-status', '❌ 建立密道失败：' + e.message, 'err')
    cancelBtn.className = 'btn'
    cancelBtn.textContent = '返回首页'
    cancelBtn.onclick = () => showView('landing')
    return
  }
  $('#link-row').hidden = !link
  const qrBox = $('#qr')
  const linkNetsWrap = $('#link-nets')
  const linkNetList = $('#link-net-list')
  const renderLinkFor = (url) => {
    link = url
    $('#link').textContent = link
    try {
      // 手机扫码直达；链接超长（>271B）则隐藏二维码
      const qrSvg = QRCode.svg(link, 148)
      qrBox.innerHTML = qrSvg ? qrSvg + '<p class="qr-cap">📱 手机扫码接收</p>' : ''
      qrBox.hidden = !qrSvg
    } catch { qrBox.hidden = true }
  }
  if (link) {
    const fragPart = '/#' + room + '.' + toB64(key)
    let linkChosenIp = null
    let linkNetsSig = ''
    const renderLinkNets = () => {
      if (!linkNetsWrap || !linkNetList) return
      const lans = accessLans()
      if (lans.length < 2) {
        linkNetsWrap.hidden = true
        linkNetList.innerHTML = ''
        linkNetsSig = ''
        linkChosenIp = null
        renderLinkFor(publicOrigin() + fragPart)
        return
      }
      linkNetsWrap.hidden = false
      if (!lans.some((x) => x.ip === linkChosenIp)) linkChosenIp = pickDefaultLan(lans).ip
      const sig = lans.map((x) => x.ip + '\u0000' + x.kind).join('\u0001')
      if (sig !== linkNetsSig) {
        linkNetsSig = sig
        const withKind = new Set(lans.map((x) => x.kind)).size > 1
        linkNetList.innerHTML = ''
        for (const x of lans) {
          const on = x.ip === linkChosenIp
          const b = document.createElement('button')
          b.type = 'button'
          b.className = 'qr-net' + (on ? ' selected' : '')
          b.dataset.ip = x.ip
          b.setAttribute('role', 'radio')
          b.setAttribute('aria-checked', on ? 'true' : 'false')
          if (x.ip === location.hostname) b.title = '本页当前使用的地址'
          b.innerHTML = '<span class="qr-net-ip"></span><span class="qr-net-kind dim"></span>'
          b.querySelector('.qr-net-ip').textContent = x.ip
          b.querySelector('.qr-net-kind').textContent = withKind ? (LAN_KIND_LABEL[x.kind] || '') : ''
          b.onclick = () => {
            if (linkChosenIp === x.ip) return
            linkChosenIp = x.ip
            for (const el of linkNetList.children) {
              const now = el.dataset.ip === linkChosenIp
              el.classList.toggle('selected', now)
              el.setAttribute('aria-checked', now ? 'true' : 'false')
            }
            renderLinkFor(originForHost(linkChosenIp) + fragPart)
          }
          linkNetList.appendChild(b)
        }
      }
      renderLinkFor(originForHost(linkChosenIp) + fragPart)
    }
    renderLinkNets()
    // 后台对齐一次最新网卡列表（发送前可能刚切网/插网线）
    refreshLanHint().then(() => { if (!finished && !ctl.signal.aborted && !$('#view-send').hidden) renderLinkNets() })
  } else {
    if (linkNetsWrap) linkNetsWrap.hidden = true
    qrBox.hidden = true
  }
  setBar('bar-sent', 0); setBar('bar-pulled', 0)
  $('#sent-meta').textContent = '已发送 0 B / ' + fmtBytes(size)
  $('#pulled-meta').textContent = '对方已接收 0 B'

  $('#copy').onclick = async () => {
    $('#copy').textContent = (await copyText(link)) ? '已复制 ✓' : '复制失败'
    setTimeout(() => ($('#copy').textContent = '复制链接'), 1500)
  }

  // 终态：成功时把进度补到 100%，停轮询，"取消发送"换成语义正确的"返回首页"。
  // roomDone = 这个房间对发送方已无用途（拒绝 / 中断 / 失败，或 ack 凭证校验通过），立即删除。
  // 没有有效凭证的 ack 可能是抢到房间号的第三方伪造——真正的接收方或许还在收，
  // 这时不删房间，留给服务端 2 分钟的宽限。
  const finish = (ok, msg, roomDone = false) => {
    if (finished) return
    finished = true
    if (sendState.stopPoll) { sendState.stopPoll(); sendState.stopPoll = null }
    sendState.abort = null
    sendState.active = false // 已到终态：之后卸载页面不再需要清理
    if (roomDone) releaseRoom()
    if (ok) {
      setBar('bar-pulled', 1, true)
      $('#pulled-meta').textContent = '对方已接收 ' + fmtBytes(size) + '（100%）'
      const hLabel = isText
        ? '文本：' + payload.replace(/\s+/g, ' ').slice(0, 32) + (payload.length > 32 ? '…' : '')
        : isBatch ? `${manifest.length} 个文件` : sanitizeFileName(name || '未命名文件')
      addHistory({
        dir: 'out',
        label: hLabel,
        size,
        peer: target ? (target.name || target.ip) : '链接模式',
        text: isText ? payload : null,
      })
    }
    if (msg) setStatus('send-status', msg, ok ? 'ok' : 'err')
    cancelBtn.className = 'btn' + (ok ? ' primary' : ' danger')
    cancelBtn.textContent = '返回首页'
    cancelBtn.onclick = () => showView('landing')
  }

  // 状态轮询：对方是否接受 / 接收进度 / 是否收完（终态一律走 finish，防止消息被后续轮询覆盖）
  sendState.stopPoll = (() => {
    let busy = false // 防重入：上一次轮询未返回时跳过本次 tick（1.2s 间隔 < 10s 超时）
    const timer = setInterval(async () => {
      if (busy) return
      busy = true
      try {
        const r = await fetchT(`/api/rooms/${room}/state`, {}, 10_000)
        if (r.status === 404) return finish(false, '❌ 传输已中断（房间过期或被回收）', true)
        const st = await r.json()
        if (st.acked && key) {
          const verified = st.ackProof && st.ackProof === ackProofOf(key, room)
          const who = target ? target.name || '对方' : '对方'
          return finish(true, verified
            ? `✅ ${who}已完整接收（凭证校验通过）`
            : `⚠ ${who}已接收，但 ack 无有效凭证——房间号泄露时可能被伪造，建议与对方口头确认`, verified)
        }
        if (st.receiverSeen && !st.acked)
          setStatus('send-status', '📡 传输中…', 'warn')
        const gotBytes = Math.max(0, Math.min(st.pulled - 1, dataChunks)) * CHUNK
        const got = Math.min(gotBytes, size)
        setBar('bar-pulled', size ? got / size : 1)
        $('#pulled-meta').textContent =
          '对方已接收 ' + fmtBytes(got) + '（' + Math.round((size ? got / size : 1) * 100) + '%）'
      } catch {} finally { busy = false }
    }, 1200)
    return () => clearInterval(timer)
  })()

  // 定向模式：等对方接受后才投递分片（背压窗口需要接收方在拉取）
  if (target) {
    let acceptedState = null
    for (;;) {
      if (ctl.signal.aborted) return
      let st
      try {
        const r = await fetchT(`/api/rooms/${room}/state`, {}, 10_000)
        if (r.status === 404) return finish(false, '❌ 对方超时未接受，邀请已过期', true)
        st = await r.json()
      } catch { await sleep(1000); continue }
      if (st.offer === 'accepted') { acceptedState = st; break }
      if (st.offer === 'rejected') return finish(false, `❌ ${target.name || '对方'}拒绝了传输`, true)
      await sleep(800)
    }
    if (v3Send) {
      if (!acceptedState.offerEph) return finish(false, '❌ 接收端未返回临时公钥（请升级接收端版本）', true)
      try {
        const recvEph = fromB64(acceptedState.offerEph)
        const sharedEE = X25519.dh(v3Send.senderEph.sk, recvEph)
        key = X25519.sessionKeyV3(
          sharedEE, v3Send.sharedSS, v3Send.sharedES,
          identity.pk, v3Send.theirPub, v3Send.senderEph.pk, recvEph, room,
        )
        v3Send.senderEph.sk.fill(0) // 用完即清发送方临时私钥
        v3Send = null
      } catch (e) {
        return finish(false, '❌ 密钥协商失败：' + e.message, true)
      }
    }
    setStatus('send-status', '📡 对方已接受，传输中…', 'warn')
  }

  try {
    // 0 号分片：加密元信息（文件名也加密）；协议 v2：每片用 room+index 的 AAD 绑定位置
    const meta = isBatch
      ? { v: 2, type: 'batch', files: manifest, count, size }
      : { v: 2, type: isText ? 'text' : 'file', name, mime, size, count }
    await postChunk(room, token, await sealRPC(key, enc.encode(JSON.stringify(meta)), chunkAAD(room, 0)), 0, ctl.signal)

    // 数据分片：流水线把"读切片 + Worker 加密"与网络投递重叠（见 orderedPipeline）
    const speed = makeSpeed()
    // 每片一个条目：idx = 全局分片序号（0 号是 meta；跨文件连续，与接收端对齐），load 读明文切片
    const items = []
    if (isBatch) {
      payload.forEach(({ file }, f) => {
        for (let i = 0; i < manifest[f].count; i++) {
          items.push({
            f, idx: items.length + 1,
            load: () => file.slice(i * CHUNK, Math.min((i + 1) * CHUNK, file.size)).arrayBuffer(),
          })
        }
      })
    } else if (!isText) {
      for (let off = 0; off < size; off += CHUNK) {
        items.push({ idx: off / CHUNK + 1, load: () => payload.slice(off, off + CHUNK).arrayBuffer() })
      }
    }
    let sent = 0
    await orderedPipeline(
      items,
      // 读明文 + Worker 加密；带上明文长度供进度显示
      async (it) => {
        const pt = new Uint8Array(await it.load())
        return { sealed: await sealRPC(key, pt, chunkAAD(room, it.idx)), len: pt.length }
      },
      // 网络投递（超时/429 重投复用同一份密文与同一 seq）
      async ({ sealed, len }, i) => {
        const it = items[i]
        await postChunk(room, token, sealed, it.idx, ctl.signal)
        sent += len
        const pct = size ? sent / size : 1
        setBar('bar-sent', pct)
        const sp = speed(sent)
        const pctTxt = Math.round(pct * 100) + '%'
        $('#sent-meta').textContent = (isBatch
          ? `[${it.f + 1}/${payload.length}] ${payload[it.f].rel} · `
          : '') + `已发送 ${fmtBytes(sent)} / ${fmtBytes(size)}（${pctTxt}）`
          + (sp ? ` · ${fmtBytes(sp)}/s${fmtEta(size - sent, sp)}` : '')
      },
    )
    if (isText) {
      await postChunk(room, token, await sealRPC(key, enc.encode(payload), chunkAAD(room, 1)), 1, ctl.signal)
      setBar('bar-sent', 1, true)
      $('#sent-meta').textContent = '已发送 ' + fmtBytes(size)
    }
    if (size === 0) setBar('bar-sent', 1, true)
    // 若轮询已先一步收到带凭证的 ack 并进入终态（甚至已删房），不再发 /done 也绝不覆写终态文案
    if (finished) return
    try {
      await api(`/api/rooms/${room}/done`, { method: 'POST', headers: { 'X-Room-Token': token }, signal: ctl.signal })
    } catch (e) {
      if (finished || ctl.signal.aborted) return
      throw e
    }
    if (!finished) setStatus('send-status', '🟢 已全部发出，等待对方接收完成…', 'warn')
  } catch (e) {
    if (finished || ctl.signal.aborted) return
    finish(false, '❌ 发送失败：' + e.message, true)
  }
}

// ---------- 接收（文本 / 文件 两套独立布局） ----------
// 接收互斥：同一时刻只允许一路接收。hashchange/粘贴新链接开新一路时先 abort 旧一路，
// 避免两条流水线同时改写同一套 DOM（#recv-text/#fc-name 等 id 全局唯一）。
let activeReceiveCtl = null
function abortActiveReceive() {
  if (activeReceiveCtl) { activeReceiveCtl.abort(); activeReceiveCtl = null }
}

// 统一入口：链接模式（fragment 密钥）与设备直发（X25519 派生密钥）共用
async function receiveInto(room, key, fromInfo, fromLink = false) {
  abortActiveSend()
  abortActiveReceive()
  const ctl = new AbortController()
  activeReceiveCtl = ctl
  showView('recv')
  $('#recv-text-layout').hidden = true
  $('#recv-file-layout').hidden = true
  $('#recv-from').hidden = !fromInfo
  if (fromInfo) {
    $('#recv-from').innerHTML = `来自 ${avatarSvg(fromInfo.ip || '?', 34)} <b class="rf-name"></b> <span class="dim rf-ip"></span>` + (fromInfo.fp ? ` <span class="dim rf-fp"></span>` : '')
    $('#recv-from').querySelector('.rf-name').textContent = fromInfo.name || '未知设备'
    $('#recv-from').querySelector('.rf-ip').textContent = '@ ' + (fromInfo.ip || '?')
    const rfFp = $('#recv-from').querySelector('.rf-fp')
    if (rfFp) { rfFp.textContent = '#' + fromInfo.fp; rfFp.title = '发送方公钥指纹' }
  }

  const back = () => {
    ctl.abort()
    if (activeReceiveCtl === ctl) activeReceiveCtl = null
    showView('landing')
  }
  $('#recv-text-back').onclick = back
  $('#recv-file-back').onclick = back

  try {
    let meta, useAAD
    try {
      // 0 号分片 = 加密元信息。协议 v2 先按 AAD 解，失败回退 v1（旧发送端/旧夹具）
      // 仅链接模式启用 X-Resume（可续传）；设备直发走经典消费语义
      const packed = await getChunk(room, 0, ctl.signal, fromLink)
      let pt0
      try {
        pt0 = await unsealWith(key, packed, chunkAAD(room, 0))
      } catch {
        pt0 = await unsealWith(key, packed)
      }
      meta = JSON.parse(dec.decode(pt0))
    } catch (e) {
      if (ctl.signal.aborted) return
      if (activeReceiveCtl === ctl) activeReceiveCtl = null // 元信息阶段失败:本路无后台传输，直接释放
      $('#recv-title').textContent = '📥 接收'
      $('#recv-file-layout').hidden = false
      setStatus('recv-file-status', '❌ ' + e.message, 'err')
      return
    }
    // 后续分片路径由 meta.v 决定：v2 必须带 AAD；v1（旧发送端）走无 AAD 旧路径
    useAAD = meta.v === 2

    const peerLabel = fromInfo ? (fromInfo.name || fromInfo.ip) : '链接模式'
    if (meta.type === 'text') return await receiveText(room, key, meta, ctl, useAAD, fromLink, peerLabel)
    if (meta.type === 'batch') return await receiveBatch(room, key, meta, ctl, useAAD, fromLink, peerLabel)
    // 断点续传仅链接模式(设备直发的会话密钥不落盘，也不向 IndexedDB 写明文分片);fromLink 由入口传入
    let rec = fromLink ? await resumeDB.get(room) : null
    if (rec && Array.isArray(rec.parts)) { // 旧布局（分片内嵌在记录里）：布局已变，丢弃后重新接收
      await resumeDB.del(room)
      rec = null
    }
    return await receiveFile(room, key, meta, ctl, rec, useAAD, fromLink, peerLabel)
  } finally {
    // 注意：批量/文件接收是“后台自动开始”（receiveBatch/receiveFile 不等待传输结束就返回），
    // 这里不能无条件清空标记，否则下一路进来时 abort 不到仍在跑的旧流水线。只在被 abort
    // （返回首页/被新一路接管）时清理；正常结束后保留最后一路 ctl，下一路会先 abort 它（幂等）。
    if (ctl.signal.aborted && activeReceiveCtl === ctl) activeReceiveCtl = null
  }
}

// 文本：解密即呈现，无进度条无保存动作
async function receiveText(room, key, meta, ctl, useAAD, fromLink = false, peerLabel = '链接模式') {
  $('#recv-title').textContent = '📥 接收文本'
  $('#recv-text-layout').hidden = false
  setStatus('recv-text-status', '🟡 正在解密…', 'warn')
  $('#recv-text').hidden = true
  $('#recv-text-meta').hidden = true
  $('#recv-copy').hidden = true
  try {
    const ptBytes = await unsealRPC(key, await getChunk(room, 1, ctl.signal, fromLink), useAAD ? chunkAAD(room, 1) : null)
    // 完整性：明文长度必须与 meta.size 一致，否则不展示、不 ack
    if (ptBytes.length !== meta.size) throw new Error(`完整性校验失败：文本长度 ${ptBytes.length} ≠ ${meta.size}`)
    const pt = dec.decode(ptBytes)
    $('#recv-text').hidden = false
    $('#recv-text').textContent = pt
    $('#recv-text-meta').hidden = false
    $('#recv-text-meta').textContent =
      `共 ${[...pt].length} 字 · ${fmtBytes(enc.encode(pt).length)} · 端到端加密已验签`
    const copyBtn = $('#recv-copy')
    copyBtn.hidden = false
    copyBtn.textContent = '复制文本'
    copyBtn.onclick = async () => {
      copyBtn.textContent = (await copyText(pt)) ? '已复制 ✓' : '复制失败'
      setTimeout(() => (copyBtn.textContent = '复制文本'), 1500)
    }
    setStatus('recv-text-status', '✅ 已解密接收', 'ok')
    addHistory({
      dir: 'in',
      label: '文本：' + pt.replace(/\s+/g, ' ').slice(0, 32) + (pt.length > 32 ? '…' : ''),
      size: ptBytes.length,
      peer: peerLabel,
      text: pt,
    })
    await fetchT(`/api/rooms/${room}/ack`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: ackProofOf(key, room) }) }, 10_000).catch(() => {})
  } catch (e) {
    if (!ctl.signal.aborted) setStatus('recv-text-status', '❌ ' + e.message, 'err')
  }
}

// 文件名 / 路径分段净化：
// 剔除控制字符、Unicode 双向覆盖符（防 RTLO 伪装扩展名）、路径分隔符与 Windows 非法字符/保留设备名；
// 保留正常国际字符（中/日/韩/重音拉丁）与括号等合法符号，不再误伤。
const WIN_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i
const BAD_NAME_RE = /[\x00-\x1f\x7f-\x9f\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069<>:"/\\|?*]+/g
function safeSeg(seg, fallback = '_') {
  let t = String(seg || '')
    .replace(BAD_NAME_RE, '_')
    .replace(/^[.\s]+/, '')
    .replace(/[.\s]+$/, '')
  if (!t) return fallback
  if (WIN_RESERVED_RE.test(t)) t = '_' + t
  return t.slice(0, 200)
}
function sanitizeFileName(raw) {
  const base = String(raw || '').split(/[/\\]/).pop() || ''
  return safeSeg(base, 'received')
}

// 批量接收:manifest 顺序拉流,逐文件写入目录(Chromium 流式)/内存模式打包单 ZIP 下载
async function receiveBatch(room, key, meta, ctl, useAAD, fromLink = false, peerLabel = '链接模式') {
  $('#recv-title').textContent = '📥 接收批量文件'
  $('#recv-file-layout').hidden = false
  $('#recv-filecard').hidden = false
  $('#fc-name').textContent = `${meta.files.length} 个文件`
  $('#fc-size').textContent = fmtBytes(meta.size || 0)
  $('#fc-bar-wrap').hidden = true
  $('#recv-meta').textContent = ''
  $('#recv-actions').hidden = true
  $('#discard-recv').hidden = true

  const start = () => doReceiveBatch(room, key, meta, ctl.signal, useAAD, fromLink, peerLabel).then((r) => {
    if (r === 'picker-dismissed') {
      $('#recv-actions').hidden = false
      setStatus('recv-file-status', '🟢 已就绪，点击接收并保存', 'ok')
    }
  }).catch((e) => {
    if (!ctl.signal.aborted) setStatus('recv-file-status', '❌ ' + e.message, 'err')
  })
  $('#start-recv').onclick = start
  start()
}

async function doReceiveBatch(room, key, meta, signal, useAAD, fromLink = false, peerLabel = '链接模式') {
  // 仅链接模式启用 X-Resume；整批超过背压窗口（包括批量中含单个 ≥64 MiB 大文件）时，
  // 必须在分片循环内按 PERSIST_EVERY 粒度推进进度，否则单文件越过 64 片窗口会永久死锁。
  // 设备直发走经典取走即焚（resumable=false），天然无背压死锁。
  const resumable = fromLink
  const reportProgress = resumable && (meta.count || 0) > ROOM_WINDOW
  const hasGesture = hasUserGesture()
  // 目录选择器:有新鲜手势的 Chromium 流式落盘;否则内存模式完成后打包 ZIP 一次下载
  let dir = null
  if ('showDirectoryPicker' in window && hasGesture) {
    try {
      dir = await window.showDirectoryPicker({ mode: 'readwrite' })
    } catch (e) {
      if (e && e.name === 'AbortError') return 'picker-dismissed'
      dir = null // 手势过期等 → 内存模式兜底
    }
  }
  if (!dir && (meta.size || 0) > 512 * 1024 * 1024 && !(await uiConfirm({ title: '大文件接收', body: '此浏览器不支持流式目录保存，大文件将占用较多内存，确定继续？', okText: '继续' }))) return 'picker-dismissed'

  // manifest 自洽性：各文件大小之和必须等于 meta.size（完整性校验前置）
  const manifestSum = (meta.files || []).reduce((n, f) => n + (f.size || 0), 0)
  if (manifestSum !== (meta.size || 0)) throw new Error(`完整性校验失败：manifest 总大小 ${manifestSum} ≠ ${meta.size || 0}`)

  setStatus('recv-file-status', '📡 接收中…', 'warn')
  $('#fc-bar-wrap').hidden = false
  const speed = makeSpeed()
  const memParts = [] // 无目录句柄时的逐文件分片（保留净化后的相对路径，供 Store-ZIP 打包）
  let got = 0
  let idx = 1 // 下一个文件的首个数据分片序号
  let reportedThrough = 0
  // 整批一条流水线（分片序号跨文件连续）：给上一个文件收尾、给下一个文件开目录建句柄的
  // 期间，下一个文件的分片照常在预取、解密
  const nextPt = chunkStream(room, key, signal, useAAD, 1, Math.max(0, (meta.count || 1) - 1), resumable)
  for (let f = 0; f < meta.files.length; f++) {
    const info = meta.files[f]
    const displayName = sanitizeFileName(info.name)
    $('#fc-name').textContent = `[${f + 1}/${meta.files.length}] ${displayName}`
    $('#fc-size').textContent = `${fmtBytes(got)} / ${fmtBytes(meta.size || 0)}`
    const parts = String(info.name || '').split(/[/\\]/).filter(Boolean).map((s) => safeSeg(s))
    const fname = parts.pop() || 'received'
    const relPath = parts.length ? parts.join('/') + '/' + fname : fname
    let ws = null
    let parts8 = null
    if (dir) {
      let d = dir
      for (const seg of parts) d = await d.getDirectoryHandle(seg, { create: true })
      const fh = await d.getFileHandle(fname, { create: true })
      ws = await fh.createWritable()
    } else parts8 = []
    const n = info.count || 0
    let fgot = 0 // 本文件累计明文字节
    for (let i = 0; i < n; i++) {
      const pt = await nextPt() // GCM 验签失败直接抛错
      if (!pt) throw new Error(`完整性校验失败：分片数与 manifest 不符（${displayName}）`)
      got += pt.length
      fgot += pt.length
      if (ws) await ws.write(pt)
      else parts8.push(pt)
      const pct = meta.size ? got / meta.size : 1
      setBar('bar-recv', pct)
      const sp = speed(got)
      $('#fc-size').textContent = `${fmtBytes(got)} / ${fmtBytes(meta.size || 0)}（${Math.round(pct * 100)}%）`
        + (sp ? ` · ${fmtBytes(sp)}/s${fmtEta((meta.size || 0) - got, sp)}` : '')
      // 批内单文件 ≥64 MiB 时边收边释放窗口，杜绝 64 片背压死锁
      const g = idx + i
      if (reportProgress && g % PERSIST_EVERY === 0 && g + 1 > reportedThrough) {
        reportedThrough = g + 1
        progressPost(room, reportedThrough)
      }
    }
    idx += n
    if (ws) await ws.close()
    else memParts.push({ name: fname, path: relPath, parts: parts8, size: fgot })
    // 完整性：每个文件的累计字节数必须与 manifest 一致，否则不落下载、不 ack
    if (fgot !== (info.size || 0)) throw new Error(`完整性校验失败：${displayName} 大小 ${fgot} ≠ ${info.size || 0}`)
    if (reportProgress && idx > reportedThrough) {
      reportedThrough = idx
      progressPost(room, reportedThrough) // 该文件已落定：放行 [1, idx) 的分片
    }
  }
  if (got !== (meta.size || 0)) throw new Error(`完整性校验失败：总大小 ${got} ≠ ${meta.size || 0}`)
  let zipped = false
  if (!dir) {
    // 内存模式：2 个及以上文件打包为标准 Store-ZIP 一次下载（保留文件夹层级，避免 Safari/iOS/Firefox 拦截多文件下载）
    const zipBlob = memParts.length >= 2 ? buildZipBlob(memParts) : null
    if (zipBlob) {
      zipped = true
      const tops = new Set(memParts.map((m) => (m.path.includes('/') ? m.path.split('/')[0] : '')))
      const top = tops.size === 1 ? [...tops][0] : ''
      const zipName = (top ? sanitizeFileName(top) : 'cipherlane-batch') + '.zip'
      const a = document.createElement('a')
      const u = URL.createObjectURL(zipBlob)
      a.href = u
      a.download = zipName
      a.click()
      setTimeout(() => URL.revokeObjectURL(u), 60_000)
    } else {
      const urls = []
      for (const it of memParts) {
        const a = document.createElement('a')
        const u = URL.createObjectURL(new Blob(it.parts))
        urls.push(u)
        a.href = u
        a.download = it.name
        a.click()
        await sleep(250)
      }
      setTimeout(() => { for (const u of urls) URL.revokeObjectURL(u) }, 60_000)
    }
  }
  setBar('bar-recv', 1, true)
  $('#fc-name').textContent = `${meta.files.length} 个文件`
  setStatus('recv-file-status',
    `✅ 已接收 ${meta.files.length} 个文件（${fmtBytes(meta.size || 0)}）`
    + (dir ? '，已写入所选目录' : zipped ? '，已打包为 ZIP 下载' : '，已触发浏览器下载'),
    'ok')
  addHistory({ dir: 'in', label: `${meta.files.length} 个文件`, size: meta.size || 0, peer: peerLabel })
  await fetchT(`/api/rooms/${room}/ack`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: ackProofOf(key, room) }) }, 10_000).catch(() => {})
}

async function receiveFile(room, key, meta, ctl, rec, useAAD, fromLink = false, peerLabel = '链接模式') {
  const safeName = sanitizeFileName(meta.name)
  $('#recv-title').textContent = '📥 接收文件'
  $('#recv-file-layout').hidden = false
  $('#recv-filecard').hidden = !meta.size
  $('#fc-name').textContent = meta.name ? safeName : '(未命名)'
  $('#fc-size').textContent = fmtBytes(meta.size)
  $('#fc-bar-wrap').hidden = true
  $('#recv-meta').textContent = ''
  $('#recv-actions').hidden = true
  $('#discard-recv').hidden = true
  // 断点续传(仅链接模式):记录存在且与本次 meta 匹配 → 询问后续传或丢弃缓存重收
  if (fromLink && rec && rec.meta && rec.meta.size === meta.size && rec.meta.count === meta.count && rec.done > 0) {
    setStatus('recv-file-status',
      `↻ 检测到未完成的接收（${fmtBytes(rec.done * CHUNK)} / ${fmtBytes(meta.size)}），继续？`, 'warn')
    $('#recv-actions').hidden = false
    $('#start-recv').textContent = '继续接收并保存'
    $('#discard-recv').hidden = false
    $('#start-recv').onclick = () => {
      $('#recv-actions').hidden = true
      $('#discard-recv').hidden = true
      doReceiveFile(room, key, meta, ctl.signal, rec, useAAD, fromLink, peerLabel).catch((e) => {
        if (!ctl.signal.aborted) setStatus('recv-file-status', '❌ ' + e.message, 'err')
      })
    }
    $('#discard-recv').onclick = async () => {
      $('#recv-actions').hidden = true
      $('#discard-recv').hidden = true
      await resumeDB.del(room)
      doReceiveFile(room, key, meta, ctl.signal, null, useAAD, fromLink, peerLabel).catch((e) => {
        if (!ctl.signal.aborted) setStatus('recv-file-status', '❌ ' + e.message, 'err')
      })
    }
    return
  }
  if (rec) await resumeDB.del(room) // 记录与本次传输不符:清掉重来

  if (!meta.size && meta.count === 1) {
    saveEmpty(safeName)
    setStatus('recv-file-status', '✅ 空文件已保存', 'ok')
    addHistory({ dir: 'in', label: safeName, size: 0, peer: peerLabel })
    await fetchT(`/api/rooms/${room}/ack`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: ackProofOf(key, room) }) }, 10_000).catch(() => {})
    return
  }

  setStatus('recv-file-status', '🟡 准备接收…', 'warn')
  $('#start-recv').textContent = '接收并保存'
  const start = () => doReceiveFile(room, key, meta, ctl.signal, null, useAAD, fromLink, peerLabel).then((r) => {
    if (r === 'picker-dismissed') {
      $('#recv-actions').hidden = false
      setStatus('recv-file-status', '🟢 已就绪，点击接收并保存', 'ok')
    }
  }).catch((e) => {
    if (!ctl.signal.aborted) setStatus('recv-file-status', '❌ ' + e.message, 'err')
  })
  $('#start-recv').onclick = start
  start() // 自动开始：手势新鲜时直接弹保存选择器；被关闭/失败则显示手动按钮
}

async function doReceiveFile(room, key, meta, signal, rec, useAAD, fromLink = false, peerLabel = '链接模式') {
  // 仅在有激活手势时才自动拉起保存选择器（接受邀请的点击）；
  // 无手势（链接模式直接打开/手势过期/嵌入式 webview）直接走内存模式自动下载，
  // 避免个别环境（如 Electron webview）无手势时选择器 Promise 永久挂起
  const hasGesture = hasUserGesture()
  const safeName = sanitizeFileName(meta.name)
  // 仅链接模式启用断点续传与 IndexedDB 持久化；设备直发模式绝不把明文落盘到 IndexedDB
  const persistResume = !!fromLink

  // ---- 断点续传状态(链接模式):rec.done = 已持久化的最后数据分片序号 ----
  let done = persistResume && rec && rec.done > 0 ? Math.min(rec.done, meta.count - 1) : 0
  let sink = null
  let handle = null

  if (persistResume && rec && rec.mode === 'fs' && rec.handle) {
    // FSA 续传:句柄存于 IDB,凭"继续接收并保存"按钮的手势重新授权
    try {
      const perm = await rec.handle.queryPermission({ mode: 'readwrite' })
      if (perm !== 'granted' && !(await rec.handle.requestPermission({ mode: 'readwrite' })))
        throw new Error('目录/文件授权被拒绝')
      handle = rec.handle
      // keepExistingData + 绝对定位写入:分片边界之后的字节直接被覆盖,天然截齐
      sink = { mode: 'fs', ws: await handle.createWritable({ keepExistingData: true }) }
    } catch (e) {
      if (e && e.name === 'AbortError') return 'picker-dismissed'
      sink = null // 授权失败 → 内存模式兜底(原进度作废,从头)
    }
  } else if (persistResume && rec && rec.mode === 'mem') {
    // 内存模式续传:已持久化的分片从 IDB 按段读回(明文 http 也可用,磁盘支撑)。
    // 只有读回的片数正好等于记录的 done 才算接上；否则当作没有断点，从头收。
    const saved = await resumeDB.parts(room)
    if (Array.isArray(saved) && saved.length === rec.done) {
      sink = { mode: 'mem', parts: saved }
      done = saved.length
    }
  }
  if (!sink) done = 0 // 续传没接上（句柄授权被拒 / 分片读不回 / 本来就没有记录）：必须从头。
  // 漏掉这一步的话，下面新开的空文件会从旧断点的位置开始写——开头留一段空洞而总长度仍然
  // 对得上，完整性校验发现不了（静默损坏）。

  if (!sink) {
    const useFSA = 'showSaveFilePicker' in window && hasGesture
    if (useFSA) {
      try {
        handle = await window.showSaveFilePicker({ suggestedName: safeName })
        sink = { mode: 'fs', ws: await handle.createWritable() }
      } catch (e) {
        if (e && e.name === 'AbortError') return 'picker-dismissed' // 用户关闭了选择器 → 显示手动按钮
        // 手势过期等其他异常 → 内存模式兜底（完成后自动下载）
      }
    }
    if (!sink) {
      if (meta.size > 512 * 1024 * 1024 && !(await uiConfirm({ title: '大文件接收', body: '此浏览器不支持流式保存，大文件将占用较多内存，确定继续？', okText: '继续' }))) return 'picker-dismissed'
      sink = { mode: 'mem', parts: [] }
    }
  }
  const recOf = () => ({
    room, mode: sink.mode, done, meta: { size: meta.size, count: meta.count, name: meta.name },
    handle: sink.mode === 'fs' ? handle : undefined,
    segments: sink.mode === 'mem' ? done / PERSIST_EVERY : 0,
  })
  // 检查点落盘：仅链接模式持久化；设备直发跳过 IndexedDB 与 progressPost
  const saveRec = () => (sink.mode === 'mem'
    ? resumeDB.append(room, recOf(), done / PERSIST_EVERY - 1, sink.parts.slice(done - PERSIST_EVERY, done))
    : resumeDB.set(room, recOf()))
  if (persistResume) {
    if (sink.mode === 'fs' && handle) await saveRec() // 句柄先存,刷新后可续
    progressPost(room, done) // 元信息 + 已续传部分对齐服务端进度
  }

  setStatus('recv-file-status', done ? `↻ 继续接收（已 ${fmtBytes(done * CHUNK)}）…` : '📡 接收中…', 'warn')
  $('#fc-bar-wrap').hidden = false
  const speed = makeSpeed()
  let got = done * CHUNK
  let pos = got // FSA 绝对定位
  let j = done // 最近落定一片的绝对序号(供进度上报)
  const nextPt = chunkStream(room, key, signal, useAAD, done + 1, meta.count - 1 - done, persistResume)
  for (;;) {
    const pt = await nextPt() // GCM 验签失败会直接抛错
    if (!pt) break
    j++
    got += pt.length
    if (sink.mode === 'fs') await sink.ws.write({ type: 'write', position: pos, data: pt })
    else sink.parts.push(pt)
    pos += pt.length
    const pct = got / (meta.size || 1)
    setBar('bar-recv', pct)
    const sp = speed(got)
    $('#recv-meta').textContent =
      `已接收 ${fmtBytes(got)} / ${fmtBytes(meta.size)}（${Math.round(Math.min(1, pct) * 100)}%）`
      + (sp ? ` · ${fmtBytes(sp)}/s${fmtEta(meta.size - got, sp)}` : '')
    done = j
    if (persistResume && j % PERSIST_EVERY === 0) {
      // 检查点：先把这一段持久化，成功后才把服务端进度推到该断点——保证 server.through
      // 永不越过已持久化位置（否则重进房间会拉到已释放的分片 → 410）。
      if (sink.mode === 'mem') {
        // 内存模式：只追加新落定的这一段（整条重写的耗时随文件大小平方增长）
        await saveRec()
      } else {
        // FSA 模式的 writable 流在 close() 前不保证数据已提交（刷新/崩溃会丢弃
        // 未 close 的缓冲），所以"断点"只能按已 close 的数据推进：先 close 提交，
        // 再落盘 done，最后重开 keepExistingData 流继续绝对定位写。若只写不 close
        // 就记 done，刷新续传会从流里没提交的字节之后继续，文件中间留空洞。
        await sink.ws.close()
        await saveRec()
        sink.ws = await handle.createWritable({ keepExistingData: true })
      }
      progressPost(room, j + 1)
    }
  }

  // 完整性：累计明文长度必须与 meta.size 一致，否则不算成功、不 ack
  if (got !== meta.size) {
    if (sink.mode === 'fs') { try { await sink.ws.close() } catch {} }
    throw new Error(`完整性校验失败：文件大小 ${got} ≠ ${meta.size}`)
  }

  if (sink.mode === 'fs') {
    await sink.ws.close()
  } else {
    const blob = new Blob(sink.parts)
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = safeName
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 60_000)
  }
  if (persistResume) {
    progressPost(room, meta.count) // 全量落盘
    await resumeDB.del(room)
  }
  setBar('bar-recv', 1, true)
  setStatus('recv-file-status', `✅ 已保存 ${safeName}（${fmtBytes(meta.size)}）`, 'ok')
  addHistory({ dir: 'in', label: safeName, size: meta.size, peer: peerLabel })
  await fetchT(`/api/rooms/${room}/ack`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ proof: ackProofOf(key, room) }) }, 10_000).catch(() => {})
}

function saveEmpty(name) {
  const blob = new Blob([new Uint8Array(0)])
  const a = document.createElement('a')
  const u = URL.createObjectURL(blob)
  a.href = u
  a.download = sanitizeFileName(name)
  a.click()
  setTimeout(() => URL.revokeObjectURL(u), 30_000)
}

// 链接模式入口：从 URL fragment 取房间号与密钥
async function startReceive() {
  const frag = location.hash.slice(1)
  const m = /^([0-9A-Za-z]{10})\.([A-Za-z0-9_-]{43})$/.exec(frag)
  if (!m) { abortActiveReceive(); showView('landing'); return }
  receiveInto(m[1], fromB64(m[2]), null, true)
}

// 递归读取拖入的文件夹条目（跳过点开头隐藏项，上限 FILES_MAX）
async function collectDroppedItems(dataTransfer) {
  const items = dataTransfer.items ? [...dataTransfer.items] : []
  const entries = items
    .map((it) => (typeof it.webkitGetAsEntry === 'function' ? it.webkitGetAsEntry() : null))
    .filter(Boolean)
  if (!entries.length || !entries.some((e) => e.isDirectory)) {
    const fs = [...dataTransfer.files]
    return { isDir: false, files: fs }
  }
  const out = []
  let overflow = false
  const readAllEntries = (reader) => new Promise((res, rej) => {
    const all = []
    const step = () => reader.readEntries((batch) => {
      if (!batch.length) res(all)
      else { all.push(...batch); step() }
    }, rej)
    step()
  })
  const walk = async (entry, prefix) => {
    if (overflow) return
    if (entry.name && entry.name.startsWith('.')) return // 跳过 .git / .DS_Store 等隐藏项
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name
    if (entry.isFile) {
      if (out.length >= FILES_MAX) { overflow = true; return }
      const file = await new Promise((res, rej) => entry.file(res, rej))
      out.push({ file, rel })
    } else if (entry.isDirectory) {
      const children = await readAllEntries(entry.createReader())
      for (const ch of children) await walk(ch, rel)
    }
  }
  for (const e of entries) await walk(e, '')
  return { isDir: true, batch: out, overflow }
}

// ---------- 入口 ----------
$('#pick').onclick = (e) => { e.stopPropagation(); $('#file').click() }
$('#pick-dir').onclick = (e) => { e.stopPropagation(); $('#file-dir').click() }
$('#drop').onclick = () => $('#file').click()
const toBatch = (list) => [...list].map((f) => ({ file: f, rel: f.webkitRelativePath || f.name }))
$('#file').onchange = () => {
  const fs = [...$('#file').files]
  if (fs.length === 1) startSend('file', fs[0], selectedDevice())
  else if (fs.length > 1) startSend('batch', toBatch(fs), selectedDevice())
  $('#file').value = ''
}
$('#file-dir').onchange = () => {
  const fs = [...$('#file-dir').files]
  if (fs.length) startSend('batch', toBatch(fs), selectedDevice())
  $('#file-dir').value = ''
}
const drop = $('#drop')
for (const ev of ['dragover', 'dragenter']) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over') })
for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over') })
drop.addEventListener('drop', async (e) => {
  try {
    const res = await collectDroppedItems(e.dataTransfer)
    if (res.isDir) {
      if (res.overflow) return uiToast(`文件夹内文件数超过上限 ${FILES_MAX}，请分批发送`, 'warn')
      if (!res.batch.length) return uiToast('拖入的文件夹为空（或仅含隐藏文件）', 'warn')
      startSend('batch', res.batch, selectedDevice())
    } else {
      if (res.files.length === 1) startSend('file', res.files[0], selectedDevice())
      else if (res.files.length > 1) startSend('batch', toBatch(res.files), selectedDevice())
    }
  } catch (err) {
    uiToast('读取拖入内容失败：' + (err && err.message ? err.message : err), 'err')
  }
})
$('#send-text').onclick = () => {
  const t = $('#text').value
  if (!t.trim()) return
  if (enc.encode(t).length > CHUNK) return uiToast('文本超过 1MB 上限', 'warn')
  startSend('text', t, selectedDevice())
}
$('#text').addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault()
    $('#send-text').click()
  }
})

// 全局粘贴：粘贴文件/截图直接发送；粘贴文本时已选设备则直接发、否则填入文本框
document.addEventListener('paste', (e) => {
  if ($('#view-landing').hidden) return
  const t = e.target
  if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable)) return // 输入框内正常粘贴（含 #device-search）
  const files = e.clipboardData && e.clipboardData.files
  if (files && files.length) {
    e.preventDefault()
    const fs = [...files]
    if (fs.length === 1) startSend('file', fs[0], selectedDevice())
    else startSend('batch', toBatch(fs), selectedDevice())
    return
  }
  const text = e.clipboardData && e.clipboardData.getData('text/plain')
  if (text) {
    const dev = selectedDevice()
    if (dev) {
      e.preventDefault()
      if (enc.encode(text).length > CHUNK) {
        $('#text').value = text
        uiToast('文本超过 1MB 上限，已填入文本框', 'warn')
        $('#text').focus()
        return
      }
      startSend('text', text, dev)
    } else if (document.activeElement !== $('#text')) {
      e.preventDefault()
      $('#text').value = text
      $('#text').focus()
    }
  }
})

// 我的名片：名称可编辑（对方看到的发送者名称）
{
  const input = $('#me-name')
  let savedTimer = null
  input.value = my.name
  input.onchange = () => {
    my.name = input.value.trim().slice(0, 32) || guessName()
    input.value = my.name
    store.set('cipherlane-name', my.name)
    heartbeat()
    const saved = $('#me-saved')
    saved.hidden = false
    if (savedTimer) clearTimeout(savedTimer)
    savedTimer = setTimeout(() => { saved.hidden = true; savedTimer = null }, 1500)
  }
  $('#me-edit').onclick = () => { input.focus(); input.select() }
  $('#me-fp').onclick = async () => {
    const raw = $('#me-fp').textContent.trim()
    if (!raw) return
    const hex = raw.replace(/^#/, '')
    const ok = await copyText(raw)
    uiToast(ok ? `已复制指纹：${fmtFpGrouped(hex)}` : '复制指纹失败', ok ? 'ok' : 'err', 4000)
  }
  // 重置身份密钥：换新 X25519 身份（identity 是启动时读入的模块常量，重载页面生效最干净）。
  // 曾向你发过的设备会看到"⚠ 公钥已变化"——这正是 TOFU 在起作用
  $('#me-reset').onclick = async () => {
    const ok = await uiConfirm({
      title: '重置身份密钥？',
      body: '将生成新的 X25519 身份,旧公钥作废。曾向你发过文件的设备会看到"⚠ 公钥已变化"警示——这正是防调包机制在起作用,属预期行为。',
      okText: '重置',
      danger: true,
    })
    if (!ok) return
    const kp = X25519.genKey()
    store.set('cipherlane-sk', toB64(kp.sk))
    location.reload() // identity 是启动时读入的模块常量,重载生效最干净
  }
}

// 链接/QR 的公共来源：回环打开时升级为 LAN 地址（对方可达），由服务器 /api/version 提示
let LAN_HINT = null
// 全部可用局域网地址 [{ ip, kind }]：此刻确实在监听的私网 IPv4，服务端首选在前。
// 多网卡 / 多网段（有线接路由器 + Wi-Fi 连别人的热点）时手机只连得通其中一个——手机换了
// 网络后原来那个地址就打不开了，界面上却没有任何别的地址可选。扫码弹窗据此逐个可选。
// LAN_HINT 仍是可达性的闸门：它为 null 时一律当作"没有局域网地址"（与 lans 是否为空无关）。
let LAN_LIST = []
refreshLanHint()
// 启动时清理"房间已不在服务器上"的断点记录（后台进行，不阻塞界面）
pruneResumeRecords().catch(() => {})
function isLoopbackHost(h) {
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]'
}
function publicOrigin() {
  const loop = isLoopbackHost(location.hostname)
  const portPart = location.port ? ':' + location.port : ''
  if (loop && LAN_HINT) {
    const host = LAN_HINT.includes(':') && !LAN_HINT.startsWith('[') ? `[${LAN_HINT}]` : LAN_HINT
    return `${location.protocol}//${host}${portPart}`
  }
  return location.origin
}
function isIPv4(s) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((x) => +x <= 255)
}
// /api/version 的 lans 归一化：只认合法 IPv4、去重、保持服务端给的顺序（首选在前）。
// 旧服务器没有 lans 字段 → 空数组，弹窗退化为只有 LAN_HINT 一个地址。
function parseLanList(lans) {
  const out = []
  for (const x of Array.isArray(lans) ? lans : []) {
    const o = typeof x === 'string' ? { ip: x } : (x && typeof x === 'object' ? x : null)
    if (!o) continue
    const ip = String(o.ip || '').trim()
    const kind = o.kind === 'wifi' || o.kind === 'wired' ? o.kind : 'other'
    if (isIPv4(ip) && !out.some((y) => y.ip === ip)) out.push({ ip, kind })
  }
  return out
}
// 扫码弹窗可选的地址：LAN_HINT（服务端首选，排最前）∪ 服务端其余地址 ∪ 本页当前使用的地址。
// 页面既然是从当前地址打开的，它至少对打开者可达——它不在服务端列表里时（域名访问 /
// 显式 HOST / 旧服务器）也列出来并排在最前，而不是像以前那样把它当作唯一选项藏起其余的。
function accessLans() {
  const list = LAN_HINT ? LAN_LIST.filter((x) => x.ip !== LAN_HINT).map((x) => ({ ...x })) : []
  if (LAN_HINT) list.unshift({ ip: LAN_HINT, kind: LAN_LIST.find((x) => x.ip === LAN_HINT)?.kind || 'other' })
  const host = location.hostname
  if (host && !isLoopbackHost(host) && !list.some((x) => x.ip === host)) list.unshift({ ip: host, kind: 'other' })
  return list
}
// 默认选中哪个地址：优先"已经有别的设备在线的那个网段"（同 /24 视为同网段——热点和路由器
// 哪个在用，在线设备就是证据，手机多半和它们在同一网络），其次本页当前使用的地址，
// 最后才是服务端首选
function pickDefaultLan(lans) {
  const seg = (ip) => ip.split('.').slice(0, 3).join('.')
  const online = new Set(
    deviceCache.filter((d) => d.ip !== my.ip && !isLoopbackHost(d.ip)).map((d) => seg(d.ip)))
  const score = (x) => (online.has(seg(x.ip)) ? 2 : 0) + (x.ip === location.hostname ? 1 : 0)
  return lans.reduce((best, x) => (score(x) > score(best) ? x : best), lans[0])
}
const LAN_KIND_LABEL = { wifi: 'Wi-Fi/热点', wired: '有线/路由器', other: '局域网' }
function originForHost(ip) {
  const portPart = location.port ? ':' + location.port : ''
  const host = ip.includes(':') && !ip.startsWith('[') ? `[${ip}]` : ip
  return `${location.protocol}//${host}${portPart}`
}
// 以指定局域网地址拼出扫码访问入口（不含任何密钥）。非回环本机附 ?to=<my.ip> 供扫码端自动选中：
// 设备列表是服务端的全局视图，本机在列表里的 IP 与手机走哪个地址进来无关。
function accessTargetFor(ip) {
  const base = originForHost(ip)
  const attachTo = !!(my.ip && !isLoopbackHost(my.ip))
  return { reachable: true, url: attachTo ? `${base}/?to=${encodeURIComponent(my.ip)}` : `${base}/`, autoSelect: attachTo, upgraded: isLoopbackHost(location.hostname) }
}
// 首页「扫码访问」二维码弹窗：不含任何密钥；非回环本机附 ?to=<ip> 供扫码端自动选中。
// 本机有多个局域网地址时顶部多一排可点选的地址（见 accessLans），二维码/地址随选中项切换。
{
  const trigger = $('#me-qr')
  const mask = $('#qr-modal-mask')
  const closeBtn = $('#qr-modal-close')
  const codeBox = $('#qr-modal-code')
  const errBox = $('#qr-modal-err')
  const urlRow = $('#qr-modal-url-row')
  const urlEl = $('#qr-modal-url')
  const copyBtn = $('#qr-modal-copy')
  const tipEl = $('#qr-modal-tip')
  const liveEl = $('#qr-modal-live')
  const netsWrap = $('#qr-modal-nets')
  const netList = $('#qr-modal-net-list')
  let lastFocus = null
  let currentUrl = ''
  // 多地址时当前选中的那个；单地址时为 null（弹窗与以前完全一样）
  let selLan = null
  // 已渲染的地址列表签名（地址 + 类型）：没变就不重建按钮，点击只切换选中态
  let netsSig = ''
  let tick = 0

  const closeQrModal = () => {
    if (!qrModalOpen) return
    qrModalOpen = false
    mask.hidden = true
    if (qrPollTimer) { clearInterval(qrPollTimer); qrPollTimer = null }
    document.removeEventListener('keydown', onQrKey)
    if (lastFocus && typeof lastFocus.focus === 'function') lastFocus.focus()
    lastFocus = null
  }
  const onQrKey = (e) => {
    if (e.key === 'Escape') { closeQrModal(); return }
    if (e.key === 'Tab') {
      const focusables = [closeBtn, ...netList.children, copyBtn].filter((el) => el && !el.hidden && el.offsetParent !== null)
      if (!focusables.length) return
      const first = focusables[0], last = focusables[focusables.length - 1]
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
    }
  }

  // 多地址时渲染一排可点选的地址（单选语义）。类型标注只在列表里确有不同类型时出现——
  // 两张有线网卡都写"有线/路由器"只是噪音。
  function renderNets(lans) {
    if (lans.length < 2) {
      netsWrap.hidden = true
      netList.innerHTML = ''
      netsSig = ''
      selLan = null
      return
    }
    netsWrap.hidden = false
    if (!lans.some((x) => x.ip === selLan)) selLan = pickDefaultLan(lans).ip
    const sig = lans.map((x) => x.ip + '\u0000' + x.kind).join('\u0001')
    if (sig === netsSig) return
    netsSig = sig
    const withKind = new Set(lans.map((x) => x.kind)).size > 1
    netList.innerHTML = ''
    for (const x of lans) {
      const on = x.ip === selLan
      const b = document.createElement('button')
      b.type = 'button'
      b.className = 'qr-net' + (on ? ' selected' : '')
      b.dataset.ip = x.ip
      b.setAttribute('role', 'radio')
      b.setAttribute('aria-checked', on ? 'true' : 'false')
      if (x.ip === location.hostname) b.title = '本页当前使用的地址'
      b.innerHTML = '<span class="qr-net-ip"></span><span class="qr-net-kind dim"></span>'
      b.querySelector('.qr-net-ip').textContent = x.ip
      b.querySelector('.qr-net-kind').textContent = withKind ? LAN_KIND_LABEL[x.kind] : ''
      b.onclick = () => {
        if (selLan === x.ip) return
        selLan = x.ip
        for (const el of netList.children) {
          const now = el.dataset.ip === selLan
          el.classList.toggle('selected', now)
          el.setAttribute('aria-checked', now ? 'true' : 'false')
        }
        renderTarget(lans)
      }
      netList.appendChild(b)
    }
  }
  function renderTarget(lans) {
    if (!lans.length) {
      currentUrl = ''
      codeBox.hidden = true
      codeBox.innerHTML = ''
      urlRow.hidden = true
      errBox.hidden = false
      errBox.textContent = '未检测到局域网地址：请确认设备已连入 Wi-Fi，或检查服务是否仅监听了 127.0.0.1（HOST 配置）。'
      tipEl.textContent = '连入局域网后这里会自动出现可供手机扫码的地址。'
      liveEl.hidden = true
      return
    }
    const target = accessTargetFor(selLan || lans[0].ip)
    currentUrl = target.url
    const svg = QRCode.svg(target.url, 200)
    if (svg) {
      codeBox.innerHTML = svg
      codeBox.hidden = false
      errBox.hidden = true
    } else {
      codeBox.hidden = true
      codeBox.innerHTML = ''
      errBox.hidden = false
      errBox.textContent = '当前地址超过二维码容量上限（271B），请直接复制下方地址访问。'
    }
    urlEl.textContent = target.url
    urlRow.hidden = false
    const httpsNote = location.protocol === 'https:' ? '（内网自签 HTTPS 需先信任 CA 证书）' : ''
    tipEl.textContent = lans.length > 1
      ? `本机有多个局域网地址：手机连的是哪个网络，就点上面的对应地址再扫码；扫码后自动选中本机。${httpsNote}`
      : target.autoSelect
        ? `请确保手机与本机在同一 Wi-Fi / 局域网下；扫码后会自动选中本机，可直接发文件。${httpsNote}`
        : (target.upgraded
          ? `已自动切换为局域网地址；请确保手机与本机在同一 Wi-Fi 下扫码访问。${httpsNote}`
          : `请确保手机与本机在同一 Wi-Fi / 局域网下；扫码后即可双向直传。${httpsNote}`)
  }
  // 弹窗内容整体对账：地址列表（Wi-Fi 刚连上 / 换网后多出或消失的地址）→ 二维码与地址 → 上线提示。
  // 上线提示只在能扫码时有意义：没有局域网地址时它只会顶着告警显示一句"等待手机扫码加入"。
  function renderModal() {
    const lans = accessLans()
    renderNets(lans)
    renderTarget(lans)
    if (lans.length) updateQrModalLive(deviceCache.filter((d) => d.ip !== my.ip))
  }

  const openQrModal = async () => {
    lastFocus = document.activeElement
    if (!my.ip) await heartbeat()
    qrBaselineIps = new Set(deviceCache.filter((d) => d.ip !== my.ip).map((d) => d.ip))
    qrModalOpen = true
    renderModal() // 先用已有的地址列表立即画出，点击不等网络
    mask.hidden = false
    closeBtn.focus()
    document.addEventListener('keydown', onQrKey)
    // 弹窗开启期间加快设备列表刷新（1.5s），手机扫码后近乎实时看到上线反馈；
    // 地址列表每 3s 与服务端对齐一次：换网后多出 / 消失的地址、以及"还没连上局域网"
    // 的空态都自动更新，不用关掉弹窗再点一次。打开这一刻也先对齐一次（页面加载后可能换过网）
    if (qrPollTimer) clearInterval(qrPollTimer)
    tick = 0
    qrPollTimer = setInterval(() => {
      refreshDevices()
      if (tick++ % 2 === 1) refreshLanHint().then(renderModal, renderModal)
    }, 1500)
    refreshDevices()
    refreshLanHint().then(renderModal, renderModal)
  }

  if (trigger && mask) {
    trigger.onclick = openQrModal
    closeBtn.onclick = closeQrModal
    mask.onclick = (e) => { if (e.target === mask) closeQrModal() }
    copyBtn.onclick = async () => {
      if (!currentUrl) return
      const ok = await copyText(currentUrl)
      copyBtn.textContent = ok ? '已复制 ✓' : '复制失败'
      setTimeout(() => { copyBtn.textContent = '复制地址' }, 1500)
    }
  }
}

// ---------- 主题与会话历史初始化 ----------
applyTheme(resolveTheme())
if ($('#theme-toggle')) {
  $('#theme-toggle').onclick = () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'
    store.set('cipherlane-theme', next)
    applyTheme(next)
  }
}
if ($('#history-clear')) {
  $('#history-clear').onclick = () => {
    sessionHistory.length = 0
    renderHistory()
  }
}

// ---------- 启动 ----------
if (location.hash.length > 1) {
  startReceive()
} else {
  showView('landing')
}
// 同标签页粘贴新接收链接时（仅 hash 变化不重载文档）重新进入接收；hash 被清空 =
// 用户退出了这次接收 → 同时中止仍在跑的那一路，避免后台流水线继续写隐藏视图
window.addEventListener('hashchange', () => {
  if (location.hash.length > 1) startReceive()
  else if (activeReceiveCtl) { abortActiveReceive(); showView('landing') }
})
// 心跳 + 设备列表刷新 + 邀请监听（所有模式下常驻）
$('#me-avatar').innerHTML = Avatar.placeholder(36) // 中性占位，拿到真实 IP 后由 syncMeCard 更新
heartbeat().then(refreshDevices)
setInterval(() => { heartbeat().then(refreshDevices) }, 5000)
// 后台标签页切回前台时立即同步心跳与设备列表（无需等下一个 5s 定时器）
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) heartbeat().then(refreshDevices)
})
pollOffers()
