/* cipherlane · 控制面板 —— 打开主页 / 停止服务 / 关于 / 检查更新 */
'use strict'

const $ = (s) => document.querySelector(s)
// 主题与主页同步（读取 cipherlane-theme，未设置时跟随系统浅/深色）
;(() => {
  try {
    const saved = localStorage.getItem('cipherlane-theme')
    const light = saved === 'light' || (!saved && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches)
    document.documentElement.dataset.theme = light ? 'light' : 'dark'
  } catch {}
})()
const token = location.hash.slice(1) // 停机令牌：仅本页持有，浏览器规范保证不过网
const show = (msg, cls) => {
  const el = $('#result')
  el.textContent = msg
  el.className = 'result' + (cls ? ' ' + cls : '')
}

function fmtUptime(ms) {
  const s = Math.max(0, Math.floor(ms / 1000))
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60)
  return h ? `${h} 时 ${m} 分` : m ? `${m} 分 ${s % 60} 秒` : `${s} 秒`
}

function uiConfirm({ title, body, okText = '确定', danger = false }) {
  return new Promise((resolve) => {
    const mask = $('#modal-mask')
    const ok = $('#modal-ok')
    const cancel = $('#modal-cancel')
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
      resolve(v)
    }
    const onKey = (e) => { if (e.key === 'Escape') close(false) }
    ok.onclick = () => close(true)
    cancel.onclick = () => close(false)
    mask.onclick = (e) => { if (e.target === mask) close(false) }
    document.addEventListener('keydown', onKey)
  })
}

let lanHint = null // 服务器提示的首选局域网地址（随 2s 轮询自动更新，换网/开机后连网无需刷新页面）
let lanListSig = ''
const KIND_LABEL = { wifi: 'Wi-Fi/热点', wired: '有线/路由器', other: '局域网' }

function renderLanList(lans) {
  const wrap = $('#lan-list-wrap')
  const box = $('#lan-list')
  if (!wrap || !box) return
  const valid = (Array.isArray(lans) ? lans : []).filter((x) => x && typeof x.ip === 'string' && x.ip)
  if (valid.length < 2) {
    wrap.hidden = true
    box.innerHTML = ''
    lanListSig = ''
    return
  }
  const sig = valid.map((x) => x.ip + '\u0000' + (x.kind || '')).join('\u0001')
  wrap.hidden = false
  if (sig === lanListSig) return
  lanListSig = sig
  const portPart = location.port ? ':' + location.port : ''
  const withKind = new Set(valid.map((x) => x.kind || 'other')).size > 1
  box.innerHTML = ''
  for (const x of valid) {
    const a = document.createElement('a')
    a.className = 'lan-chip'
    a.href = `${location.protocol}//${x.ip}${portPart}/`
    a.target = '_blank'
    a.rel = 'noopener'
    const ipEl = document.createElement('span')
    ipEl.textContent = x.ip
    a.appendChild(ipEl)
    if (withKind) {
      const kEl = document.createElement('span')
      kEl.className = 'lan-chip-kind'
      kEl.textContent = KIND_LABEL[x.kind] || KIND_LABEL.other
      a.appendChild(kEl)
    }
    box.appendChild(a)
  }
}

async function refresh() {
  try {
    const j = await (await fetch('/api/version')).json()
    $('#ver').textContent = 'v' + j.version
    $('#rooms').textContent = j.rooms
    $('#uptime').textContent = fmtUptime(Date.now() - j.startedAt)
    lanHint = j.lan || null
    renderLanList(j.lans)
    $('#dot').classList.add('on')
  } catch {
    $('#dot').classList.remove('on')
    $('#uptime').textContent = '已停止'
  }
}

$('#open').onclick = () => {
  const loop = location.hostname === '127.0.0.1' || location.hostname === 'localhost' || location.hostname === '::1'
  const portPart = location.port ? ':' + location.port : ''
  window.open(loop && lanHint ? `${location.protocol}//${lanHint}${portPart}/` : '/', '_blank')
}

$('#about').onclick = () => { $('#about-box').hidden = !$('#about-box').hidden }

$('#stop').onclick = async () => {
  if (!token) return show('⚠️ 本会话未携带停机令牌（请从应用列表或启动器打开面板）', 'warn')
  const ok = await uiConfirm({
    title: '退出密道？',
    body: '服务将停止，正在进行的传输任务会中断。',
    okText: '停止服务',
    danger: true,
  })
  if (!ok) return
  try {
    const r = await fetch('/api/shutdown', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    })
    if (r.ok) {
      show('✅ 已退出。可从应用列表重新开启 cipherlane。', 'ok')
      $('#dot').classList.remove('on')
    } else show('❌ 停止失败：' + r.status + '（令牌无效或非本机）', 'err')
  } catch (e) { show('❌ ' + e.message, 'err') }
}

$('#update').onclick = async () => {
  show('⟳ 正在检查更新…', 'dim')
  try {
    const j = await (await fetch('/api/update')).json()
    if (!j.source) return show('ℹ️ 当前 v' + j.current + '。' + (j.message || '未配置更新源'), 'dim')
    if (j.error) return show('⚠️ 更新源不可达：' + j.error, 'warn')
    if (j.newer) show(`🟢 有新版本：v${j.current} → v${j.latest}（更新源：${j.source}）`, 'ok')
    else show(`✅ 已是最新：v${j.current}（更新源报告 v${j.latest}）`, 'ok')
  } catch (e) { show('❌ ' + e.message, 'err') }
}

refresh()
setInterval(refresh, 2000)
