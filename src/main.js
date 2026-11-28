import './style.css'
import { io } from 'socket.io-client'

const socket = io({ autoConnect: false, reconnection: true })
const app = document.querySelector('#app')
let activeRoom = null
let authenticatedUsername = null
let isAuthConnecting = false
let currentState = null
let messageTimer = null

function showAuth(message = '', mode = 'login') {
  activeRoom = null
  currentState = null
  const creating = mode === 'create'
  app.innerHTML = `
    <main class="container">
      <header>
        <h1>Study Together</h1>
        <p>みんなで集中できるオンライン勉強部屋</p>
      </header>
      <div class="connection" id="connection"></div>
      <section class="panel auth-panel">
        <h2>アカウント</h2>
        <div class="auth-modes" role="group" aria-label="アカウント操作">
          <button id="loginMode" type="button" class="mode-choice" aria-pressed="${!creating}">ログイン</button>
          <button id="createMode" type="button" class="mode-choice" aria-pressed="${creating}">新規作成</button>
        </div>
        <form id="authForm">
          <label for="accountName">アカウント名</label>
          <input id="accountName" name="username" placeholder="3〜20文字" maxlength="20" autocomplete="username" required>
          <label for="accountPassword">数字4桁のパスワード</label>
          <input id="accountPassword" name="password" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="${creating ? 'new-password' : 'current-password'}" placeholder="••••" required>
          <p class="field-hint">${creating ? 'アカウント名は3〜20文字。パスワードを忘れると復旧できないので、忘れないようにしてください。' : '登録済みのアカウント名とパスワードを入力してください。'}</p>
          <button id="authSubmit" type="submit">${creating ? 'アカウントを作成' : 'ログイン'}</button>
        </form>
        <p class="notice" id="notice" role="status">${escapeHtml(message)}</p>
      </section>
    </main>
  `
  document.querySelector('#loginMode').addEventListener('click', () => showAuth('', 'login'))
  document.querySelector('#createMode').addEventListener('click', () => showAuth('', 'create'))
  document.querySelector('#authForm').addEventListener('submit', (event) => submitAuth(event, mode))
  updateConnection()
}

async function submitAuth(event, mode) {
  event.preventDefault()
  const username = document.querySelector('#accountName').value.trim()
  const password = document.querySelector('#accountPassword').value
  const button = document.querySelector('#authSubmit')
  button.disabled = true
  try {
    const response = await fetch(`/api/auth/${mode}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    })
    const result = await response.json()
    if (!response.ok) {
      setNotice(result.error || '処理できませんでした。')
      return
    }
    authenticatedUsername = result.username
    isAuthConnecting = true
    setNotice('ログインしています…')
    updateConnection()
    socket.connect()
  } catch {
    setNotice('サーバーに接続できません。時間をおいてもう一度お試しください。')
  } finally {
    if (button.isConnected) button.disabled = false
  }
}

async function restoreSession() {
  try {
    const response = await fetch('/api/auth/session', { cache: 'no-store' })
    if (!response.ok) return
    const result = await response.json()
    authenticatedUsername = result.username
    isAuthConnecting = true
    updateConnection()
    socket.connect()
  } catch {
    setNotice('サーバーに接続できません。時間をおいてもう一度お試しください。')
  }
}

function showHome(message = '') {
  if (!authenticatedUsername) return showAuth('ログインしてください。')
  activeRoom = null
  currentState = null
  app.innerHTML = `
    <main class="container">
      <header>
        <h1>Study Together</h1>
        <p>みんなで集中できるオンライン勉強部屋</p>
      </header>
      <div class="connection" id="connection"></div>
      <section class="panel account-panel">
        <span>ログイン中</span><strong id="signedInName"></strong>
        <button id="logout" type="button" class="secondary logout-button">ログアウト</button>
      </section>
      <p class="field-hint account-hint">部屋ではアカウント名が表示されます。</p>
      <section class="panel">
        <h2>勉強部屋を作る</h2>
        <button id="create">部屋を作成する</button>
      </section>
      <section class="panel">
        <h2>勉強部屋に参加する</h2>
        <input id="roomCode" placeholder="部屋コードを入力" maxlength="6" autocomplete="off" value="${new URLSearchParams(location.search).get('room')?.replace(/[&<>"']/g, '') || ''}">
        <button id="join">部屋に参加する</button>
      </section>
      <p class="notice" id="notice" role="status">${escapeHtml(message)}</p>
      <p class="notice">同じ部屋コードを使うと、友だちと一緒に集中できます。</p>
    </main>
  `
  document.querySelector('#signedInName').textContent = authenticatedUsername
  document.querySelector('#create').addEventListener('click', () => {
    request('room:create', {}, enterRoom)
  })
  document.querySelector('#join').addEventListener('click', () => {
    const codeInput = document.querySelector('#roomCode')
    if (!codeInput.value.trim()) return setNotice('部屋コードを入力してください。')
    request('room:join', { code: codeInput.value }, enterRoom)
  })
  document.querySelector('#logout').addEventListener('click', logoutAccount)
  updateConnection()
}

async function logoutAccount() {
  try {
    const response = await fetch('/api/auth/logout', { method: 'POST' })
    if (!response.ok) return setNotice('ログアウトできませんでした。もう一度お試しください。')
  } catch {
    return setNotice('ログアウトできません。接続を確認してください。')
  }
  socket.disconnect()
  authenticatedUsername = null
  isAuthConnecting = false
  history.replaceState(null, '', location.pathname)
  showAuth('ログアウトしました。', 'login')
}

function setNotice(message) {
  const notice = document.querySelector('#notice')
  if (notice) notice.textContent = message
}

function request(event, payload, onSuccess) {
  if (!socket.connected) return setNotice('サーバーに接続中です。少し待ってからもう一度お試しください。')
  socket.emit(event, payload, (result) => {
    if (result?.error) return setNotice(result.error)
    onSuccess(result.state)
  })
}

function enterRoom(state) {
  activeRoom = state.code
  history.replaceState(null, '', `?room=${encodeURIComponent(activeRoom)}`)
  renderRoom(state)
}

function renderRoom(state) {
  currentState = state
  if (document.querySelector('#participants')) {
    updateRoom(state)
    return
  }
  app.innerHTML = `
    <main class="container room-container">
      <header class="room-header">
        <div class="room-code-box"><span>ROOM CODE</span><strong id="code"></strong><button class="copy-button" id="share">招待リンクをコピー</button></div>
        <h1>Study Together</h1>
        <p>このリンクを友だちに送ると、同じ部屋に参加できます。</p>
      </header>
      <div class="connection" id="connection"></div>
      <section class="panel">
        <h2>参加者 <span class="count" id="count"></span></h2>
        <ul class="participants" id="participants"></ul>
      </section>
      <section class="panel timer-panel">
        <h2>タイマー</h2>
        <div class="timer-mode-toggle" role="group" aria-label="タイマーの種類">
          <button id="personalMode" type="button" class="mode-choice">自分のタイマー</button>
          <button id="sharedMode" type="button" class="mode-choice">みんなで同じタイマー</button>
        </div>
        <h2 id="mode"></h2>
        <div id="time" class="time">25:00</div>
        <div class="timer-actions">
          <button id="start">スタート</button>
          <button id="reset" class="secondary">リセット</button>
          <button id="switch" class="secondary">休憩モードに切り替え</button>
        </div>
        <p id="timerHint" class="notice"></p>
        <p id="timerStatus" class="chat-status" role="status"></p>
      </section>
      <section class="panel chat-panel">
        <h2>部屋のチャット</h2>
        <p class="field-hint">この部屋の参加者にメッセージが届きます。</p>
        <ul id="messages" class="messages" aria-live="polite" aria-label="チャットメッセージ"></ul>
        <p id="chatStatus" class="chat-status" role="status"></p>
        <form id="chatForm" class="chat-form">
          <label class="visually-hidden" for="chatInput">メッセージ</label>
          <input id="chatInput" maxlength="300" autocomplete="off" placeholder="メッセージを入力" required>
          <button type="submit">送信</button>
        </form>
      </section>
      <button id="back" class="secondary leave-button">部屋を出る</button>
    </main>
  `
  document.querySelector('#start').addEventListener('click', () => timerAction('toggle'))
  document.querySelector('#reset').addEventListener('click', () => timerAction('reset'))
  document.querySelector('#switch').addEventListener('click', () => timerAction('switch'))
  document.querySelector('#personalMode').addEventListener('click', () => socket.emit('timer:mode', { mode: 'personal' }))
  document.querySelector('#sharedMode').addEventListener('click', () => socket.emit('timer:mode', { mode: 'shared' }))
  document.querySelector('#participants').addEventListener('change', (event) => {
    if (event.target.matches('[data-status-select]')) socket.emit('status:set', { status: event.target.value })
  })
  document.querySelector('#share').addEventListener('click', shareRoom)
  document.querySelector('#chatForm').addEventListener('submit', (event) => {
    event.preventDefault()
    const input = document.querySelector('#chatInput')
    const text = input.value.trim()
    if (!text) return
    if (!socket.connected) {
      document.querySelector('#chatStatus').textContent = 'サーバーに接続していません。'
      return
    }
    socket.emit('chat:send', { text })
    input.value = ''
    input.focus()
  })
  document.querySelector('#back').addEventListener('click', () => {
    socket.emit('room:leave')
    history.replaceState(null, '', location.pathname)
    showHome('部屋を退出しました。')
  })
  updateRoom(state)
  renderMessages(state.messages || [])
  updateConnection()
}

function updateRoom(state) {
  currentState = state
  const code = document.querySelector('#code')
  if (!code) return
  code.textContent = state.code
  document.querySelector('#count').textContent = `${state.participants.length}人`
  document.querySelector('#participants').innerHTML = state.participants
    .map((person) => {
      const status = person.status || 'study'
      const statusControl = person.id === socket.id
        ? `<select class="status-select" data-status-select aria-label="自分の状態"><option value="study" ${status === 'study' ? 'selected' : ''}>勉強中</option><option value="break" ${status === 'break' ? 'selected' : ''}>休憩中</option><option value="away" ${status === 'away' ? 'selected' : ''}>離席中</option></select>`
        : `<span class="status-pill status-${status}">${statusLabel(status)}</span>`
      return `<li><span class="avatar">${escapeHtml(person.name.slice(0, 1))}</span><span class="person-name">${escapeHtml(person.name)}${person.id === socket.id ? '<small>あなた</small>' : ''}</span>${statusControl}</li>`
    })
    .join('')
  document.querySelector('#personalMode').setAttribute('aria-pressed', String(state.timerMode !== 'shared'))
  document.querySelector('#sharedMode').setAttribute('aria-pressed', String(state.timerMode === 'shared'))
  const me = state.participants.find((person) => person.id === socket.id)
  const timer = state.timerMode === 'shared' ? state.timer : me?.timer
  if (!timer) return
  const activity = timer.mode === 'study' ? '集中モード' : '休憩モード'
  document.querySelector('#mode').textContent = state.timerMode === 'shared' ? `共通 ${activity}` : `自分の${activity}`
  document.querySelector('#timerHint').textContent = state.timerMode === 'shared'
    ? 'スタート・休憩切替は部屋のみんなに反映されます。'
    : 'このタイマーは自分だけに反映されます。'
  document.querySelector('#start').textContent = timer.running ? '一時停止' : timer.remaining === 0 ? '完了' : 'スタート'
  document.querySelector('#start').disabled = timer.remaining === 0 && !timer.running
  document.querySelector('#switch').textContent = timer.mode === 'study' ? '休憩に切り替え' : '集中に切り替え'
  updateTime()
}

function statusLabel(status) {
  return ({ study: '勉強中', break: '休憩中', away: '離席中' })[status] || '勉強中'
}

function updateTime() {
  if (!currentState) return
  const me = currentState.participants.find((person) => person.id === socket.id)
  const timer = currentState.timerMode === 'shared' ? currentState.timer : me?.timer
  if (!timer) return
  const remaining = timer.running && timer.endsAt
    ? Math.max(0, Math.ceil((timer.endsAt - Date.now()) / 1000))
    : timer.remaining
  const display = document.querySelector('#time')
  if (display) display.textContent = `${String(Math.floor(remaining / 60)).padStart(2, '0')}:${String(remaining % 60).padStart(2, '0')}`
}

function timerAction(action) {
  request('timer:action', { action }, updateRoom)
}

function renderMessages(messages) {
  const list = document.querySelector('#messages')
  if (!list) return
  list.innerHTML = ''
  messages.forEach(appendMessage)
  list.scrollTop = list.scrollHeight
}

function appendMessage(message) {
  const list = document.querySelector('#messages')
  if (!list) return
  const item = document.createElement('li')
  const isOwn = message.senderId === socket.id
  item.className = `message${isOwn ? ' own' : ''}`
  const time = new Intl.DateTimeFormat('ja-JP', { hour: '2-digit', minute: '2-digit' }).format(new Date(message.createdAt))
  item.innerHTML = `
    <span class="message-avatar" aria-hidden="true">${escapeHtml(message.name.slice(0, 1))}</span>
    <div class="message-bubble">
      <div class="message-meta"><strong>${escapeHtml(message.name)}</strong>${isOwn ? '<span class="message-you">あなた</span>' : ''}<time>${time}</time></div>
      <p>${escapeHtml(message.text)}</p>
    </div>
  `
  list.append(item)
  list.scrollTop = list.scrollHeight
}

async function shareRoom() {
  const url = new URL(location.href)
  url.search = `?room=${encodeURIComponent(activeRoom)}`
  try {
    await navigator.clipboard.writeText(url.toString())
    const button = document.querySelector('#share')
    button.textContent = 'コピーしました！'
    clearTimeout(messageTimer)
    messageTimer = setTimeout(() => { if (button.isConnected) button.textContent = '招待リンクをコピー' }, 1800)
  } catch {
    setNotice('このページのURLをコピーして、部屋コードも伝えてください。')
  }
}

function updateConnection() {
  const status = document.querySelector('#connection')
  if (!status) return
  status.textContent = socket.connected
    ? '● オンライン'
    : document.querySelector('#authForm') && !isAuthConnecting
      ? '● ログインしてください'
      : '● サーバーに接続中…'
  status.classList.toggle('offline', !socket.connected)
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character])
}

socket.on('connect', updateConnection)
socket.on('disconnect', updateConnection)
socket.on('auth:ready', ({ username } = {}) => {
  if (typeof username !== 'string') return
  isAuthConnecting = false
  authenticatedUsername = username
  showHome()
})
socket.on('connect_error', (error) => {
  isAuthConnecting = false
  updateConnection()
  if (error.message === 'AUTH_REQUIRED') {
    authenticatedUsername = null
    showAuth('アカウントを作成するか、ログインしてください。', 'login')
  } else if (error.message === 'ORIGIN_REJECTED') {
    authenticatedUsername = null
    showAuth('安全のため、この接続元からはログインできません。ページを開き直してください。', 'login')
  } else if (document.querySelector('#authForm')) {
    setNotice('サーバーに接続できません。少し待ってからお試しください。')
  } else if (!authenticatedUsername) {
    showAuth('サーバーに接続できません。少し待ってからお試しください。', 'login')
  }
})
socket.on('room:state', (state) => {
  if (activeRoom && state.code === activeRoom) updateRoom(state)
})
socket.on('chat:message', (message) => {
  if (activeRoom) appendMessage(message)
})
socket.on('chat:error', ({ message }) => {
  const status = document.querySelector('#chatStatus')
  if (status) status.textContent = message
})
socket.on('timer:finished', ({ mode } = {}) => {
  if (!activeRoom || !document.querySelector('#timerStatus')) return
  document.querySelector('#timerStatus').textContent = mode === 'shared'
    ? '共通タイマーが終了しました。お疲れさま！'
    : 'あなたのタイマーが終了しました。お疲れさま！'
})
setInterval(updateTime, 250)
showAuth()
restoreSession()
