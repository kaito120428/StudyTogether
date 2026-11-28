import express from 'express'
import { createServer } from 'node:http'
import { randomBytes, randomInt, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { Server } from 'socket.io'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const scryptAsync = promisify(scrypt)
const app = express()
const httpServer = createServer(app)
const io = new Server(httpServer, { maxHttpBufferSize: 1e5 })
const rooms = new Map()
const sessions = new Map()
const authRateLimits = new Map()
const pendingAccountNames = new Set()
const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const roomCodePattern = /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{6}$/
const maxRooms = 100
const maxParticipants = 12
const maxConnections = 100
const maxAccounts = 5000
const sessionLifetimeMs = 7 * 24 * 60 * 60 * 1000
const dataDirectory = path.join(__dirname, 'data')
const accountsFile = path.join(dataDirectory, 'accounts.json')

function loadAccounts() {
  if (!existsSync(accountsFile)) return []
  const saved = JSON.parse(readFileSync(accountsFile, 'utf8'))
  if (!saved || !Array.isArray(saved.accounts)) throw new Error('アカウント保存ファイルを読み込めません。')
  return saved.accounts.filter((account) =>
    account && typeof account.username === 'string' && typeof account.key === 'string' &&
    typeof account.salt === 'string' && typeof account.passwordHash === 'string'
  )
}

const accounts = loadAccounts()
const dummyPasswordSalt = randomBytes(16)
const dummyPasswordHash = derivePassword('0000', dummyPasswordSalt)

function saveAccounts() {
  mkdirSync(dataDirectory, { recursive: true })
  const temporaryFile = path.join(dataDirectory, `accounts-${randomBytes(8).toString('hex')}.tmp`)
  writeFileSync(temporaryFile, JSON.stringify({ accounts }, null, 2), { encoding: 'utf8', mode: 0o600 })
  renameSync(temporaryFile, accountsFile)
}

function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim().normalize('NFKC') : ''
}

function usernameKey(value) {
  return normalizeUsername(value).toLocaleLowerCase('ja-JP')
}

function validUsername(value) {
  return /^[\p{L}\p{N}_-]{3,20}$/u.test(value)
}

async function derivePassword(password, salt) {
  return scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })
}

function requestAddress(request) {
  const forwardedAddress = request.headers['cf-connecting-ip']
  if (typeof forwardedAddress === 'string' && forwardedAddress.length < 100) return forwardedAddress
  return request.socket?.remoteAddress || 'unknown'
}

function originMatchesHost(headers) {
  const configuredPublicOrigin = process.env.STUDY_PUBLIC_ORIGIN || 'https://pts-signed-very-pack.trycloudflare.com'
  const allowedPublicUrl = new URL(configuredPublicOrigin)
  if (typeof headers.origin !== 'string') {
    const requestHost = (typeof headers['x-forwarded-host'] === 'string' ? headers['x-forwarded-host'] : headers.host || '').split(',')[0].trim().toLowerCase()
    const requestProtocol = (typeof headers['x-forwarded-proto'] === 'string' ? headers['x-forwarded-proto'] : '').split(',')[0].trim().toLowerCase()
    return headers['sec-fetch-site'] === 'same-origin'
      && requestHost === allowedPublicUrl.host.toLowerCase()
      && requestProtocol === allowedPublicUrl.protocol.slice(0, -1)
  }
  try {
    const origin = new URL(headers.origin)
    const explicitlyAllowedOrigins = new Set([
      allowedPublicUrl.origin,
    ])
    if (explicitlyAllowedOrigins.has(origin.origin)) return true
    const forwardedHost = headers['x-forwarded-host']
    const requestHost = (typeof forwardedHost === 'string' ? forwardedHost : headers.host || '').split(',')[0].trim().toLowerCase()
    const forwardedProtocol = headers['x-forwarded-proto']
    const requestProtocol = (typeof forwardedProtocol === 'string' ? forwardedProtocol : origin.protocol.slice(0, -1)).split(',')[0].trim().toLowerCase()
    if (!requestHost) return false
    const hostMatches = origin.host.toLowerCase() === requestHost
      || (['localhost', '127.0.0.1'].includes(origin.hostname) && ['localhost', '127.0.0.1'].includes(requestHost.split(':')[0]) && Number(origin.port || 80) === 5173)
    return hostMatches && origin.protocol === `${requestProtocol}:`
  } catch {
    return false
  }
}

function consumeAuthRateLimit(key, limit, windowMs) {
  const now = Date.now()
  if (authRateLimits.size > 10000) {
    for (const [rateKey, record] of authRateLimits) {
      if (record.resetAt <= now) authRateLimits.delete(rateKey)
    }
  }
  if (authRateLimits.size >= 10000 && !authRateLimits.has(key)) return windowMs
  let record = authRateLimits.get(key)
  if (!record || record.resetAt <= now) {
    record = { count: 0, resetAt: now + windowMs }
    authRateLimits.set(key, record)
  }
  if (record.count >= limit) return record.resetAt - now
  record.count += 1
  return 0
}

function getCookie(cookieHeader, name) {
  if (typeof cookieHeader !== 'string') return ''
  for (const item of cookieHeader.split(';')) {
    const [key, ...value] = item.trim().split('=')
    if (key === name) return value.join('=')
  }
  return ''
}

function setSessionCookie(request, response, token, maxAgeSeconds) {
  const secure = request.secure || request.headers['x-forwarded-proto']?.split(',')[0].trim() === 'https'
  response.setHeader('Cache-Control', 'no-store')
  response.setHeader('Set-Cookie', `study_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure ? '; Secure' : ''}`)
}

function createSession(account, request, response) {
  const now = Date.now()
  for (const [token, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(token)
  }
  if (sessions.size >= 10000) sessions.delete(sessions.keys().next().value)
  const token = randomBytes(32).toString('base64url')
  const expiresAt = Date.now() + sessionLifetimeMs
  sessions.set(token, { key: account.key, username: account.username, expiresAt })
  setSessionCookie(request, response, token, sessionLifetimeMs / 1000)
}

function accountForSocket(socket) {
  const token = socket.data.sessionToken
  const session = sessions.get(token)
  if (!session || session.expiresAt <= Date.now()) {
    if (token) sessions.delete(token)
    return null
  }
  if (session.key !== socket.data.accountKey) return null
  return { key: session.key, username: socket.data.accountName }
}

io.use((socket, next) => {
  if (!originMatchesHost(socket.handshake.headers)) return next(new Error('ORIGIN_REJECTED'))
  const token = getCookie(socket.handshake.headers.cookie, 'study_session')
  const session = sessions.get(token)
  if (!session || session.expiresAt <= Date.now()) {
    if (token) sessions.delete(token)
    return next(new Error('AUTH_REQUIRED'))
  }
  const account = accounts.find((item) => item.key === session.key)
  if (!account) return next(new Error('AUTH_REQUIRED'))
  socket.data.sessionToken = token
  socket.data.accountKey = account.key
  socket.data.accountName = account.username
  next()
})

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function safeReply(reply) {
  return typeof reply === 'function' ? reply : () => {}
}

function isRateLimited(socket, key, interval) {
  const now = Date.now()
  if (now - (socket.data[key] || 0) < interval) return true
  socket.data[key] = now
  return false
}

function createCode() {
  let code
  do {
    code = Array.from({ length: 6 }, () => alphabet[randomInt(alphabet.length)]).join('')
  } while (rooms.has(code))
  return code
}

function roomSnapshot(room, includeMessages = false) {
  function timerSnapshot(timer) {
    const remaining = timer.running ? Math.max(0, Math.ceil((timer.endsAt - Date.now()) / 1000)) : timer.remaining
    if (timer.running && remaining === 0) {
      timer.running = false
      timer.remaining = 0
      timer.endsAt = null
    }
    return { ...timer, remaining }
  }
  const snapshot = {
    code: room.code,
    participants: [...room.participants.values()].map((person) => ({
      id: person.id,
      name: person.name,
      status: person.status,
      timer: timerSnapshot(person.timer),
    })),
    timerMode: room.timerMode,
    timer: timerSnapshot(room.timer),
  }
  if (includeMessages) snapshot.messages = room.messages
  return snapshot
}

function publish(room) {
  io.to(room.code).emit('room:state', roomSnapshot(room))
}

function pauseTimer(timer) {
  if (!timer.running) return
  timer.remaining = Math.max(0, Math.ceil((timer.endsAt - Date.now()) / 1000))
  timer.running = false
  timer.endsAt = null
}

function leaveCurrentRoom(socket) {
  const code = socket.data.roomCode
  if (!code) return
  const room = rooms.get(code)
  socket.leave(code)
  socket.data.roomCode = null
  if (!room) return
  room.participants.delete(socket.id)
  if (room.participants.size === 0) rooms.delete(code)
  else publish(room)
}

io.on('connection', (socket) => {
  if (io.engine.clientsCount > maxConnections) {
    socket.disconnect(true)
    return
  }
  socket.emit('auth:ready', { username: socket.data.accountName })

  socket.on('room:create', (payload, callback) => {
    const reply = safeReply(callback)
    const account = accountForSocket(socket)
    if (!account) return reply({ error: 'ログインしてください。' })
    if (isRateLimited(socket, 'lastRoomActionAt', 1000)) return reply({ error: '少し待ってからもう一度お試しください。' })
    if (rooms.size >= maxRooms) return reply({ error: '今は部屋を作成できません。時間をおいてお試しください。' })
    leaveCurrentRoom(socket)
    const code = createCode()
    const room = {
      code,
      participants: new Map([[socket.id, {
        id: socket.id,
        name: account.username,
        status: 'study',
        timer: { mode: 'study', remaining: 25 * 60, endsAt: null, running: false },
      }]]),
      timerMode: 'personal',
      timer: { mode: 'study', remaining: 25 * 60, endsAt: null, running: false },
      messages: [],
    }
    rooms.set(code, room)
    socket.join(code)
    socket.data.roomCode = code
    reply({ state: roomSnapshot(room, true) })
    publish(room)
  })

  socket.on('room:join', (payload, callback) => {
    const reply = safeReply(callback)
    const account = accountForSocket(socket)
    if (!account) return reply({ error: 'ログインしてください。' })
    if (isRateLimited(socket, 'lastRoomActionAt', 1000)) return reply({ error: '少し待ってからもう一度お試しください。' })
    const { code } = asObject(payload)
    const normalizedCode = typeof code === 'string' ? code.trim().toUpperCase() : ''
    if (!roomCodePattern.test(normalizedCode)) return reply({ error: '部屋コードを確認してください。' })
    const room = rooms.get(normalizedCode)
    if (!room) return reply({ error: '部屋が見つかりません。コードを確認してください。' })
    if (room.participants.size >= maxParticipants) return reply({ error: 'この部屋は満員です。' })
    leaveCurrentRoom(socket)
    room.participants.set(socket.id, {
      id: socket.id,
      name: account.username,
      status: 'study',
      timer: { mode: 'study', remaining: 25 * 60, endsAt: null, running: false },
    })
    socket.join(room.code)
    socket.data.roomCode = room.code
    reply({ state: roomSnapshot(room, true) })
    publish(room)
  })

  socket.on('timer:action', (payload, callback) => {
    const { action } = asObject(payload)
    const reply = safeReply(callback)
    if (!accountForSocket(socket)) {
      socket.disconnect(true)
      return reply({ error: 'ログインしてください。' })
    }
    const room = rooms.get(socket.data.roomCode)
    if (!room) return reply({ error: '部屋に接続されていません。' })
    if (isRateLimited(socket, 'lastTimerActionAt', 200)) return reply({ error: '少し待ってからもう一度お試しください。' })
    const participant = room.participants.get(socket.id)
    const timer = room.timerMode === 'shared' ? room.timer : participant?.timer
    if (!timer) return reply({ error: 'タイマーを取得できませんでした。' })
    if (action === 'toggle') {
      if (timer.running) {
        timer.remaining = Math.max(0, Math.ceil((timer.endsAt - Date.now()) / 1000))
        timer.running = false
        timer.endsAt = null
      } else if (timer.remaining > 0) {
        timer.endsAt = Date.now() + timer.remaining * 1000
        timer.running = true
      }
    } else if (action === 'reset') {
      timer.remaining = timer.mode === 'study' ? 25 * 60 : 5 * 60
      timer.running = false
      timer.endsAt = null
    } else if (action === 'switch') {
      timer.mode = timer.mode === 'study' ? 'break' : 'study'
      timer.remaining = timer.mode === 'study' ? 25 * 60 : 5 * 60
      timer.running = false
      timer.endsAt = null
    } else {
      return reply({ error: '操作を認識できませんでした。' })
    }
    publish(room)
    reply({ state: roomSnapshot(room) })
  })

  socket.on('timer:mode', (payload) => {
    const { mode } = asObject(payload)
    if (!accountForSocket(socket)) return socket.disconnect(true)
    const room = rooms.get(socket.data.roomCode)
    if (!room || !['personal', 'shared'].includes(mode)) return
    if (isRateLimited(socket, 'lastTimerModeAt', 500)) return
    if (room.timerMode === 'shared') pauseTimer(room.timer)
    else for (const person of room.participants.values()) pauseTimer(person.timer)
    room.timerMode = mode
    publish(room)
  })

  socket.on('status:set', (payload) => {
    const { status } = asObject(payload)
    if (!accountForSocket(socket)) return socket.disconnect(true)
    const room = rooms.get(socket.data.roomCode)
    const participant = room?.participants.get(socket.id)
    if (!participant || !['study', 'break', 'away'].includes(status)) return
    if (isRateLimited(socket, 'lastStatusAt', 500)) return
    participant.status = status
    publish(room)
  })

  socket.on('chat:send', (payload) => {
    const { text } = asObject(payload)
    if (!accountForSocket(socket)) return socket.disconnect(true)
    const room = rooms.get(socket.data.roomCode)
    const participant = room?.participants.get(socket.id)
    if (!room || !participant || typeof text !== 'string') return
    const content = text.trim().slice(0, 300)
    if (!content) return

    const now = Date.now()
    if (now - (socket.data.lastChatAt || 0) < 1000) {
      socket.emit('chat:error', { message: '少し待ってから送信してください。' })
      return
    }
    socket.data.lastChatAt = now
    const message = {
      id: `${now}-${socket.id}`,
      senderId: socket.id,
      name: participant.name,
      text: content,
      createdAt: now,
    }
    room.messages.push(message)
    if (room.messages.length > 100) room.messages.shift()
    io.to(room.code).emit('chat:message', message)
  })

  socket.on('room:leave', () => leaveCurrentRoom(socket))
  socket.on('disconnect', () => leaveCurrentRoom(socket))
})

setInterval(() => {
  for (const room of rooms.values()) {
    let changed = false
    const timers = [
      ...(room.timerMode === 'shared' ? [{ timer: room.timer, shared: true }] : []),
      ...(room.timerMode === 'personal' ? [...room.participants.values()].map((person) => ({ timer: person.timer, person })) : []),
    ]
    for (const item of timers) {
      const timer = item.timer
      if (!timer.running) continue
      changed = true
      if (timer.endsAt <= Date.now()) {
        timer.remaining = 0
        timer.running = false
        timer.endsAt = null
        if (item.shared) io.to(room.code).emit('timer:finished', { mode: 'shared' })
        else io.to(item.person.id).emit('timer:finished', { mode: 'personal' })
      }
    }
    if (changed) publish(room)
  }
}, 1000).unref()

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('Referrer-Policy', 'no-referrer')
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
  next()
})
app.use('/api/auth', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store')
  next()
})
app.use(express.json({ limit: '4kb' }))

app.get('/api/auth/session', (req, res) => {
  const token = getCookie(req.headers.cookie, 'study_session')
  const session = sessions.get(token)
  const account = session && session.expiresAt > Date.now()
    ? accounts.find((item) => item.key === session.key)
    : null
  if (!account) {
    if (token) sessions.delete(token)
    return res.status(401).json({ error: 'ログインしてください。' })
  }
  res.json({ username: account.username })
})

app.post('/api/auth/create', async (req, res) => {
  const address = requestAddress(req)
  const waitMs = consumeAuthRateLimit(`create:${address}`, 5, 24 * 60 * 60 * 1000)
  if (waitMs) return res.status(429).json({ error: 'アカウント作成回数の上限です。時間をおいてください。' })

  const { username: submittedName, password } = asObject(req.body)
  const username = normalizeUsername(submittedName)
  if (!validUsername(username)) return res.status(400).json({ error: 'アカウント名は3〜20文字で、文字・数字・_・- が使えます。' })
  if (typeof password !== 'string' || !/^\d{4}$/.test(password)) return res.status(400).json({ error: 'パスワードは数字4桁で入力してください。' })
  if (accounts.length >= maxAccounts) return res.status(503).json({ error: 'アカウント数の上限です。' })

  const key = usernameKey(username)
  if (accounts.some((account) => account.key === key) || pendingAccountNames.has(key)) {
    return res.status(409).json({ error: 'そのアカウント名はすでに使われています。' })
  }

  pendingAccountNames.add(key)
  try {
    const salt = randomBytes(16)
    const passwordHash = await derivePassword(password, salt)
    if (accounts.some((account) => account.key === key)) return res.status(409).json({ error: 'そのアカウント名はすでに使われています。' })
    if (accounts.length >= maxAccounts) return res.status(503).json({ error: 'アカウント数の上限です。' })
    const account = { username, key, salt: salt.toString('hex'), passwordHash: passwordHash.toString('hex'), createdAt: Date.now() }
    accounts.push(account)
    try {
      saveAccounts()
    } catch (error) {
      accounts.pop()
      throw error
    }
    createSession(account, req, res)
    res.status(201).json({ username: account.username })
  } finally {
    pendingAccountNames.delete(key)
  }
})

app.post('/api/auth/login', async (req, res) => {
  const address = requestAddress(req)
  let waitMs = consumeAuthRateLimit(`login-ip:${address}`, 30, 15 * 60 * 1000)
  if (waitMs) return res.status(429).json({ error: 'ログイン試行が多すぎます。15分ほど待ってください。' })

  const { username: submittedName, password } = asObject(req.body)
  const username = normalizeUsername(submittedName)
  const key = usernameKey(username)
  if (key) {
    waitMs = consumeAuthRateLimit(`login-name:${key}`, 8, 15 * 60 * 1000)
    if (waitMs) return res.status(429).json({ error: 'このアカウントへの試行が多すぎます。15分ほど待ってください。' })
  }
  if (!validUsername(username) || typeof password !== 'string' || !/^\d{4}$/.test(password)) {
    return res.status(401).json({ error: 'アカウント名かパスワードが違います。' })
  }

  const account = accounts.find((item) => item.key === key)
  const salt = account ? Buffer.from(account.salt, 'hex') : dummyPasswordSalt
  const expectedHash = account ? Buffer.from(account.passwordHash, 'hex') : await dummyPasswordHash
  const submittedHash = await derivePassword(password, salt)
  const matches = submittedHash.length === expectedHash.length && timingSafeEqual(submittedHash, expectedHash)
  if (!account || !matches) return res.status(401).json({ error: 'アカウント名かパスワードが違います。' })

  createSession(account, req, res)
  res.json({ username: account.username })
})

app.post('/api/auth/logout', (req, res) => {
  const token = getCookie(req.headers.cookie, 'study_session')
  if (token) sessions.delete(token)
  setSessionCookie(req, res, '', 0)
  res.json({ ok: true })
})

app.use(express.static(path.join(__dirname, 'dist')))
app.get(/.*/, (_req, res) => res.sendFile(path.join(__dirname, 'dist', 'index.html')))

const port = Number(process.env.PORT) || 3002
httpServer.listen(port, '0.0.0.0', () => console.log(`Study Together server listening on ${port}`))
