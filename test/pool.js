const test = require('brittle')
const { swarm } = require('./helpers')

test('connection pool, client side', async function (t) {
  const [a, b] = await swarm(t)

  const server = a.createServer((socket) => {
    socket.on('error', noop)
    t.pass('connection on server')
    socket.end()
  })

  await server.listen()

  const pool = b.pool()
  pool.on('connection', () => t.pass('connection on pool'))

  const open = t.test('open')
  open.plan(1)

  const socket = b.connect(server.publicKey, { pool })
  socket
    .on('open', () => {
      open.pass('stream opened')
    })
    .end()

  t.is(socket, b.connect(server.publicKey, { pool }))

  await open

  await server.close()
})

test('connection pool, server side', async function (t) {
  const [a, b] = await swarm(t)

  const pool = a.pool()
  pool.on('connection', () => t.pass('connection on pool'))

  const server = a.createServer({ pool }, (socket) => {
    socket.on('error', noop)
    t.pass('connection on server')
    socket.end()
  })

  await server.listen()

  const open = t.test('open')
  open.plan(1)
  let atLeastOneOpen = false
  const sockets = []

  {
    const socket = b.connect(server.publicKey)
    sockets.push(socket)
    socket
      .on('open', () => {
        if (atLeastOneOpen) return

        open.pass('1st stream opened')
        atLeastOneOpen = true
      })
      .on('error', noop)
      .end()
  }
  {
    const socket = b.connect(server.publicKey)
    sockets.push(socket)
    socket
      .on('open', () => {
        if (atLeastOneOpen) return

        open.pass('2nd stream opened')
        atLeastOneOpen = true
      })
      .on('error', noop)
      .end()
  }

  await open
  t.ok(atLeastOneOpen, 'verify one client opened')
  for (const socket of sockets) socket.destroy()

  await server.close()
})

test('connection pool, client and server side', async function (t) {
  const [a, b] = await swarm(t)

  const aPool = a.pool()
  aPool.on('connection', () => t.pass('connection on pool a'))

  const bPool = b.pool()
  bPool.on('connection', () => t.pass('connection on pool b'))

  const server = a.createServer({ pool: aPool }, (socket) => {
    socket.on('error', noop)
    t.pass('connection on server')
    socket.end()
  })

  await server.listen()

  const open = t.test('open')
  open.plan(1)

  const socket = b.connect(server.publicKey, { pool: bPool })
  socket
    .on('open', () => {
      open.pass('stream opened')
    })
    .end()

  await open

  await server.close()
})

function noop() {}
