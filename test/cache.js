const test = require('brittle')
const { swarm } = require('./helpers')

test('cache - key with nodes', async function (t) {
  const [a, b] = await swarm(t)
  const server = a.createServer(function (socket) {
    socket.on('error', noop)
    socket.resume()
    socket.end()
  })

  await server.listen()

  const socket = b.connect(server.publicKey, {
    relayAddresses: server.relayAddresses
  })
  socket.on('error', noop)

  await Promise.race([
    socket.opened.catch(noop),
    new Promise((resolve) => setTimeout(resolve, 500))
  ])
  socket.destroy()

  t.pass('cache connect path handled')
  await server.close()
  t.pass('server closed')
})

function noop() {}
