const c = require('compact-encoding')
const Cache = require('xache')
const safetyCatch = require('safety-catch')
const b4a = require('b4a')
const { handshake, holepunch } = require('./messages')
const { COMMANDS } = require('./constants')
const { BAD_HANDSHAKE_REPLY, BAD_HOLEPUNCH_REPLY } = require('./errors')

const FROM_CLIENT = 0
const FROM_SERVER = 1
const FROM_RELAY = 2
const FROM_SECOND_RELAY = 3
const REPLY = 4

const CHUNK_FRAME = b4a.from([0xf1, 0x68, 0x63, 0x31])
const CHUNK_ACK = b4a.from([0xf2, 0x68, 0x61, 0x31])
const CHUNK_PULL = b4a.from([0xf3, 0x68, 0x70, 0x31])
const MAX_HANDSHAKE_NOISE_CHUNK = 1200

// TODO: While the current design is very trustless in regards to clients/servers trusting the DHT,
// we should add a bunch of rate limits everywhere, especially including here to avoid bad users
// using a DHT node to relay traffic indiscriminately using the connect/holepunch messages.
// That's mostly from an abuse POV as none of the messsages do amplication.

module.exports = class Router {
  constructor(dht, opts) {
    this.dht = dht
    this.forwards = new Cache(opts.forwards)
    this.handshakeChunks = new Cache({
      maxSize: 2048,
      maxAge: 30000
    })
  }

  set(target, state) {
    if (state.onpeerhandshake) {
      this.forwards.retain(toString(target), state)
    } else {
      this.forwards.set(toString(target), state)
    }
  }

  get(target) {
    return this.forwards.get(toString(target))
  }

  delete(target) {
    this.forwards.delete(toString(target))
  }

  destroy() {
    this.forwards.destroy()
    this.handshakeChunks.destroy()
  }

  async peerHandshake(target, { noise, peerAddress, relayAddress, socket, session }, to) {
    const dht = this.dht
    if (noise && noise.length > MAX_HANDSHAKE_NOISE_CHUNK) {
      return this._peerHandshakeChunked(
        target,
        { noise, peerAddress, relayAddress, socket, session },
        to
      )
    }

    const requestValue = c.encode(handshake, {
      mode: FROM_CLIENT,
      noise,
      peerAddress,
      relayAddress
    })

    const res = await dht.request(
      { command: COMMANDS.PEER_HANDSHAKE, target, value: requestValue },
      to,
      { socket, session }
    )

    const hs = decode(handshake, res.value)
    if (
      !hs ||
      hs.mode !== REPLY ||
      to.host !== res.from.host ||
      to.port !== res.from.port ||
      !hs.noise
    ) {
      throw BAD_HANDSHAKE_REPLY()
    }

    return {
      noise: hs.noise,
      relayed: !!hs.peerAddress,
      serverAddress: hs.peerAddress || to,
      clientAddress: res.to
    }
  }

  async _peerHandshakeChunked(target, { noise, peerAddress, relayAddress, socket, session }, to) {
    const dht = this.dht
    const id = (Math.random() * 0xffffffff) >>> 0
    const chunks = splitBuffer(noise, MAX_HANDSHAKE_NOISE_CHUNK)

    let finalRes = null
    let finalHs = null

    for (let i = 0; i < chunks.length; i++) {
      const requestValue = c.encode(handshake, {
        mode: FROM_CLIENT,
        noise: encodeChunkFrame(id, i, chunks.length, chunks[i]),
        peerAddress,
        relayAddress
      })

      const res = await dht.request(
        { command: COMMANDS.PEER_HANDSHAKE, target, value: requestValue },
        to,
        { socket, session }
      )

      const hs = decode(handshake, res.value)
      if (
        !hs ||
        hs.mode !== REPLY ||
        to.host !== res.from.host ||
        to.port !== res.from.port ||
        !hs.noise
      ) {
        throw BAD_HANDSHAKE_REPLY()
      }

      if (i < chunks.length - 1) {
        const ack = decodeChunkAck(hs.noise)
        if (!ack || ack.id !== id || ack.index !== i) throw BAD_HANDSHAKE_REPLY()
        continue
      }

      finalRes = res
      finalHs = hs
    }

    if (!finalRes || !finalHs || !finalHs.noise) throw BAD_HANDSHAKE_REPLY()

    let finalNoise = finalHs.noise
    const replyChunk = decodeChunkFrame(finalHs.noise)

    if (replyChunk && replyChunk.id === id) {
      const replyChunks = new Array(replyChunk.total)
      replyChunks[replyChunk.index] = replyChunk.payload

      for (let i = 1; i < replyChunks.length; i++) {
        const requestValue = c.encode(handshake, {
          mode: FROM_CLIENT,
          noise: encodeChunkPull(id, i),
          peerAddress,
          relayAddress
        })

        const res = await dht.request(
          { command: COMMANDS.PEER_HANDSHAKE, target, value: requestValue },
          to,
          { socket, session }
        )

        const hs = decode(handshake, res.value)
        if (
          !hs ||
          hs.mode !== REPLY ||
          to.host !== res.from.host ||
          to.port !== res.from.port ||
          !hs.noise
        ) {
          throw BAD_HANDSHAKE_REPLY()
        }

        const frame = decodeChunkFrame(hs.noise)
        if (!frame || frame.id !== id || frame.index !== i || frame.total !== replyChunks.length) {
          throw BAD_HANDSHAKE_REPLY()
        }
        replyChunks[i] = frame.payload
      }

      finalNoise = Buffer.concat(replyChunks)
    }

    return {
      noise: finalNoise,
      relayed: !!finalHs.peerAddress,
      serverAddress: finalHs.peerAddress || to,
      clientAddress: finalRes.to
    }
  }

  async onpeerhandshake(req) {
    const hs = req.value && decode(handshake, req.value)
    if (!hs) return

    const { mode, noise, peerAddress, relayAddress } = hs

    const state = req.target && this.get(req.target)
    const isServer = !!(state && state.onpeerhandshake)
    const relay = state && state.relay

    if (isServer) {
      const pull = decodeChunkPull(noise)
      if (pull) {
        const key = chunkKey(req.target, req.from, pull.id)
        const bucket = this.handshakeChunks.get(key)
        if (!bucket || !bucket.replyChunks || pull.index >= bucket.replyChunks.length) return

        this._sendServerHandshake(
          req,
          mode,
          encodeChunkFrame(
            pull.id,
            pull.index,
            bucket.replyChunks.length,
            bucket.replyChunks[pull.index]
          ),
          peerAddress,
          relayAddress
        )

        if (pull.index === bucket.replyChunks.length - 1) this.handshakeChunks.delete(key)
        return
      }

      const frame = decodeChunkFrame(noise)
      if (frame) {
        const key = chunkKey(req.target, req.from, frame.id)
        let bucket = this.handshakeChunks.get(key)
        if (!bucket) {
          bucket = {
            mode,
            peerAddress,
            relayAddress,
            chunks: new Array(frame.total)
          }
          this.handshakeChunks.set(key, bucket)
        }

        bucket.chunks[frame.index] = frame.payload

        if (!isComplete(bucket.chunks)) {
          this._sendServerHandshake(
            req,
            mode,
            encodeChunkAck(frame.id, frame.index),
            peerAddress,
            relayAddress
          )
          return
        }

        let reply = null
        try {
          reply = await state.onpeerhandshake(
            { noise: Buffer.concat(bucket.chunks), peerAddress },
            req
          )
        } catch (e) {
          safetyCatch(e)
          return
        }
        if (!reply || !reply.noise) return

        const opts = { socket: reply.socket, closerNodes: false, token: false }

        if (reply.noise.length > MAX_HANDSHAKE_NOISE_CHUNK) {
          const replyChunks = splitBuffer(reply.noise, MAX_HANDSHAKE_NOISE_CHUNK)
          bucket.replyChunks = replyChunks
          this.handshakeChunks.set(key, bucket)
          this._sendServerHandshake(
            req,
            mode,
            encodeChunkFrame(frame.id, 0, replyChunks.length, replyChunks[0]),
            peerAddress,
            relayAddress,
            opts
          )
          if (replyChunks.length === 1) this.handshakeChunks.delete(key)
          return
        }

        this.handshakeChunks.delete(key)
        this._sendServerHandshake(req, mode, reply.noise, peerAddress, relayAddress, opts)
        return
      }

      let reply = null
      try {
        reply = noise && (await state.onpeerhandshake({ noise, peerAddress }, req))
      } catch (e) {
        safetyCatch(e)
        return
      }
      if (!reply || !reply.noise) return
      const opts = { socket: reply.socket, closerNodes: false, token: false }

      switch (mode) {
        case FROM_CLIENT: {
          req.reply(
            c.encode(handshake, { mode: REPLY, noise: reply.noise, peerAddress: null }),
            opts
          )
          return
        }
        case FROM_RELAY: {
          req.relay(
            c.encode(handshake, { mode: FROM_SERVER, noise: reply.noise, peerAddress }),
            req.from,
            opts
          )
          return
        }
        case FROM_SECOND_RELAY: {
          if (!relayAddress) return
          req.relay(
            c.encode(handshake, { mode: FROM_SERVER, noise: reply.noise, peerAddress }),
            relayAddress,
            opts
          )
          return // eslint-disable-line
        }
      }
    } else {
      switch (mode) {
        case FROM_CLIENT: {
          // TODO: if no relay is known route closer to the target instead of timing out
          if (!noise) return
          if (!relay && !relayAddress) {
            // help the user route
            req.reply(null, { token: false, closerNodes: true })
            return
          }
          req.relay(
            c.encode(handshake, {
              mode: FROM_RELAY,
              noise,
              peerAddress: req.from,
              relayAddress: null
            }),
            relayAddress || relay
          )
          return
        }
        case FROM_RELAY: {
          if (!relay || !noise) return
          req.relay(
            c.encode(handshake, {
              mode: FROM_SECOND_RELAY,
              noise,
              peerAddress,
              relayAddress: req.from
            }),
            relay
          )
          return
        }
        case FROM_SERVER: {
          if (!peerAddress || !noise) return
          req.reply(
            c.encode(handshake, { mode: REPLY, noise, peerAddress: req.from, relayAddress: null }),
            { to: peerAddress, closerNodes: false, token: false }
          )
          return // eslint-disable-line
        }
      }
    }
  }

  _sendServerHandshake(req, mode, noise, peerAddress, relayAddress, opts = null) {
    const replyOpts = opts || { closerNodes: false, token: false }

    switch (mode) {
      case FROM_CLIENT: {
        req.reply(c.encode(handshake, { mode: REPLY, noise, peerAddress: null }), replyOpts)
        return
      }
      case FROM_RELAY: {
        req.relay(
          c.encode(handshake, { mode: FROM_SERVER, noise, peerAddress }),
          req.from,
          replyOpts
        )
        return
      }
      case FROM_SECOND_RELAY: {
        if (!relayAddress) return
        req.relay(
          c.encode(handshake, { mode: FROM_SERVER, noise, peerAddress }),
          relayAddress,
          replyOpts
        )
      }
    }
  }

  async peerHolepunch(target, { id, payload, peerAddress, socket, session }, to) {
    const dht = this.dht
    const requestValue = c.encode(holepunch, {
      mode: FROM_CLIENT,
      id,
      payload,
      peerAddress
    })

    const res = await dht.request(
      { command: COMMANDS.PEER_HOLEPUNCH, target, value: requestValue },
      to,
      { socket, session }
    )

    const hp = decode(holepunch, res.value)
    if (!hp || hp.mode !== REPLY || to.host !== res.from.host || to.port !== res.from.port) {
      throw BAD_HOLEPUNCH_REPLY()
    }

    return {
      from: res.from,
      to: res.to,
      payload: hp.payload,
      peerAddress: hp.peerAddress || to
    }
  }

  async onpeerholepunch(req) {
    const hp = req.value && decode(holepunch, req.value)
    if (!hp) return

    const { mode, id, payload, peerAddress } = hp

    const state = req.target && this.get(req.target)
    const isServer = !!(state && state.onpeerholepunch)
    const relay = state && state.relay

    switch (mode) {
      case FROM_CLIENT: {
        if (!peerAddress && !relay) return
        req.relay(
          c.encode(holepunch, { mode: FROM_RELAY, id, payload, peerAddress: req.from }),
          peerAddress || relay
        )
        return
      }
      case FROM_RELAY: {
        if (!isServer || !peerAddress) return
        let reply = null
        try {
          reply = await state.onpeerholepunch({ id, payload, peerAddress }, req)
        } catch (e) {
          safetyCatch(e)
          return
        }
        if (!reply) return
        const opts = { socket: reply.socket, closerNodes: false, token: false }
        req.relay(
          c.encode(holepunch, { mode: FROM_SERVER, id: 0, payload: reply.payload, peerAddress }),
          req.from,
          opts
        )
        return
      }
      case FROM_SERVER: {
        req.reply(c.encode(holepunch, { mode: REPLY, id, payload, peerAddress: req.from }), {
          to: peerAddress,
          closerNodes: false,
          token: false
        })
        return // eslint-disable-line
      }
    }
  }
}

function decode(enc, val) {
  try {
    return c.decode(enc, val)
  } catch {
    return null
  }
}

function toString(t) {
  return typeof t === 'string' ? t : b4a.toString(t, 'hex')
}

function splitBuffer(buf, maxChunkSize) {
  const chunks = []
  for (let off = 0; off < buf.length; off += maxChunkSize) {
    chunks.push(buf.subarray(off, Math.min(off + maxChunkSize, buf.length)))
  }
  return chunks
}

function encodeChunkFrame(id, index, total, payload) {
  const out = b4a.allocUnsafe(4 + 4 + 2 + 2 + payload.length)
  out.set(CHUNK_FRAME, 0)
  out.writeUInt32BE(id, 4)
  out.writeUInt16BE(total, 8)
  out.writeUInt16BE(index, 10)
  out.set(payload, 12)
  return out
}

function decodeChunkFrame(buf) {
  if (!buf || buf.length < 12) return null
  if (
    buf[0] !== CHUNK_FRAME[0] ||
    buf[1] !== CHUNK_FRAME[1] ||
    buf[2] !== CHUNK_FRAME[2] ||
    buf[3] !== CHUNK_FRAME[3]
  ) {
    return null
  }

  const id = buf.readUInt32BE(4)
  const total = buf.readUInt16BE(8)
  const index = buf.readUInt16BE(10)
  if (total < 1 || index >= total) return null

  return {
    id,
    total,
    index,
    payload: b4a.from(buf.subarray(12))
  }
}

function encodeChunkAck(id, index) {
  const out = b4a.allocUnsafe(4 + 4 + 2)
  out.set(CHUNK_ACK, 0)
  out.writeUInt32BE(id, 4)
  out.writeUInt16BE(index, 8)
  return out
}

function decodeChunkAck(buf) {
  if (!buf || buf.length !== 10) return null
  if (
    buf[0] !== CHUNK_ACK[0] ||
    buf[1] !== CHUNK_ACK[1] ||
    buf[2] !== CHUNK_ACK[2] ||
    buf[3] !== CHUNK_ACK[3]
  ) {
    return null
  }
  return {
    id: buf.readUInt32BE(4),
    index: buf.readUInt16BE(8)
  }
}

function encodeChunkPull(id, index) {
  const out = b4a.allocUnsafe(4 + 4 + 2)
  out.set(CHUNK_PULL, 0)
  out.writeUInt32BE(id, 4)
  out.writeUInt16BE(index, 8)
  return out
}

function decodeChunkPull(buf) {
  if (!buf || buf.length !== 10) return null
  if (
    buf[0] !== CHUNK_PULL[0] ||
    buf[1] !== CHUNK_PULL[1] ||
    buf[2] !== CHUNK_PULL[2] ||
    buf[3] !== CHUNK_PULL[3]
  ) {
    return null
  }
  return {
    id: buf.readUInt32BE(4),
    index: buf.readUInt16BE(8)
  }
}

function chunkKey(target, from, id) {
  return `${toString(target)}:${from.host}:${from.port}:${id}`
}

function isComplete(chunks) {
  for (const chunk of chunks) {
    if (!chunk) return false
  }
  return true
}
