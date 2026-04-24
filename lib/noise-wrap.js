const NoiseSecretStream = require('@hyperswarm/secret-stream')
const c = require('compact-encoding')
const b4a = require('b4a')
const sodium = require('sodium-universal')
const m = require('./messages')
const { NS } = require('./constants')
const { HANDSHAKE_UNFINISHED } = require('./errors')

const NOISE_PROLOUGE = NS.PEER_HANDSHAKE

module.exports = class NoiseWrap {
  constructor(keyPair, remotePublicKey) {
    this.isInitiator = !!remotePublicKey
    this.remotePublicKey = remotePublicKey
    this.keyPair = keyPair
    this._noise = null
  }

  async send(payload) {
    const noise = await this._getNoise()
    const buf = c.encode(m.noisePayload, payload)
    return noise.send(buf)
  }

  async recv(buf) {
    const noise = await this._getNoise()
    const payload = c.decode(m.noisePayload, noise.recv(buf))
    if (noise.rs) this.remotePublicKey = b4a.toBuffer(noise.rs)
    else if (noise._hs && noise._hs.rs) this.remotePublicKey = b4a.toBuffer(noise._hs.rs)
    return payload
  }

  final() {
    if (this._noise === null || !this._noise.complete) throw HANDSHAKE_UNFINISHED()

    const holepunchSecret = b4a.allocUnsafe(32)

    sodium.crypto_generichash(holepunchSecret, NS.PEER_HOLEPUNCH, this._noise.hash)

    return {
      isInitiator: this.isInitiator,
      publicKey: b4a.toBuffer(this.keyPair.publicKey),
      streamId: this.streamId,
      remotePublicKey: this.remotePublicKey,
      remoteId: NoiseSecretStream.id(this._noise.hash, !this.isInitiator),
      holepunchSecret,
      hash: b4a.toBuffer(this._noise.hash),
      rx: b4a.toBuffer(this._noise.rx),
      tx: b4a.toBuffer(this._noise.tx)
    }
  }

  async _getNoise() {
    if (this._noise !== null) return this._noise

    const pq = await import('@lukeburns/noise-handshake/pq')
    const pair = {
      publicKey: this.keyPair.publicKey,
      secretKey: this.keyPair.secretKey
    }

    this._noise = new pq.PqNoise('pqIN', this.isInitiator, pair, {
      kem: pq.MLKEM512
    })
    this._noise.initialise(NOISE_PROLOUGE, this.isInitiator ? this.remotePublicKey : null)

    return this._noise
  }
}
