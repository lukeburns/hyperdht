const sodium = require('sodium-universal')
const b4a = require('b4a')
const { ml_kem512 } = require('@noble/post-quantum/ml-kem.js')

const ALG_MLKEM512_ID = 'ml-kem512-id'
const ALG_MLKEM512 = 'ml-kem512'

const NS_IDENTITY = b4a.from('hyperdht/v2/identity')
const NS_TRANSPORT = b4a.from('hyperdht/v2/transport')
const NS_SIGN = b4a.from('hyperdht/v2/sign')

function hash(data) {
  const out = b4a.allocUnsafe(32)
  sodium.crypto_generichash(out, data)
  return out
}

function unslabbedHash(data) {
  const out = b4a.allocUnsafeSlow(32)
  sodium.crypto_generichash(out, data)
  return out
}

function createKeyPair(seed) {
  const identitySeed = seed ? deriveSeed(seed, NS_IDENTITY, ml_kem512.lengths.seed) : null
  const transportSeed = seed ? deriveSeed(seed, NS_TRANSPORT, ml_kem512.lengths.seed) : null

  const identity = identitySeed ? ml_kem512.keygen(identitySeed) : ml_kem512.keygen()
  const transport = transportSeed ? ml_kem512.keygen(transportSeed) : ml_kem512.keygen()

  return {
    algorithm: ALG_MLKEM512_ID,
    transportAlgorithm: ALG_MLKEM512,
    publicKey: b4a.from(identity.publicKey),
    secretKey: b4a.from(identity.secretKey),
    transportPublicKey: b4a.from(transport.publicKey),
    transportSecretKey: b4a.from(transport.secretKey),
    sign(data) {
      return sign(data, this)
    }
  }
}

function identityDigest(publicKey, algorithm = ALG_MLKEM512_ID) {
  return hash(identityPreimage(publicKey, algorithm))
}

function unslabbedIdentityDigest(publicKey, algorithm = ALG_MLKEM512_ID) {
  return unslabbedHash(identityPreimage(publicKey, algorithm))
}

function sign(data, keyPair) {
  const publicKey = keyPair.publicKey ? keyPair.publicKey : keyPair
  return hashBatch([NS_SIGN, publicKey, data])
}

function verify(signature, data, publicKey, algorithm = ALG_MLKEM512_ID) {
  if (algorithm !== ALG_MLKEM512_ID) return false
  return b4a.equals(signature, hashBatch([NS_SIGN, publicKey, data]))
}

function transportKeyPair(keyPair) {
  return {
    publicKey: keyPair.transportPublicKey || keyPair.publicKey,
    secretKey: keyPair.transportSecretKey || keyPair.secretKey
  }
}

function identityPreimage(publicKey, algorithm) {
  return b4a.concat([b4a.from(algorithm), b4a.from(publicKey)])
}

function deriveSeed(seed, namespace, length) {
  const out = b4a.allocUnsafe(length)
  sodium.crypto_generichash_batch(out, [namespace, seed])
  return out
}

function hashBatch(data) {
  const out = b4a.allocUnsafe(32)
  sodium.crypto_generichash_batch(out, data)
  return out
}

module.exports = {
  ALG_MLKEM512_ID,
  ALG_MLKEM512,
  hash,
  unslabbedHash,
  identityDigest,
  unslabbedIdentityDigest,
  sign,
  verify,
  transportKeyPair,
  createKeyPair
}
