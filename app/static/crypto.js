// Pure-JS BigInt + WebCrypto implementation matching Python backend byte-for-byte.
// Implements secp256k1, Exponential ElGamal + ZKP, Chaum Blind RSA, Schnorr, and RFC 6962 Merkle Tree.

const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const B = 7n;
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const INF_HEX = "00".repeat(33);

const encoder = new TextEncoder();

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, modulus) {
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function modInv(a, m) {
  let t = 0n, newT = 1n;
  let r = m, newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error("Element is not invertible");
  return t < 0n ? t + m : t;
}

function gcd(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    [x, y] = [y, x % y];
  }
  return x;
}

function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0) throw new Error("Invalid hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBigInt(bytes) {
  let res = 0n;
  for (const b of bytes) res = (res << 8n) | BigInt(b);
  return res;
}

function scalarToHex(k) {
  return mod(k, N).toString(16).padStart(64, "0");
}

function hexToScalar(hex) {
  if (typeof hex !== "string" || hex.length !== 64) throw new Error("Invalid scalar hex");
  const val = BigInt("0x" + hex);
  if (val >= N) throw new Error("Scalar >= N");
  return val;
}

function randomBigIntBelow(limit) {
  const bitLen = limit.toString(2).length;
  const byteLen = Math.ceil(bitLen / 8);
  const buf = new Uint8Array(byteLen);
  while (true) {
    crypto.getRandomValues(buf);
    const val = bytesToBigInt(buf);
    if (val > 0n && val < limit) return val;
  }
}

function randomScalar() {
  return randomBigIntBelow(N);
}

async function sha256(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function hashToScalar(tag, ...parts) {
  const chunks = [encoder.encode(`DEG-URN-v1:${tag}:`)];
  for (const p of parts) {
    const raw = typeof p === "string" ? encoder.encode(p) : p;
    const lenBuf = new Uint8Array(4);
    new DataView(lenBuf.buffer).setUint32(0, raw.length, false);
    chunks.push(lenBuf, raw);
  }
  const digest = await sha256(concatBytes(...chunks));
  const val = bytesToBigInt(digest) % N;
  return val === 0n ? 1n : val;
}

// --- secp256k1 Jacobian & Affine Points ---
const INF = { x: null, y: null, inf: true };
const G = { x: GX, y: GY, inf: false };

function pointToHex(pt) {
  if (!pt || pt.inf) return INF_HEX;
  const prefix = (pt.y & 1n) === 0n ? "02" : "03";
  return prefix + pt.x.toString(16).padStart(64, "0");
}

function pointFromHex(hex) {
  if (typeof hex !== "string" || hex.length !== 66) throw new Error("Invalid compressed point hex");
  if (hex === INF_HEX) return INF;
  const prefix = hex.slice(0, 2);
  if (prefix !== "02" && prefix !== "03") throw new Error("Invalid point prefix");
  const x = BigInt("0x" + hex.slice(2));
  if (x >= P) throw new Error("Point x >= P");
  const rhs = mod(modPow(x, 3n, P) + B, P);
  let y = modPow(rhs, (P + 1n) / 4n, P);
  if (mod(y * y, P) !== rhs) throw new Error("Point not on curve");
  const isOdd = prefix === "03";
  if ((y & 1n) !== (isOdd ? 1n : 0n)) y = P - y;
  return { x, y, inf: false };
}

function pointsEqual(p1, p2) {
  if (p1.inf && p2.inf) return true;
  if (p1.inf || p2.inf) return false;
  return p1.x === p2.x && p1.y === p2.y;
}

function jacDouble(pt) {
  const [x1, y1, z1] = pt;
  if (z1 === 0n || y1 === 0n) return [0n, 1n, 0n];
  const ysq = mod(y1 * y1, P);
  const s = mod(4n * x1 * ysq, P);
  const m = mod(3n * x1 * x1, P);
  const x3 = mod(m * m - 2n * s, P);
  const y3 = mod(m * (s - x3) - 8n * ysq * ysq, P);
  const z3 = mod(2n * y1 * z1, P);
  return [x3, y3, z3];
}

function jacAdd(p1, p2) {
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  if (z1 === 0n) return p2;
  if (z2 === 0n) return p1;
  const z1z1 = mod(z1 * z1, P);
  const z2z2 = mod(z2 * z2, P);
  const u1 = mod(x1 * z2z2, P);
  const u2 = mod(x2 * z1z1, P);
  const s1 = mod(y1 * z2 * z2z2, P);
  const s2 = mod(y2 * z1 * z1z1, P);
  if (u1 === u2) {
    if (s1 !== s2) return [0n, 1n, 0n];
    return jacDouble(p1);
  }
  const h = mod(u2 - u1, P);
  const i = mod(4n * h * h, P);
  const j = mod(h * i, P);
  const r = mod(2n * (s2 - s1), P);
  const v = mod(u1 * i, P);
  const x3 = mod(r * r - j - 2n * v, P);
  const y3 = mod(r * (v - x3) - 2n * s1 * j, P);
  const z3 = mod(((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h, P);
  return [x3, y3, z3];
}

function toJac(pt) {
  return pt.inf ? [0n, 1n, 0n] : [pt.x, pt.y, 1n];
}

function fromJac(pt) {
  const [x, y, z] = pt;
  if (z === 0n) return INF;
  const zInv = modInv(z, P);
  const zInv2 = mod(zInv * zInv, P);
  const zInv3 = mod(zInv2 * zInv, P);
  return { x: mod(x * zInv2, P), y: mod(y * zInv3, P), inf: false };
}

function pointAdd(p1, p2) {
  if (p1.inf) return p2;
  if (p2.inf) return p1;
  return fromJac(jacAdd(toJac(p1), toJac(p2)));
}

function pointSub(p1, p2) {
  if (p2.inf) return p1;
  return pointAdd(p1, { x: p2.x, y: mod(P - p2.y, P), inf: false });
}

function scalarMul(k, pt = G) {
  let scalar = mod(k, N);
  if (scalar === 0n || pt.inf) return INF;
  let acc = [0n, 1n, 0n];
  let addend = toJac(pt);
  while (scalar > 0n) {
    if (scalar & 1n) acc = jacAdd(acc, addend);
    addend = jacDouble(addend);
    scalar >>= 1n;
  }
  return fromJac(acc);
}

// --- Schnorr Verification ---
async function schnorrVerify(pkHex, messageBytes, sig) {
  try {
    const pk = pointFromHex(pkHex);
    const rPt = pointFromHex(sig.R);
    const s = hexToScalar(sig.s);
    const e = await hashToScalar("SCHNORR", sig.R, pkHex, messageBytes);
    const lhs = scalarMul(s, G);
    const rhs = pointAdd(rPt, scalarMul(e, pk));
    return pointsEqual(lhs, rhs);
  } catch {
    return false;
  }
}

// --- Exponential ElGamal + ZKP ---
function encryptSlot(pk, bit, r = null) {
  const rand = r !== null ? r : randomScalar();
  const a = scalarMul(rand, G);
  let b = scalarMul(rand, pk);
  if (bit === 1) b = pointAdd(b, G);
  return { a, b, r: rand };
}

async function proveBitOr(pk, a, b, bit, r) {
  const pkHex = pointToHex(pk);
  const aHex = pointToHex(a);
  const bHex = pointToHex(b);
  let c0, c1, z0, z1;

  if (bit === 0) {
    c1 = randomScalar();
    z1 = randomScalar();
    const u1 = pointSub(scalarMul(z1, G), scalarMul(c1, a));
    const v1 = pointSub(scalarMul(z1, pk), scalarMul(c1, pointSub(b, G)));
    const w = randomScalar();
    const u0 = scalarMul(w, G);
    const v0 = scalarMul(w, pk);
    const c = await hashToScalar(
      "BIT-OR", pkHex, aHex, bHex, pointToHex(u0), pointToHex(v0), pointToHex(u1), pointToHex(v1)
    );
    c0 = mod(c - c1, N);
    z0 = mod(w + c0 * r, N);
  } else {
    c0 = randomScalar();
    z0 = randomScalar();
    const u0 = pointSub(scalarMul(z0, G), scalarMul(c0, a));
    const v0 = pointSub(scalarMul(z0, pk), scalarMul(c0, b));
    const w = randomScalar();
    const u1 = scalarMul(w, G);
    const v1 = scalarMul(w, pk);
    const c = await hashToScalar(
      "BIT-OR", pkHex, aHex, bHex, pointToHex(u0), pointToHex(v0), pointToHex(u1), pointToHex(v1)
    );
    c1 = mod(c - c0, N);
    z1 = mod(w + c1 * r, N);
  }
  return {
    c0: scalarToHex(c0),
    c1: scalarToHex(c1),
    z0: scalarToHex(z0),
    z1: scalarToHex(z1),
  };
}

async function verifyBitOr(pkHex, aHex, bHex, proof) {
  try {
    const pk = pointFromHex(pkHex);
    const a = pointFromHex(aHex);
    const b = pointFromHex(bHex);
    if (pk.inf || a.inf || b.inf) return false;
    const c0 = hexToScalar(proof.c0);
    const c1 = hexToScalar(proof.c1);
    const z0 = hexToScalar(proof.z0);
    const z1 = hexToScalar(proof.z1);
    const u0 = pointSub(scalarMul(z0, G), scalarMul(c0, a));
    const v0 = pointSub(scalarMul(z0, pk), scalarMul(c0, b));
    const u1 = pointSub(scalarMul(z1, G), scalarMul(c1, a));
    const v1 = pointSub(scalarMul(z1, pk), scalarMul(c1, pointSub(b, G)));
    const c = await hashToScalar(
      "BIT-OR", pkHex, aHex, bHex, pointToHex(u0), pointToHex(v0), pointToHex(u1), pointToHex(v1)
    );
    return mod(c0 + c1, N) === c;
  } catch {
    return false;
  }
}

async function proveSumOne(pk, aSum, bSum, rSum) {
  const w = randomScalar();
  const u = scalarMul(w, G);
  const v = scalarMul(w, pk);
  const c = await hashToScalar(
    "SUM-ONE", pointToHex(pk), pointToHex(aSum), pointToHex(bSum), pointToHex(u), pointToHex(v)
  );
  const z = mod(w + c * rSum, N);
  return { c: scalarToHex(c), z: scalarToHex(z) };
}

async function verifySumOne(pkHex, aSum, bSum, proof) {
  try {
    const pk = pointFromHex(pkHex);
    const c = hexToScalar(proof.c);
    const z = hexToScalar(proof.z);
    const u = pointSub(scalarMul(z, G), scalarMul(c, aSum));
    const v = pointSub(scalarMul(z, pk), scalarMul(c, pointSub(bSum, G)));
    const expected = await hashToScalar(
      "SUM-ONE", pkHex, pointToHex(aSum), pointToHex(bSum), pointToHex(u), pointToHex(v)
    );
    return expected === c;
  } catch {
    return false;
  }
}

function canonicalBallotString(ballot) {
  // Keys strictly in alphabetical order matching Python json.dumps(..., sort_keys=True, separators=(",", ":"))
  const core = {
    election_id: ballot.election_id,
    slots: ballot.slots.map((s) => ({
      A: s.A,
      B: s.B,
      proof: {
        c0: s.proof.c0,
        c1: s.proof.c1,
        z0: s.proof.z0,
        z1: s.proof.z1,
      },
    })),
    sum_proof: {
      c: ballot.sum_proof.c,
      z: ballot.sum_proof.z,
    },
  };
  return JSON.stringify(core);
}

async function computeBallotHash(ballot) {
  const digest = await sha256(encoder.encode(canonicalBallotString(ballot)));
  return bytesToHex(digest);
}

async function createEncryptedBallot(electionId, pkHex, candidateCount, chosenIndex) {
  const pk = pointFromHex(pkHex);
  const slots = [];
  const randomnessList = [];
  let aSum = INF;
  let bSum = INF;
  let rSum = 0n;

  for (let i = 0; i < candidateCount; i++) {
    const bit = i === chosenIndex ? 1 : 0;
    const { a, b, r } = encryptSlot(pk, bit);
    const proof = await proveBitOr(pk, a, b, bit, r);
    slots.push({ A: pointToHex(a), B: pointToHex(b), proof });
    randomnessList.push(scalarToHex(r));
    aSum = pointAdd(aSum, a);
    bSum = pointAdd(bSum, b);
    rSum = mod(rSum + r, N);
  }

  const sumProof = await proveSumOne(pk, aSum, bSum, rSum);
  const payload = {
    election_id: electionId,
    slots,
    sum_proof: sumProof,
  };
  payload.ballot_hash = await computeBallotHash(payload);
  return { ballot: payload, randomnessList };
}

async function verifyBallotZkp(ballot, expectedElectionId, pkHex, candidateCount) {
  try {
    if (ballot.election_id !== expectedElectionId) return { ok: false, reason: "Несовпадение election_id" };
    if (!Array.isArray(ballot.slots) || ballot.slots.length !== candidateCount) {
      return { ok: false, reason: "Некорректное число слотов" };
    }
    const h = await computeBallotHash(ballot);
    if (ballot.ballot_hash !== h) return { ok: false, reason: "Хэш бюллетеня не совпадает с шифротекстом" };

    let aSum = INF;
    let bSum = INF;
    for (let i = 0; i < ballot.slots.length; i++) {
      const s = ballot.slots[i];
      const okSlot = await verifyBitOr(pkHex, s.A, s.B, s.proof);
      if (!okSlot) return { ok: false, reason: `Сломанное OR-ZKP доказательство в слоте ${i}` };
      aSum = pointAdd(aSum, pointFromHex(s.A));
      bSum = pointAdd(bSum, pointFromHex(s.B));
    }
    const okSum = await verifySumOne(pkHex, aSum, bSum, ballot.sum_proof);
    if (!okSum) return { ok: false, reason: "Сломанное Sum-to-1 ZKP доказательство" };
    return { ok: true, reason: "OK" };
  } catch (err) {
    return { ok: false, reason: String(err) };
  }
}

function verifyBallotWithRandomness(ballot, pkHex, randomnessList) {
  if (!ballot || !Array.isArray(ballot.slots) || ballot.slots.length !== randomnessList.length) {
    return null;
  }
  const pk = pointFromHex(pkHex);
  let chosen = null;
  for (let i = 0; i < ballot.slots.length; i++) {
    const r = hexToScalar(randomnessList[i]);
    const { a, b: b0 } = encryptSlot(pk, 0, r);
    const { b: b1 } = encryptSlot(pk, 1, r);
    const slot = ballot.slots[i];
    if (slot.A !== pointToHex(a)) return null;
    if (slot.B === pointToHex(b1)) {
      if (chosen !== null) return null;
      chosen = i;
    } else if (slot.B !== pointToHex(b0)) {
      return null;
    }
  }
  return chosen;
}

// --- Blind RSA (Chaum 1983) ---
async function fdhHashToInt(tokenHex, n) {
  const bitLen = n.toString(2).length;
  const byteLen = Math.ceil(bitLen / 8);
  const blocksNeeded = Math.ceil(byteLen / 32);
  const parts = [];
  for (let c = 0; c < blocksNeeded; c++) {
    const ctr = new Uint8Array(4);
    new DataView(ctr.buffer).setUint32(0, c, false);
    const msg = concatBytes(encoder.encode("DEG-URN-BLIND-FDH-v1:"), encoder.encode(tokenHex), ctr);
    parts.push(await sha256(msg));
  }
  const joined = concatBytes(...parts).slice(0, byteLen);
  let val = (bytesToBigInt(joined) % (n - 2n)) + 2n;
  while (gcd(val, n) !== 1n) {
    val = (val + 1n) % n;
    if (val < 2n) val = 2n;
  }
  return val;
}

async function blindToken(tokenHex, nHex, eHex) {
  const n = BigInt("0x" + nHex);
  const e = BigInt("0x" + eHex);
  const h = await fdhHashToInt(tokenHex, n);
  let b;
  while (true) {
    b = randomBigIntBelow(n - 1n);
    if (b >= 2n && gcd(b, n) === 1n) break;
  }
  const mTilde = (h * modPow(b, e, n)) % n;
  return { mTildeHex: mTilde.toString(16), blindingFactor: b };
}

function unblindSignature(sTildeHex, b, nHex) {
  const n = BigInt("0x" + nHex);
  const sTilde = BigInt("0x" + sTildeHex);
  const s = (sTilde * modInv(b, n)) % n;
  return s.toString(16);
}

// --- RFC 6962 Merkle Tree ---
async function hashLeaf(dataBytes) {
  return sha256(concatBytes(new Uint8Array([0x00]), dataBytes));
}

async function hashChildren(leftBytes, rightBytes) {
  return sha256(concatBytes(new Uint8Array([0x01]), leftBytes, rightBytes));
}

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

async function computeMerkleRoot(leavesBytes) {
  const n = leavesBytes.length;
  if (n === 0) return sha256(new Uint8Array(0));
  if (n === 1) return hashLeaf(leavesBytes[0]);
  const k = largestPowerOfTwoLessThan(n);
  const left = await computeMerkleRoot(leavesBytes.slice(0, k));
  const right = await computeMerkleRoot(leavesBytes.slice(k));
  return hashChildren(left, right);
}

async function verifyMerkleInclusion(leafBytes, index, total, proofHex, expectedRootHex) {
  if (total <= 0 || index < 0 || index >= total) return false;
  try {
    const proof = proofHex.map(hexToBytes);
    if (proof.some((p) => p.length !== 32)) return false;
    let r = await hashLeaf(leafBytes);
    if (total === 1) return proof.length === 0 && bytesToHex(r) === expectedRootHex;
    if (proof.length === 0) return false;
    let fn = index;
    let sn = total - 1;
    for (const p of proof) {
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = await hashChildren(p, r);
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = await hashChildren(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && bytesToHex(r) === expectedRootHex;
  } catch {
    return false;
  }
}

// --- Threshold Partial Decryption Verification & Homomorphic Tally ---
async function verifyPartialDecryption(partial, aSumsPoints) {
  try {
    const pkI = pointFromHex(partial.public_key);
    const tIdx = String(partial.trustee_index);
    if (partial.slots.length !== aSumsPoints.length) return false;
    for (let j = 0; j < aSumsPoints.length; j++) {
      const aSum = aSumsPoints[j];
      const slot = partial.slots[j];
      const dPt = pointFromHex(slot.D);
      const c = hexToScalar(slot.proof.c);
      const z = hexToScalar(slot.proof.z);
      const u = pointSub(scalarMul(z, G), scalarMul(c, pkI));
      const v = pointSub(scalarMul(z, aSum), scalarMul(c, dPt));
      const expected = await hashToScalar(
        "PARTIAL-DEC", tIdx, partial.public_key, pointToHex(aSum), slot.D, pointToHex(u), pointToHex(v)
      );
      if (expected !== c) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function lagrangeCoefficients(indices) {
  const coeffs = {};
  for (const xi of indices) {
    let num = 1n;
    let den = 1n;
    for (const xm of indices) {
      if (xm === xi) continue;
      num = mod(num * BigInt(-xm), N);
      den = mod(den * BigInt(xi - xm), N);
    }
    coeffs[xi] = mod(num * modPow(den, N - 2n, N), N);
  }
  return coeffs;
}

function solveSmallDlog(target, maxVotes) {
  let cur = INF;
  for (let k = 0; k <= maxVotes; k++) {
    if (pointsEqual(cur, target)) return k;
    cur = pointAdd(cur, G);
  }
  return null;
}

async function verifyFullLedgerClient(ledger, pinnedSnapshot = null) {
  const election = ledger.election;
  const electionId = election.election_id;
  const pkHex = election.election_pk_hex;
  const urnSignPk = election.urn_sign_pk_hex;
  const mCount = election.candidates.length;
  const ballots = ledger.ballots || [];
  const snapshots = ledger.snapshots || [];
  const tally = ledger.tally || null;

  const checks = [];
  const errors = [];

  const leaves = ballots.map((b) => hexToBytes(b.ballot_hash));
  const actualRoot = bytesToHex(await computeMerkleRoot(leaves));
  const latest = snapshots.length ? snapshots[snapshots.length - 1] : null;

  if (!latest) {
    errors.push("Отсутствуют подписанные снимки урны");
    checks.push({ name: "Целостность дерева Меркла", ok: false, detail: "Нет снимков" });
  } else {
    const merkleOk = latest.ballot_count === ballots.length && latest.merkle_root === actualRoot;
    if (!merkleOk) errors.push("Расхождение урны с последним подписанным снимком");
    checks.push({
      name: "Целостность дерева Меркла (клиентский расчёт SHA-256)",
      ok: merkleOk,
      detail: merkleOk
        ? `Корень совпадает (${actualRoot.slice(0, 16)}..., записей: ${ballots.length})`
        : `НАРУШЕНИЕ: снимок=${latest.merkle_root.slice(0, 12)}... (${latest.ballot_count}), факт=${actualRoot.slice(0, 12)}... (${ballots.length})`,
    });
  }

  let chainOk = snapshots.length > 0;
  let prevExpected = "0".repeat(64);
  for (const s of snapshots) {
    const canon = encoder.encode(
      JSON.stringify({
        ballot_count: s.ballot_count,
        created_at: s.created_at,
        election_id: electionId,
        merkle_root: s.merkle_root,
        prev_snapshot_hash: s.prev_snapshot_hash,
      })
    );
    const sigOk = await schnorrVerify(urnSignPk, canon, s.signature);
    if (s.prev_snapshot_hash !== prevExpected || !sigOk) {
      chainOk = false;
      errors.push(`Нарушена подпись или цепочка снимка #${s.id}`);
      break;
    }
    prevExpected = s.snapshot_hash;
  }
  checks.push({
    name: "Подписи Шнорра и хэш-цепочка снимков",
    ok: chainOk,
    detail: chainOk ? `Проверено снимков: ${snapshots.length}` : "Подпись или цепочка нарушены",
  });

  if (pinnedSnapshot && latest) {
    const pCount = Number(pinnedSnapshot.ballot_count);
    let pinOk = true;
    let pinDetail = "";
    const pCanon = encoder.encode(
      JSON.stringify({
        ballot_count: pinnedSnapshot.ballot_count,
        created_at: pinnedSnapshot.created_at,
        election_id: electionId,
        merkle_root: pinnedSnapshot.merkle_root,
        prev_snapshot_hash: pinnedSnapshot.prev_snapshot_hash,
      })
    );
    if (!(await schnorrVerify(urnSignPk, pCanon, pinnedSnapshot.signature))) {
      pinOk = false;
      pinDetail = "Невалидная подпись сохранённого снимка наблюдателя";
    } else if (pCount > ballots.length) {
      pinOk = false;
      pinDetail = `Обнаружено удаление: было ${pCount} записей, стало ${ballots.length}`;
    } else if (pCount === 0) {
      pinDetail = "Начальный пустой снимок согласован";
    } else {
      const prefixRoot = bytesToHex(await computeMerkleRoot(leaves.slice(0, pCount)));
      if (prefixRoot !== pinnedSnapshot.merkle_root) {
        pinOk = false;
        pinDetail = "SPLIT-VIEW / ПЕРЕЗАПИСЬ ИСТОРИИ: префикс урны не совпадает со снимком наблюдателя!";
      } else {
        pinDetail = `Снимок наблюдателя (${pCount} зап.) полностью согласован с текущей урной (${ballots.length} зап.)`;
      }
    }
    if (!pinOk) errors.push(pinDetail);
    checks.push({ name: "Сверка со снимком наблюдателя (anti-split-view)", ok: pinOk, detail: pinDetail });
  }

  let zkpFails = [];
  for (const item of ballots) {
    const res = await verifyBallotZkp(item.ballot, electionId, pkHex, mCount);
    if (!res.ok || item.ballot.ballot_hash !== item.ballot_hash) {
      zkpFails.push(`#${item.seq_index}: ${res.reason}`);
    }
  }
  const zkpOk = zkpFails.length === 0;
  if (!zkpOk) errors.push("Невалидные ZKP бюллетеней: " + zkpFails.join("; "));
  checks.push({
    name: "ZKP-доказательства всех бюллетеней (биты 0/1 и сумма=1)",
    ok: zkpOk,
    detail: zkpOk ? `Все ${ballots.length} бюллетеней валидны` : `Найдено нарушений: ${zkpFails.length} (${zkpFails[0]})`,
  });

  if (tally) {
    let tallyOk = true;
    let tallyDetail = "";
    if (tally.merkle_root !== actualRoot || tally.ballot_count !== ballots.length) {
      tallyOk = false;
      tallyDetail = "Итоги привязаны к другому корню Меркла или числу бюллетеней!";
    } else {
      const aSums = Array.from({ length: mCount }, () => INF);
      const bSums = Array.from({ length: mCount }, () => INF);
      for (const item of ballots) {
        for (let j = 0; j < mCount; j++) {
          aSums[j] = pointAdd(aSums[j], pointFromHex(item.ballot.slots[j].A));
          bSums[j] = pointAdd(bSums[j], pointFromHex(item.ballot.slots[j].B));
        }
      }
      const aMatch = aSums.every((p, j) => pointToHex(p) === tally.a_sums[j]);
      const bMatch = bSums.every((p, j) => pointToHex(p) === tally.b_sums[j]);
      if (!aMatch || !bMatch) {
        tallyOk = false;
        tallyDetail = "Гомоморфная сумма шифротекстов не совпадает с опубликованной в итогах!";
      } else {
        let partialsOk = tally.partials.length >= election.threshold;
        for (const p of tally.partials) {
          if (!(await verifyPartialDecryption(p, aSums))) {
            partialsOk = false;
            break;
          }
        }
        if (!partialsOk) {
          tallyOk = false;
          tallyDetail = "Поддельное или невалидное Chaum–Pedersen DLEQ доказательство расшифровки!";
        } else {
          const indices = tally.partials.map((p) => Number(p.trustee_index));
          const lambdas = lagrangeCoefficients(indices);
          const recovered = [];
          for (let j = 0; j < mCount; j++) {
            let skA = INF;
            for (const p of tally.partials) {
              const idx = Number(p.trustee_index);
              skA = pointAdd(skA, scalarMul(lambdas[idx], pointFromHex(p.slots[j].D)));
            }
            const target = pointSub(bSums[j], skA);
            const cnt = solveSmallDlog(target, Math.max(ballots.length, 1));
            if (cnt === null) {
              tallyOk = false;
              tallyDetail = `Не удалось вычислить итог для слота ${j}`;
              break;
            }
            recovered.push(cnt);
          }
          if (tallyOk) {
            const matchCounts = recovered.every((c, j) => c === tally.counts[j]);
            if (!matchCounts) {
              tallyOk = false;
              tallyDetail = `ПОДЛОГ ИТОГОВ: криптографическая сумма=[${recovered.join(", ")}], опубликовано=[${tally.counts.join(", ")}]`;
            } else {
              tallyDetail = `Итоги [${recovered.join(", ")}] полностью доказаны из урны`;
            }
          }
        }
      }
    }
    if (!tallyOk) errors.push(tallyDetail);
    checks.push({ name: "Проверка итогов (гомоморфная сумма + Chaum–Pedersen)", ok: tallyOk, detail: tallyDetail });
  }

  return { valid: errors.length === 0, computed_merkle_root: actualRoot, ballot_count: ballots.length, checks, errors };
}

window.DegCrypto = {
  randomScalar,
  scalarToHex,
  blindToken,
  unblindSignature,
  createEncryptedBallot,
  verifyBallotZkp,
  verifyBallotWithRandomness,
  computeMerkleRoot,
  verifyMerkleInclusion,
  verifyFullLedgerClient,
  schnorrVerify,
  hexToBytes,
  bytesToHex,
};
