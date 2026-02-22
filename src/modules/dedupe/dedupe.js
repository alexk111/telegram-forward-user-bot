import crypto from 'crypto';
import Database from 'better-sqlite3';

// ---------- CONFIG ----------
const DB_PATH = './data/messages.db';
const MAX_SIMHASH_DISTANCE = 10;
const MESSAGE_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const SMALLMSG_MAXLEN = 50;
const SMALLMSG_MAX_SIMHASH_DISTANCE = 3;
// ----------------------------

const db = new Database(DB_PATH);

// Init schema
db.exec(`
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    hash TEXT NOT NULL,
    simhash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_dest_hash
    ON messages(destination, hash);

  CREATE INDEX IF NOT EXISTS idx_dest_time
    ON messages(destination, created_at);
`);

// Prepared statements
const insertStmt = db.prepare(`
  INSERT INTO messages (destination, hash, simhash, created_at)
  VALUES (?, ?, ?, ?)
`);

const exactCheckStmt = db.prepare(`
  SELECT 1 FROM messages
  WHERE destination = ? AND hash = ?
  LIMIT 1
`);

const recentSimhashesStmt = db.prepare(`
  SELECT simhash FROM messages
  WHERE destination = ?
    AND created_at > ?
`);

const cleanupStmt = db.prepare(`
  DELETE FROM messages
  WHERE destination = ?
    AND created_at < ?
`);

const resetDestStmt = db.prepare(`
  DELETE FROM messages
  WHERE destination = ?
`);

// ---------- UTILS ----------

function normalize(text) {
  return text
    .normalize('NFKD')
    .toLowerCase()
    .replace(/https?:\/\/\S+/g, '') // remove links
    .replace(/[^\p{L}\p{N}\s]/gu, '') // punctuation/emojis
    .replace(/\s+/g, ' ')
    .trim();
}

function hash(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function simhash(text) {
  const tokens = text.split(' ');
  const bits = new Array(64).fill(0);

  for (const token of tokens) {
    const h = crypto.createHash('sha1').update(token).digest();

    for (let i = 0; i < 64; i++) {
      const byte = h[Math.floor(i / 8)];
      const bit = (byte >> (i % 8)) & 1;
      bits[i] += bit ? 1 : -1;
    }
  }

  let fingerprint = 0n;
  for (let i = 0; i < 64; i++) {
    if (bits[i] > 0) {
      fingerprint |= 1n << BigInt(i);
    }
  }

  return fingerprint;
}
function hamming(a, b) {
  let x = a ^ b;
  let dist = 0;
  while (x) {
    dist++;
    x &= x - 1n;
  }
  return dist;
}

// ---------- CORE ----------

/**
 * Decide whether there was a dupe text at a specific destination
 *
 * @param {string} destination  Unique destination ID
 * @param {string} text         Message text
 * @returns {boolean}
 */
export function hasDupeText(destination, text) {
  if (!destination) {
    throw new Error('destination is required');
  }

  const now = Date.now();
  const cutoff = now - MESSAGE_TTL_MS;

  // Cleanup per destination
  cleanupStmt.run(destination, cutoff);

  const norm = normalize(text);
  if (!norm) return true;

  const h = hash(norm);

  // Exact duplicate (per destination)
  if (exactCheckStmt.get(destination, h)) {
    return true;
  }

  const sh = simhash(norm);

  // Set less sensitive dup-coef for small messages
  let max_simhash = MAX_SIMHASH_DISTANCE;
  if (norm.length<SMALLMSG_MAXLEN) {
    max_simhash = SMALLMSG_MAX_SIMHASH_DISTANCE;
  }

  // Near-duplicate (per destination)
  const rows = recentSimhashesStmt.all(destination, cutoff);
  for (const row of rows) {
    if (hamming(BigInt(row.simhash), sh) <= max_simhash) {
      return true;
    }
  }

  return false;
}

export function addDupeText(destination, text) {
  if (!destination) {
    throw new Error('destination is required');
  }

  const now = Date.now();

  const norm = normalize(text);
  if (!norm) return;

  const h = hash(norm);
  const sh = simhash(norm);

  insertStmt.run(destination, h, sh.toString(), now);
}

export function resetDest(destination) {
  if (!destination) {
    throw new Error('destination is required');
  }

  resetDestStmt.run(destination);
}