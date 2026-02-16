import crypto from 'crypto';
import Database from 'better-sqlite3';

// ---------- CONFIG ----------
const DB_PATH = './data/messages.db';
const MAX_SIMHASH_DISTANCE = 10;
const MESSAGE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
// ----------------------------

const db = new Database(DB_PATH);

// Init schema
db.exec(`
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author TEXT NOT NULL,
    hash TEXT NOT NULL,
    simhash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_dest_hash
    ON messages(author, hash);

  CREATE INDEX IF NOT EXISTS idx_dest_time
    ON messages(author, created_at);
`);

// Prepared statements
const insertStmt = db.prepare(`
  INSERT INTO messages (author, hash, simhash, created_at)
  VALUES (?, ?, ?, ?)
`);

const exactCheckStmt = db.prepare(`
  SELECT 1 FROM messages
  WHERE author = ? AND hash = ?
  LIMIT 1
`);

const recentSimhashesStmt = db.prepare(`
  SELECT simhash FROM messages
  WHERE author = ?
    AND created_at > ?
`);

const cleanupStmt = db.prepare(`
  DELETE FROM messages
  WHERE author = ?
    AND created_at < ?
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
 * Decide whether there was a dupe text at a specific author
 *
 * @param {string} author  Unique author ID
 * @param {string} text         Message text
 * @returns {boolean}
 */
export function hasDupeText(author, text) {
  if (!author) {
    throw new Error('author is required');
  }

  const now = Date.now();
  const cutoff = now - MESSAGE_TTL_MS;

  // Cleanup per author
  cleanupStmt.run(author, cutoff);

  const norm = normalize(text);
  if (!norm) return true;

  const h = hash(norm);

  // Exact duplicate (per author)
  if (exactCheckStmt.get(author, h)) {
    return true;
  }

  const sh = simhash(norm);

  // Near-duplicate (per author)
  const rows = recentSimhashesStmt.all(author, cutoff);
  for (const row of rows) {
    if (hamming(BigInt(row.simhash), sh) <= MAX_SIMHASH_DISTANCE) {
      return true;
    }
  }

  return false;
}

export function addDupeText(author, text) {
  if (!author) {
    throw new Error('author is required');
  }

  const now = Date.now();

  const norm = normalize(text);
  if (!norm) return;

  const h = hash(norm);
  const sh = simhash(norm);

  insertStmt.run(author, h, sh.toString(), now);
}
