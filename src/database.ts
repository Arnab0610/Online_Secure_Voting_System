import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createSeededStore } from './store';
import type {
  AdminUser,
  AuditLog,
  Candidate,
  Election,
  EncryptedBallot,
  NotificationLog,
  Position,
  VoteRecord,
  Voter,
  VoterApplication,
  VoterElectionHistory,
  VoterLoginLog,
  VoterServiceRequest,
  VotingStore,
} from './types';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS meta_config (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sequences (
  name TEXT PRIMARY KEY,
  next_val INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  firstname TEXT NOT NULL,
  lastname TEXT NOT NULL,
  photo TEXT NOT NULL,
  role TEXT NOT NULL,
  created_on TEXT NOT NULL,
  two_factor_secret TEXT
);

CREATE TABLE IF NOT EXISTS positions (
  id INTEGER PRIMARY KEY,
  description TEXT NOT NULL,
  max_vote INTEGER NOT NULL,
  priority INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS candidates (
  id INTEGER PRIMARY KEY,
  position_id INTEGER NOT NULL,
  firstname TEXT NOT NULL,
  lastname TEXT NOT NULL,
  photo TEXT NOT NULL,
  symbol TEXT NOT NULL,
  platform TEXT NOT NULL,
  constituency TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS elections (
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  status TEXT NOT NULL,
  is_encrypted INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS voters (
  id INTEGER PRIMARY KEY,
  voters_id TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  plain_demo_password TEXT,
  firstname TEXT NOT NULL,
  lastname TEXT NOT NULL,
  photo TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  dob TEXT,
  birth_place TEXT,
  constituency TEXT NOT NULL,
  part_no TEXT,
  polling_station TEXT,
  aadhaar_number TEXT,
  aadhaar_last4 TEXT,
  biometric_lock_enabled INTEGER NOT NULL DEFAULT 1,
  is_verified INTEGER NOT NULL DEFAULT 0,
  has_voted INTEGER NOT NULL DEFAULT 0,
  gender TEXT,
  relative_type TEXT,
  relative_name TEXT,
  state TEXT,
  district TEXT,
  house_no TEXT,
  street TEXT,
  city TEXT,
  post_office TEXT,
  tehsil TEXT,
  pincode TEXT,
  dob_doc_type TEXT,
  dob_doc_ref TEXT,
  dob_doc_file TEXT,
  address_doc_type TEXT,
  address_doc_ref TEXT,
  address_doc_file TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS voter_applications (
  id INTEGER PRIMARY KEY,
  ref_no TEXT NOT NULL UNIQUE,
  voters_id TEXT NOT NULL,
  epic_no TEXT,
  firstname TEXT NOT NULL,
  lastname TEXT NOT NULL,
  firstname_bn TEXT NOT NULL,
  lastname_bn TEXT NOT NULL,
  dob TEXT,
  birth_place TEXT,
  mobile TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT NOT NULL,
  nid_number TEXT NOT NULL,
  gender TEXT NOT NULL,
  relative_type TEXT NOT NULL,
  relative_name TEXT NOT NULL,
  disability_category TEXT,
  family_epic TEXT,
  constituency TEXT NOT NULL,
  state TEXT NOT NULL,
  district TEXT NOT NULL,
  house_no TEXT NOT NULL,
  street TEXT NOT NULL,
  city TEXT NOT NULL,
  post_office TEXT NOT NULL,
  tehsil TEXT,
  pincode TEXT NOT NULL,
  resident_since TEXT,
  photo TEXT NOT NULL,
  dob_doc_type TEXT,
  dob_doc_ref TEXT,
  dob_doc_file TEXT NOT NULL,
  address_doc_type TEXT,
  address_doc_ref TEXT,
  address_doc_file TEXT NOT NULL,
  declaration_place TEXT,
  declaration_date TEXT,
  status TEXT NOT NULL,
  is_verified INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS voter_service_requests (
  id INTEGER PRIMARY KEY,
  ref_no TEXT NOT NULL UNIQUE,
  voter_id INTEGER NOT NULL,
  voters_id TEXT NOT NULL,
  request_type TEXT NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS votes (
  id INTEGER PRIMARY KEY,
  voters_id INTEGER NOT NULL,
  voter_epic TEXT NOT NULL,
  candidate_id INTEGER NOT NULL,
  position_id INTEGER NOT NULL,
  election_id INTEGER NOT NULL,
  timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS encrypted_ballots (
  id INTEGER PRIMARY KEY,
  election_id INTEGER NOT NULL,
  constituency TEXT NOT NULL,
  encrypted_vote_payload TEXT NOT NULL,
  block_hash TEXT NOT NULL,
  timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS voter_election_history (
  id INTEGER PRIMARY KEY,
  voter_id INTEGER NOT NULL,
  election_id INTEGER NOT NULL,
  voted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL,
  user_role TEXT NOT NULL,
  action TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  log_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS voter_login_logs (
  id INTEGER PRIMARY KEY,
  voter_id INTEGER NOT NULL,
  voters_id TEXT NOT NULL,
  captured_photo TEXT NOT NULL,
  distance_score TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  login_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_logs (
  id INTEGER PRIMARY KEY,
  voter_id INTEGER,
  voters_id TEXT,
  channel TEXT NOT NULL,
  recipient_masked TEXT NOT NULL,
  event_type TEXT NOT NULL,
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  provider TEXT NOT NULL,
  status TEXT NOT NULL,
  provider_message_id TEXT,
  error_detail TEXT,
  created_at TEXT NOT NULL
);
`;

type SqlRow = Record<string, unknown>;

function optStr(val: unknown): string | undefined {
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function reqStr(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

function reqNum(val: unknown, fallback = 0): number {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

export function openDatabase(dbPath: string): DatabaseSync {
  const dir = path.dirname(dbPath);
  if (dir && dir !== '.' && dbPath !== ':memory:') {
    fs.mkdirSync(dir, { recursive: true });
  }
  const sqlite = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    sqlite.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
  }
  sqlite.exec(SCHEMA_SQL);
  return sqlite;
}

export function persistStoreToDatabase(sqlite: DatabaseSync, store: VotingStore): void {
  sqlite.exec('BEGIN IMMEDIATE');
  try {
    const tables = [
      'meta_config',
      'sequences',
      'admins',
      'positions',
      'candidates',
      'elections',
      'voters',
      'voter_applications',
      'voter_service_requests',
      'votes',
      'encrypted_ballots',
      'voter_election_history',
      'audit_logs',
      'voter_login_logs',
      'notification_logs',
    ];
    for (const table of tables) {
      sqlite.exec(`DELETE FROM ${table}`);
    }

    const insertMeta = sqlite.prepare('INSERT INTO meta_config (key, value) VALUES (?, ?)');
    insertMeta.run('electionTitle', store.electionTitle);
    insertMeta.run('seeded', '1');

    const insertSeq = sqlite.prepare('INSERT INTO sequences (name, next_val) VALUES (?, ?)');
    for (const [name, nextVal] of Object.entries(store.nextId)) {
      insertSeq.run(name, nextVal);
    }

    const insertAdmin = sqlite.prepare(
      `INSERT INTO admins (id, username, password_hash, firstname, lastname, photo, role, created_on, two_factor_secret)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const a of store.admins) {
      insertAdmin.run(
        a.id,
        a.username,
        a.passwordHash,
        a.firstname,
        a.lastname,
        a.photo,
        a.role,
        a.created_on,
        a.two_factor_secret ?? null
      );
    }

    const insertPos = sqlite.prepare(
      'INSERT INTO positions (id, description, max_vote, priority) VALUES (?, ?, ?, ?)'
    );
    for (const p of store.positions) {
      insertPos.run(p.id, p.description, p.max_vote, p.priority);
    }

    const insertCand = sqlite.prepare(
      `INSERT INTO candidates (id, position_id, firstname, lastname, photo, symbol, platform, constituency)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const c of store.candidates) {
      insertCand.run(
        c.id,
        c.position_id,
        c.firstname,
        c.lastname,
        c.photo,
        c.symbol,
        c.platform,
        c.constituency
      );
    }

    const insertElection = sqlite.prepare(
      `INSERT INTO elections (id, title, start_time, end_time, status, is_encrypted)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    for (const e of store.elections) {
      insertElection.run(
        e.id,
        e.title,
        e.start_time,
        e.end_time,
        e.status,
        e.is_encrypted ? 1 : 0
      );
    }

    const insertVoter = sqlite.prepare(
      `INSERT INTO voters (
        id, voters_id, password_hash, plain_demo_password, firstname, lastname, photo, phone,
        email, dob, birth_place, constituency, part_no, polling_station, aadhaar_number,
        aadhaar_last4, biometric_lock_enabled, is_verified, has_voted, gender, relative_type,
        relative_name, state, district, house_no, street, city, post_office, tehsil, pincode,
        dob_doc_type, dob_doc_ref, dob_doc_file, address_doc_type, address_doc_ref,
        address_doc_file, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )`
    );
    for (const v of store.voters) {
      insertVoter.run(
        v.id,
        v.voters_id,
        v.passwordHash,
        v.plainDemoPassword ?? null,
        v.firstname,
        v.lastname,
        v.photo,
        v.phone,
        v.email ?? null,
        v.dob ?? null,
        v.birth_place ?? null,
        v.constituency,
        v.part_no ?? null,
        v.polling_station ?? null,
        v.aadhaar_number ?? null,
        v.aadhaar_last4 ?? null,
        v.biometric_lock_enabled === false ? 0 : 1,
        v.is_verified ? 1 : 0,
        v.has_voted ? 1 : 0,
        v.gender ?? null,
        v.relative_type ?? null,
        v.relative_name ?? null,
        v.state ?? null,
        v.district ?? null,
        v.house_no ?? null,
        v.street ?? null,
        v.city ?? null,
        v.post_office ?? null,
        v.tehsil ?? null,
        v.pincode ?? null,
        v.dob_doc_type ?? null,
        v.dob_doc_ref ?? null,
        v.dob_doc_file ?? null,
        v.address_doc_type ?? null,
        v.address_doc_ref ?? null,
        v.address_doc_file ?? null,
        v.updated_at ?? null
      );
    }

    const insertApp = sqlite.prepare(
      `INSERT INTO voter_applications (
        id, ref_no, voters_id, epic_no, firstname, lastname, firstname_bn, lastname_bn,
        dob, birth_place, mobile, phone, email, nid_number, gender, relative_type,
        relative_name, disability_category, family_epic, constituency, state, district,
        house_no, street, city, post_office, tehsil, pincode, resident_since, photo,
        dob_doc_type, dob_doc_ref, dob_doc_file, address_doc_type, address_doc_ref,
        address_doc_file, declaration_place, declaration_date, status, is_verified, created_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )`
    );
    for (const app of store.voterApplications) {
      insertApp.run(
        app.id,
        app.ref_no,
        app.voters_id,
        app.epic_no ?? null,
        app.firstname,
        app.lastname,
        app.firstname_bn,
        app.lastname_bn,
        app.dob ?? null,
        app.birth_place ?? null,
        app.mobile,
        app.phone,
        app.email,
        app.nid_number,
        app.gender,
        app.relative_type,
        app.relative_name,
        app.disability_category ?? null,
        app.family_epic ?? null,
        app.constituency,
        app.state,
        app.district,
        app.house_no,
        app.street,
        app.city,
        app.post_office,
        app.tehsil ?? null,
        app.pincode,
        app.resident_since ?? null,
        app.photo,
        app.dob_doc_type ?? null,
        app.dob_doc_ref ?? null,
        app.dob_doc_file,
        app.address_doc_type ?? null,
        app.address_doc_ref ?? null,
        app.address_doc_file,
        app.declaration_place ?? null,
        app.declaration_date ?? null,
        app.status,
        app.is_verified ? 1 : 0,
        app.created_at
      );
    }

    const insertReq = sqlite.prepare(
      `INSERT INTO voter_service_requests (id, ref_no, voter_id, voters_id, request_type, summary, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const sr of store.voterServiceRequests) {
      insertReq.run(
        sr.id,
        sr.ref_no,
        sr.voter_id,
        sr.voters_id,
        sr.request_type,
        sr.summary,
        sr.status,
        sr.created_at
      );
    }

    const insertVote = sqlite.prepare(
      `INSERT INTO votes (id, voters_id, voter_epic, candidate_id, position_id, election_id, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const v of store.votes) {
      insertVote.run(
        v.id,
        v.voters_id,
        v.voter_epic,
        v.candidate_id,
        v.position_id,
        v.election_id,
        v.timestamp
      );
    }

    const insertBallot = sqlite.prepare(
      `INSERT INTO encrypted_ballots (id, election_id, constituency, encrypted_vote_payload, block_hash, timestamp)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    for (const b of store.encryptedBallots) {
      insertBallot.run(
        b.id,
        b.election_id,
        b.constituency,
        b.encrypted_vote_payload,
        b.block_hash,
        b.timestamp
      );
    }

    const insertHist = sqlite.prepare(
      `INSERT INTO voter_election_history (id, voter_id, election_id, voted_at)
       VALUES (?, ?, ?, ?)`
    );
    for (const h of store.voterElectionHistory) {
      insertHist.run(h.id, h.voter_id, h.election_id, h.voted_at);
    }

    const insertAudit = sqlite.prepare(
      `INSERT INTO audit_logs (id, user_id, user_role, action, ip_address, user_agent, log_time)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const l of store.auditLogs) {
      insertAudit.run(
        l.id,
        l.user_id,
        l.user_role,
        l.action,
        l.ip_address,
        l.user_agent,
        l.log_time
      );
    }

    const insertLoginLog = sqlite.prepare(
      `INSERT INTO voter_login_logs (id, voter_id, voters_id, captured_photo, distance_score, ip_address, login_time)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const l of store.voterLoginLogs) {
      insertLoginLog.run(
        l.id,
        l.voter_id,
        l.voters_id,
        l.captured_photo,
        l.distance_score,
        l.ip_address,
        l.login_time
      );
    }

    const insertNotif = sqlite.prepare(
      `INSERT INTO notification_logs (id, voter_id, voters_id, channel, recipient_masked, event_type, subject, message, provider, status, provider_message_id, error_detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const n of store.notificationLogs || []) {
      insertNotif.run(
        n.id,
        n.voter_id ?? null,
        n.voters_id ?? null,
        n.channel,
        n.recipient_masked,
        n.event_type,
        n.subject,
        n.message,
        n.provider,
        n.status,
        n.provider_message_id ?? null,
        n.error_detail ?? null,
        n.created_at
      );
    }

    sqlite.exec('COMMIT');
  } catch (err) {
    sqlite.exec('ROLLBACK');
    throw err;
  }
}

export function loadStoreFromDatabase(sqlite: DatabaseSync): VotingStore {
  const seededRow = sqlite
    .prepare('SELECT value FROM meta_config WHERE key = ?')
    .get('seeded') as SqlRow | undefined;

  if (!seededRow) {
    const seeded = createSeededStore();
    persistStoreToDatabase(sqlite, seeded);
    return seeded;
  }

  const titleRow = sqlite
    .prepare('SELECT value FROM meta_config WHERE key = ?')
    .get('electionTitle') as SqlRow | undefined;

  const seqRows = sqlite.prepare('SELECT name, next_val FROM sequences').all() as SqlRow[];
  const nextId: Record<string, number> = {};
  for (const r of seqRows) {
    nextId[reqStr(r.name)] = reqNum(r.next_val, 1);
  }

  const admins = (sqlite.prepare('SELECT * FROM admins ORDER BY id ASC').all() as SqlRow[]).map(
    (r): AdminUser => ({
      id: reqNum(r.id),
      username: reqStr(r.username),
      passwordHash: reqStr(r.password_hash),
      firstname: reqStr(r.firstname),
      lastname: reqStr(r.lastname),
      photo: reqStr(r.photo, 'avatar-admin.svg'),
      role: reqStr(r.role, 'election_officer') as AdminUser['role'],
      created_on: reqStr(r.created_on),
      two_factor_secret: typeof r.two_factor_secret === 'string' ? r.two_factor_secret : null,
    })
  );

  const positions = (
    sqlite.prepare('SELECT * FROM positions ORDER BY priority ASC, id ASC').all() as SqlRow[]
  ).map(
    (r): Position => ({
      id: reqNum(r.id),
      description: reqStr(r.description),
      max_vote: reqNum(r.max_vote, 1),
      priority: reqNum(r.priority, 1),
    })
  );

  const candidates = (
    sqlite.prepare('SELECT * FROM candidates ORDER BY id ASC').all() as SqlRow[]
  ).map(
    (r): Candidate => ({
      id: reqNum(r.id),
      position_id: reqNum(r.position_id, 1),
      firstname: reqStr(r.firstname),
      lastname: reqStr(r.lastname),
      photo: reqStr(r.photo, 'avatar-cand1.svg'),
      symbol: reqStr(r.symbol, 'symbol-star.svg'),
      platform: reqStr(r.platform),
      constituency: reqStr(r.constituency),
    })
  );

  const elections = (
    sqlite.prepare('SELECT * FROM elections ORDER BY id ASC').all() as SqlRow[]
  ).map(
    (r): Election => ({
      id: reqNum(r.id),
      title: reqStr(r.title),
      start_time: reqStr(r.start_time),
      end_time: reqStr(r.end_time),
      status: reqStr(r.status, 'scheduled') as Election['status'],
      is_encrypted: reqNum(r.is_encrypted, 1) === 1,
    })
  );

  const voters = (
    sqlite.prepare('SELECT * FROM voters ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): Voter => ({
      id: reqNum(r.id),
      voters_id: reqStr(r.voters_id),
      passwordHash: reqStr(r.password_hash),
      plainDemoPassword: optStr(r.plain_demo_password),
      firstname: reqStr(r.firstname),
      lastname: reqStr(r.lastname),
      photo: reqStr(r.photo, 'avatar-default.svg'),
      phone: reqStr(r.phone),
      email: optStr(r.email),
      dob: optStr(r.dob),
      birth_place: optStr(r.birth_place),
      constituency: reqStr(r.constituency),
      part_no: optStr(r.part_no),
      polling_station: optStr(r.polling_station),
      aadhaar_number: optStr(r.aadhaar_number),
      aadhaar_last4: optStr(r.aadhaar_last4),
      biometric_lock_enabled: reqNum(r.biometric_lock_enabled, 1) === 1,
      is_verified: reqNum(r.is_verified, 0) === 1,
      has_voted: reqNum(r.has_voted, 0) === 1,
      gender: optStr(r.gender),
      relative_type: optStr(r.relative_type),
      relative_name: optStr(r.relative_name),
      state: optStr(r.state),
      district: optStr(r.district),
      house_no: optStr(r.house_no),
      street: optStr(r.street),
      city: optStr(r.city),
      post_office: optStr(r.post_office),
      tehsil: optStr(r.tehsil),
      pincode: optStr(r.pincode),
      dob_doc_type: optStr(r.dob_doc_type),
      dob_doc_ref: optStr(r.dob_doc_ref),
      dob_doc_file: optStr(r.dob_doc_file),
      address_doc_type: optStr(r.address_doc_type),
      address_doc_ref: optStr(r.address_doc_ref),
      address_doc_file: optStr(r.address_doc_file),
      updated_at: optStr(r.updated_at),
    })
  );

  const voterApplications = (
    sqlite.prepare('SELECT * FROM voter_applications ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): VoterApplication => ({
      id: reqNum(r.id),
      ref_no: reqStr(r.ref_no),
      voters_id: reqStr(r.voters_id, 'PENDING'),
      epic_no: optStr(r.epic_no),
      firstname: reqStr(r.firstname),
      lastname: reqStr(r.lastname),
      firstname_bn: reqStr(r.firstname_bn),
      lastname_bn: reqStr(r.lastname_bn),
      dob: optStr(r.dob),
      birth_place: optStr(r.birth_place),
      mobile: reqStr(r.mobile),
      phone: reqStr(r.phone),
      email: reqStr(r.email),
      nid_number: reqStr(r.nid_number),
      gender: reqStr(r.gender, 'Male'),
      relative_type: reqStr(r.relative_type, 'Father'),
      relative_name: reqStr(r.relative_name),
      disability_category: optStr(r.disability_category),
      family_epic: optStr(r.family_epic),
      constituency: reqStr(r.constituency),
      state: reqStr(r.state),
      district: reqStr(r.district),
      house_no: reqStr(r.house_no),
      street: reqStr(r.street),
      city: reqStr(r.city),
      post_office: reqStr(r.post_office),
      tehsil: optStr(r.tehsil),
      pincode: reqStr(r.pincode),
      resident_since: optStr(r.resident_since),
      photo: reqStr(r.photo, 'avatar-default.svg'),
      dob_doc_type: optStr(r.dob_doc_type),
      dob_doc_ref: optStr(r.dob_doc_ref),
      dob_doc_file: reqStr(r.dob_doc_file, 'doc-birth.svg'),
      address_doc_type: optStr(r.address_doc_type),
      address_doc_ref: optStr(r.address_doc_ref),
      address_doc_file: reqStr(r.address_doc_file, 'doc-address.svg'),
      declaration_place: optStr(r.declaration_place),
      declaration_date: optStr(r.declaration_date),
      status: reqStr(r.status, 'PENDING_BLO') as VoterApplication['status'],
      is_verified: reqNum(r.is_verified, 0) === 1,
      created_at: reqStr(r.created_at),
    })
  );

  const voterServiceRequests = (
    sqlite.prepare('SELECT * FROM voter_service_requests ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): VoterServiceRequest => ({
      id: reqNum(r.id),
      ref_no: reqStr(r.ref_no),
      voter_id: reqNum(r.voter_id),
      voters_id: reqStr(r.voters_id),
      request_type: reqStr(r.request_type, 'FORM_8_PROFILE') as VoterServiceRequest['request_type'],
      summary: reqStr(r.summary),
      status: reqStr(r.status, 'COMPLETED') as VoterServiceRequest['status'],
      created_at: reqStr(r.created_at),
    })
  );

  const votes = (sqlite.prepare('SELECT * FROM votes ORDER BY id ASC').all() as SqlRow[]).map(
    (r): VoteRecord => ({
      id: reqNum(r.id),
      voters_id: reqNum(r.voters_id),
      voter_epic: reqStr(r.voter_epic),
      candidate_id: reqNum(r.candidate_id),
      position_id: reqNum(r.position_id),
      election_id: reqNum(r.election_id),
      timestamp: reqStr(r.timestamp),
    })
  );

  const encryptedBallots = (
    sqlite.prepare('SELECT * FROM encrypted_ballots ORDER BY id ASC').all() as SqlRow[]
  ).map(
    (r): EncryptedBallot => ({
      id: reqNum(r.id),
      election_id: reqNum(r.election_id),
      constituency: reqStr(r.constituency),
      encrypted_vote_payload: reqStr(r.encrypted_vote_payload),
      block_hash: reqStr(r.block_hash),
      timestamp: reqStr(r.timestamp),
    })
  );

  const voterElectionHistory = (
    sqlite.prepare('SELECT * FROM voter_election_history ORDER BY id ASC').all() as SqlRow[]
  ).map(
    (r): VoterElectionHistory => ({
      id: reqNum(r.id),
      voter_id: reqNum(r.voter_id),
      election_id: reqNum(r.election_id),
      voted_at: reqStr(r.voted_at),
    })
  );

  const auditLogs = (
    sqlite.prepare('SELECT * FROM audit_logs ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): AuditLog => ({
      id: reqNum(r.id),
      user_id: reqNum(r.user_id),
      user_role: reqStr(r.user_role),
      action: reqStr(r.action),
      ip_address: reqStr(r.ip_address),
      user_agent: reqStr(r.user_agent),
      log_time: reqStr(r.log_time),
    })
  );

  const voterLoginLogs = (
    sqlite.prepare('SELECT * FROM voter_login_logs ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): VoterLoginLog => ({
      id: reqNum(r.id),
      voter_id: reqNum(r.voter_id),
      voters_id: reqStr(r.voters_id),
      captured_photo: reqStr(r.captured_photo, 'avatar-default.svg'),
      distance_score: reqStr(r.distance_score),
      ip_address: reqStr(r.ip_address),
      login_time: reqStr(r.login_time),
    })
  );

  const notificationLogs = (
    sqlite.prepare('SELECT * FROM notification_logs ORDER BY id DESC').all() as SqlRow[]
  ).map(
    (r): NotificationLog => ({
      id: reqNum(r.id),
      voter_id: typeof r.voter_id === 'number' ? r.voter_id : undefined,
      voters_id: optStr(r.voters_id),
      channel: reqStr(r.channel, 'SMS') as NotificationLog['channel'],
      recipient_masked: reqStr(r.recipient_masked),
      event_type: reqStr(r.event_type),
      subject: reqStr(r.subject),
      message: reqStr(r.message),
      provider: reqStr(r.provider),
      status: reqStr(r.status, 'LOCAL_DISPATCH') as NotificationLog['status'],
      provider_message_id: optStr(r.provider_message_id),
      error_detail: optStr(r.error_detail),
      created_at: reqStr(r.created_at),
    })
  );

  return {
    electionTitle: reqStr(titleRow?.value, '2026 Election'),
    admins,
    positions,
    candidates,
    elections,
    voters,
    voterApplications,
    voterServiceRequests,
    votes,
    encryptedBallots,
    voterElectionHistory,
    auditLogs,
    voterLoginLogs,
    notificationLogs,
    nextId,
  };
}

export function getDatabasePath(): string {
  return process.env.ECI_DB_PATH || path.join(process.cwd(), 'data', 'eci_voting.sqlite');
}

const sqliteInstance = openDatabase(getDatabasePath());
export const db: VotingStore = loadStoreFromDatabase(sqliteInstance);

export function saveDatabase(): void {
  persistStoreToDatabase(sqliteInstance, db);
}
