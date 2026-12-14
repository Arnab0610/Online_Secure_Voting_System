import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createDefaultBloFacilities, normalizeHouseKey } from './bloLogic';
import { createSeededStore } from './store';
import type {
  AdminUser,
  AuditLog,
  BloBoothFacility,
  BloHouseholdSurvey,
  Candidate,
  Election,
  EncryptedBallot,
  NotificationLog,
  Position,
  RollStatus,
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
  roll_status TEXT,
  is_pwd INTEGER NOT NULL DEFAULT 0,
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
  blo_remarks TEXT,
  blo_gps TEXT,
  blo_checklist_verified INTEGER NOT NULL DEFAULT 0,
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
  blo_remarks TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blo_households (
  house_key TEXT PRIMARY KEY,
  house_no TEXT NOT NULL,
  street TEXT NOT NULL,
  constituency TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  verified_by TEXT,
  verified_at TEXT,
  gps TEXT,
  remarks TEXT
);

CREATE TABLE IF NOT EXISTS blo_facilities (
  id INTEGER PRIMARY KEY,
  part_no TEXT NOT NULL,
  constituency TEXT NOT NULL,
  polling_station TEXT NOT NULL,
  ramp INTEGER NOT NULL DEFAULT 0,
  drinking_water INTEGER NOT NULL DEFAULT 0,
  separate_toilets INTEGER NOT NULL DEFAULT 0,
  electricity INTEGER NOT NULL DEFAULT 0,
  furniture INTEGER NOT NULL DEFAULT 0,
  signage INTEGER NOT NULL DEFAULT 0,
  wheelchair INTEGER NOT NULL DEFAULT 0,
  mobile_network INTEGER NOT NULL DEFAULT 0,
  latitude TEXT NOT NULL,
  longitude TEXT NOT NULL,
  police_station_name TEXT NOT NULL,
  police_distance_km TEXT NOT NULL,
  hospital_name TEXT NOT NULL,
  hospital_distance_km TEXT NOT NULL,
  remarks TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL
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

function ensureColumn(sqlite: DatabaseSync, table: string, column: string, definition: string): void {
  const cols = sqlite.prepare(`PRAGMA table_info(${table})`).all() as SqlRow[];
  const exists = cols.some((c) => c.name === column);
  if (!exists) {
    sqlite.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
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
  ensureColumn(sqlite, 'voters', 'roll_status', 'TEXT');
  ensureColumn(sqlite, 'voters', 'is_pwd', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(sqlite, 'voter_applications', 'blo_remarks', 'TEXT');
  ensureColumn(sqlite, 'voter_applications', 'blo_gps', 'TEXT');
  ensureColumn(sqlite, 'voter_applications', 'blo_checklist_verified', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(sqlite, 'voter_service_requests', 'blo_remarks', 'TEXT');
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
      'blo_households',
      'blo_facilities',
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
    insertMeta.run('blo_modules_seeded_v2', '1');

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
        address_doc_file, roll_status, is_pwd, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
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
        v.roll_status ?? 'ACTIVE',
        v.is_pwd ? 1 : 0,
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
        address_doc_file, declaration_place, declaration_date, blo_remarks, blo_gps,
        blo_checklist_verified, status, is_verified, created_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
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
        app.blo_remarks ?? null,
        app.blo_gps ?? null,
        app.blo_checklist_verified ? 1 : 0,
        app.status,
        app.is_verified ? 1 : 0,
        app.created_at
      );
    }

    const insertReq = sqlite.prepare(
      `INSERT INTO voter_service_requests (id, ref_no, voter_id, voters_id, request_type, summary, status, blo_remarks, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
        sr.blo_remarks ?? null,
        sr.created_at
      );
    }

    const insertHousehold = sqlite.prepare(
      `INSERT INTO blo_households (house_key, house_no, street, constituency, verified, verified_by, verified_at, gps, remarks)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const hh of store.bloHouseholds || []) {
      insertHousehold.run(
        hh.house_key,
        hh.house_no,
        hh.street,
        hh.constituency,
        hh.verified ? 1 : 0,
        hh.verified_by ?? null,
        hh.verified_at ?? null,
        hh.gps ?? null,
        hh.remarks ?? null
      );
    }

    const insertFacility = sqlite.prepare(
      `INSERT INTO blo_facilities (
        id, part_no, constituency, polling_station, ramp, drinking_water, separate_toilets,
        electricity, furniture, signage, wheelchair, mobile_network, latitude, longitude,
        police_station_name, police_distance_km, hospital_name, hospital_distance_km,
        remarks, updated_at, updated_by
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const fac of store.bloFacilities || []) {
      insertFacility.run(
        fac.id,
        fac.part_no,
        fac.constituency,
        fac.polling_station,
        fac.ramp ? 1 : 0,
        fac.drinking_water ? 1 : 0,
        fac.separate_toilets ? 1 : 0,
        fac.electricity ? 1 : 0,
        fac.furniture ? 1 : 0,
        fac.signage ? 1 : 0,
        fac.wheelchair ? 1 : 0,
        fac.mobile_network ? 1 : 0,
        fac.latitude,
        fac.longitude,
        fac.police_station_name,
        fac.police_distance_km,
        fac.hospital_name,
        fac.hospital_distance_km,
        fac.remarks,
        fac.updated_at,
        fac.updated_by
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
      roll_status: (optStr(r.roll_status) as RollStatus | undefined) ?? 'ACTIVE',
      is_pwd: reqNum(r.is_pwd, 0) === 1,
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
      blo_remarks: optStr(r.blo_remarks),
      blo_gps: optStr(r.blo_gps),
      blo_checklist_verified: reqNum(r.blo_checklist_verified, 0) === 1,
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
      blo_remarks: optStr(r.blo_remarks),
      created_at: reqStr(r.created_at),
    })
  );

  const bloHouseholds = (
    sqlite.prepare('SELECT * FROM blo_households ORDER BY house_key ASC').all() as SqlRow[]
  ).map(
    (r): BloHouseholdSurvey => ({
      house_key: reqStr(r.house_key),
      house_no: reqStr(r.house_no),
      street: reqStr(r.street),
      constituency: reqStr(r.constituency),
      verified: reqNum(r.verified, 0) === 1,
      verified_by: optStr(r.verified_by),
      verified_at: optStr(r.verified_at),
      gps: optStr(r.gps),
      remarks: optStr(r.remarks),
    })
  );

  let bloFacilities = (
    sqlite.prepare('SELECT * FROM blo_facilities ORDER BY id ASC').all() as SqlRow[]
  ).map(
    (r): BloBoothFacility => ({
      id: reqNum(r.id),
      part_no: reqStr(r.part_no),
      constituency: reqStr(r.constituency),
      polling_station: reqStr(r.polling_station),
      ramp: reqNum(r.ramp, 0) === 1,
      drinking_water: reqNum(r.drinking_water, 0) === 1,
      separate_toilets: reqNum(r.separate_toilets, 0) === 1,
      electricity: reqNum(r.electricity, 0) === 1,
      furniture: reqNum(r.furniture, 0) === 1,
      signage: reqNum(r.signage, 0) === 1,
      wheelchair: reqNum(r.wheelchair, 0) === 1,
      mobile_network: reqNum(r.mobile_network, 0) === 1,
      latitude: reqStr(r.latitude),
      longitude: reqStr(r.longitude),
      police_station_name: reqStr(r.police_station_name),
      police_distance_km: reqStr(r.police_distance_km),
      hospital_name: reqStr(r.hospital_name),
      hospital_distance_km: reqStr(r.hospital_distance_km),
      remarks: reqStr(r.remarks),
      updated_at: reqStr(r.updated_at),
      updated_by: reqStr(r.updated_by),
    })
  );
  if (bloFacilities.length === 0) {
    bloFacilities = createDefaultBloFacilities();
  }

  const bloSeedRow = sqlite
    .prepare('SELECT value FROM meta_config WHERE key = ?')
    .get('blo_modules_seeded_v2') as SqlRow | undefined;

  let needsPersist = false;
  if (!bloSeedRow) {
    needsPersist = true;
    const nowMs = Date.now();
    const v4 = voters.find((v) => v.voters_id === 'WB/16/166/112045');
    if (v4 && !v4.dob) {
      v4.dob = '1988-09-14';
      v4.part_no = v4.part_no || 'Part-118';
      v4.polling_station = v4.polling_station || 'Shyambazar AV School, Room No. 2';
    }
    const v5 = voters.find((v) => v.voters_id === 'WB/16/166/774312');
    if (v5 && !v5.dob) {
      v5.dob = '1938-02-19';
      v5.is_pwd = true;
      v5.part_no = v5.part_no || 'Part-118';
      v5.polling_station = v5.polling_station || 'Shyambazar AV School, Room No. 2';
    }
    const v6 = voters.find((v) => v.voters_id === 'WB/17/171/640219');
    if (v6 && !v6.dob) {
      v6.dob = '1991-07-04';
      v6.part_no = v6.part_no || 'Part-072';
      v6.polling_station = v6.polling_station || 'Shibpur Dinobundhoo Institution, Room 1';
    }

    if (voterServiceRequests.length <= 1) {
      const existingRefs = new Set(voterServiceRequests.map((r) => r.ref_no));
      let nextReqId = Math.max(nextId.voterServiceRequests ?? 2, ...voterServiceRequests.map((r) => r.id + 1), 2);
      const extras: Omit<VoterServiceRequest, 'id'>[] = [
        {
          ref_no: 'ECI-F8-2026-5591',
          voter_id: 2,
          voters_id: 'WB/16/166/559102',
          request_type: 'FORM_8_PROFILE',
          summary: 'Address correction & mobile update request (88/2 College Street, Kolkata)',
          status: 'SUBMITTED',
          created_at: new Date(nowMs - 18 * 60 * 60 * 1000).toISOString(),
        },
        {
          ref_no: 'ECI-F7-2026-6402',
          voter_id: 6,
          voters_id: 'WB/17/171/640219',
          request_type: 'FORM_7_DELETION',
          summary: 'Objection / Shifting inquiry — Elector temporarily relocated from Kadamtala Lane',
          status: 'SUBMITTED',
          created_at: new Date(nowMs - 14 * 60 * 60 * 1000).toISOString(),
        },
        {
          ref_no: 'ECI-6A-2026-3018',
          voter_id: 3,
          voters_id: 'WB/17/171/301844',
          request_type: 'FORM_6A_NRI',
          summary: 'Overseas (NRI) Elector verification — Indian Passport Z5829104 (Howrah Central)',
          status: 'SUBMITTED',
          created_at: new Date(nowMs - 10 * 60 * 60 * 1000).toISOString(),
        },
        {
          ref_no: 'ECI-BLO-2026-7743',
          voter_id: 5,
          voters_id: 'WB/16/166/774312',
          request_type: 'BLO_CALL_REQUEST',
          summary: 'BLO Call Requested (EPIC: WB/16/166/774312, Phone: 9830776655, Slot: 10:00 AM - 01:00 PM) — Home voting (85+ Senior Citizen / PwD Form 12D) inquiry',
          status: 'SUBMITTED',
          created_at: new Date(nowMs - 6 * 60 * 60 * 1000).toISOString(),
        },
        {
          ref_no: 'ECI-NGRS-2026-1120',
          voter_id: 4,
          voters_id: 'WB/16/166/112045',
          request_type: 'NGRS_COMPLAINT',
          summary: 'e-EPIC PVC card delivery delay & Aadhaar seeding assistance needed',
          status: 'IN_REVIEW',
          created_at: new Date(nowMs - 4 * 60 * 60 * 1000).toISOString(),
        },
      ];
      for (const item of extras) {
        if (!existingRefs.has(item.ref_no)) {
          voterServiceRequests.unshift({ id: nextReqId++, ...item });
        }
      }
      nextId.voterServiceRequests = nextReqId;
    }

    if (bloHouseholds.length === 0) {
      bloHouseholds.push({
        house_key: normalizeHouseKey('Kolkata North (AC-166)', '14B', 'Bidhan Sarani'),
        house_no: '14B',
        street: 'Bidhan Sarani',
        constituency: 'Kolkata North (AC-166)',
        verified: true,
        verified_by: 'blo_ramesh',
        verified_at: new Date(nowMs - 20 * 60 * 60 * 1000).toISOString(),
        gps: '22.6019, 88.3735',
        remarks: 'Household verified during door-to-door H2H visit.',
      });
    }
  }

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

  const loadedStore: VotingStore = {
    electionTitle: reqStr(titleRow?.value, '2026 Election'),
    admins,
    positions,
    candidates,
    elections,
    voters,
    voterApplications,
    voterServiceRequests,
    bloHouseholds,
    bloFacilities,
    votes,
    encryptedBallots,
    voterElectionHistory,
    auditLogs,
    voterLoginLogs,
    notificationLogs,
    nextId,
  };
  if (needsPersist) {
    persistStoreToDatabase(sqlite, loadedStore);
  }
  return loadedStore;
}

export function getDatabasePath(): string {
  return process.env.ECI_DB_PATH || path.join(process.cwd(), 'data', 'eci_voting.sqlite');
}

const sqliteInstance = openDatabase(getDatabasePath());
export const db: VotingStore = loadStoreFromDatabase(sqliteInstance);

export function saveDatabase(): void {
  persistStoreToDatabase(sqliteInstance, db);
}
