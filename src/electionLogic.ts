import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import {
  DEFAULT_BALLOT_MASTER_KEY,
  DEFAULT_VAULT_UNLOCK_KEY,
  decryptBallotPayload,
  encryptBallotPayload,
} from './crypto';
import type {
  AdminUser,
  Candidate,
  Election,
  Position,
  Voter,
  VotingStore,
} from './types';

export function nextIdFor(store: VotingStore, table: string): number {
  const current = store.nextId[table] ?? 1;
  store.nextId[table] = current + 1;
  return current;
}

export function logSecurityEvent(
  store: VotingStore,
  userId: number,
  userRole: string,
  action: string,
  ipAddress = '127.0.0.1',
  userAgent = 'ECI-Control-Portal/Node22'
): void {
  store.auditLogs.unshift({
    id: nextIdFor(store, 'auditLogs'),
    user_id: userId,
    user_role: userRole,
    action,
    ip_address: ipAddress,
    user_agent: userAgent,
    log_time: new Date().toISOString(),
  });
}

export function isElectionWithinWindow(election: Election, now: Date = new Date()): boolean {
  if (election.status === 'paused' || election.status === 'completed') {
    return false;
  }
  const startMs = Date.parse(election.start_time);
  const endMs = Date.parse(election.end_time);
  const nowMs = now.getTime();
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
    return false;
  }
  return nowMs >= startMs && nowMs <= endMs;
}

export function getActiveLiveElection(store: VotingStore, now: Date = new Date()): Election | null {
  const active = [...store.elections]
    .filter((e) => (e.status === 'live' || e.status === 'scheduled') && isElectionWithinWindow(e, now))
    .sort((a, b) => {
      if (a.status !== b.status) return a.status === 'live' ? -1 : 1;
      return b.id - a.id;
    });
  return active[0] ?? null;
}

export interface VotingScheduleState {
  isOpen: boolean;
  activeElection: Election | null;
  nextScheduledElection: Election | null;
  pausedElection: Election | null;
  reason: 'open' | 'upcoming' | 'paused' | 'closed';
}

export function getVotingScheduleState(
  store: VotingStore,
  now: Date = new Date()
): VotingScheduleState {
  const activeElection = getActiveLiveElection(store, now);
  if (activeElection) {
    return {
      isOpen: true,
      activeElection,
      nextScheduledElection: null,
      pausedElection: null,
      reason: 'open',
    };
  }

  const nowMs = now.getTime();
  const pausedElection =
    store.elections.find((e) => e.status === 'paused') ?? null;

  const upcoming = store.elections
    .filter((e) => {
      if (e.status !== 'scheduled' && e.status !== 'live') return false;
      const startMs = Date.parse(e.start_time);
      const endMs = Date.parse(e.end_time);
      return !Number.isNaN(startMs) && !Number.isNaN(endMs) && startMs > nowMs && endMs > startMs;
    })
    .sort((a, b) => Date.parse(a.start_time) - Date.parse(b.start_time));

  if (upcoming.length > 0) {
    return {
      isOpen: false,
      activeElection: null,
      nextScheduledElection: upcoming[0],
      pausedElection,
      reason: 'upcoming',
    };
  }

  if (pausedElection) {
    return {
      isOpen: false,
      activeElection: null,
      nextScheduledElection: null,
      pausedElection,
      reason: 'paused',
    };
  }

  return {
    isOpen: false,
    activeElection: null,
    nextScheduledElection: null,
    pausedElection: null,
    reason: 'closed',
  };
}

export function hasVoterVotedInElection(
  store: VotingStore,
  voterId: number,
  electionId: number
): boolean {
  return store.voterElectionHistory.some(
    (h) => h.voter_id === voterId && h.election_id === electionId
  );
}

export function getCandidatesForConstituency(
  store: VotingStore,
  constituency: string
): Candidate[] {
  const list = store.candidates
    .filter((c) => c.constituency === constituency || c.constituency === 'ALL')
    .sort((a, b) => a.id - b.id);

  if (list.length === 0) {
    return [
      {
        id: 999,
        position_id: store.positions[0]?.id ?? 1,
        firstname: 'NOTA',
        lastname: '(কাউকে নয়)',
        platform: 'None of the Above',
        photo: 'avatar-nota.svg',
        symbol: 'symbol-nota.svg',
        constituency: 'ALL',
      },
    ];
  }

  return list;
}

export function getDistinctConstituencies(store: VotingStore): string[] {
  const set = new Set<string>();
  for (const app of store.voterApplications) {
    if (app.constituency) set.add(app.constituency);
  }
  for (const v of store.voters) {
    if (v.constituency) set.add(v.constituency);
  }
  for (const c of store.candidates) {
    if (c.constituency && c.constituency !== 'ALL') set.add(c.constituency);
  }
  return Array.from(set).sort();
}

export interface CastVoteResult {
  status: 'success' | 'error';
  message: string;
  block_hash?: string;
  ballot_id?: number;
}

export function castEncryptedVote(
  store: VotingStore,
  params: {
    voterId: number;
    candidateId: number;
    constituency?: string;
    masterKey?: string;
  }
): CastVoteResult {
  const activeElection = getActiveLiveElection(store);
  if (!activeElection) {
    return {
      status: 'error',
      message: 'বর্তমানে কোনো নির্বাচন সক্রিয় নেই অথবা ভোটদানের সময়সীমা স্থগিত রয়েছে।',
    };
  }

  const voter = store.voters.find((v) => v.id === params.voterId);
  if (!voter) {
    return { status: 'error', message: 'ভোটার তথ্য পাওয়া যায়নি।' };
  }

  if (hasVoterVotedInElection(store, voter.id, activeElection.id)) {
    return {
      status: 'error',
      message: 'আপনি ইতিমধ্যে এই নির্বাচনে ভোট সম্পন্ন করেছেন!',
    };
  }

  const constituency = params.constituency || voter.constituency || 'General';
  const candidate =
    params.candidateId === 999
      ? { id: 999, position_id: store.positions[0]?.id ?? 1 }
      : store.candidates.find((c) => c.id === params.candidateId);

  if (!candidate) {
    return { status: 'error', message: 'বৈধ প্রার্থী নির্বাচন করুন।' };
  }

  const nowIso = new Date().toISOString();
  const { encryptedPayload, blockHash } = encryptBallotPayload(
    {
      election_id: activeElection.id,
      candidate_id: candidate.id,
      constituency,
      cast_at: nowIso,
      nonce: crypto.randomBytes(8).toString('hex'),
    },
    params.masterKey ?? DEFAULT_BALLOT_MASTER_KEY
  );

  const ballotId = nextIdFor(store, 'encryptedBallots');
  store.encryptedBallots.push({
    id: ballotId,
    election_id: activeElection.id,
    constituency,
    encrypted_vote_payload: encryptedPayload,
    block_hash: blockHash,
    timestamp: nowIso,
  });

  store.votes.push({
    id: nextIdFor(store, 'votes'),
    voters_id: voter.id,
    voter_epic: voter.voters_id,
    candidate_id: candidate.id,
    position_id: candidate.position_id,
    election_id: activeElection.id,
    timestamp: nowIso,
  });

  store.voterElectionHistory.push({
    id: nextIdFor(store, 'voterElectionHistory'),
    voter_id: voter.id,
    election_id: activeElection.id,
    voted_at: nowIso,
  });

  voter.has_voted = true;

  return {
    status: 'success',
    message: 'ব্যালট বক্সে ভোট সফলভাবে রেকর্ড হয়েছে!',
    block_hash: blockHash,
    ballot_id: ballotId,
  };
}

export interface TallyRow {
  candidate_id: number;
  firstname: string;
  lastname: string;
  platform: string;
  photo: string;
  votes: number;
  percentage: number;
  isWinner: boolean;
}

export interface TallyResult {
  election: Election | null;
  constituency: string;
  totalValidVotes: number;
  invalidTamperedVotes: number;
  rows: TallyRow[];
}

export function tallyEncryptedVotes(
  store: VotingStore,
  electionId: number,
  constituency: string,
  masterKey: string = DEFAULT_BALLOT_MASTER_KEY
): TallyResult {
  const election = store.elections.find((e) => e.id === electionId) ?? null;
  if (!election || !constituency) {
    return {
      election,
      constituency,
      totalValidVotes: 0,
      invalidTamperedVotes: 0,
      rows: [],
    };
  }

  const candMap = new Map<
    number,
    { id: number; firstname: string; lastname: string; platform: string; photo: string }
  >();
  const counts = new Map<number, number>();

  for (const c of store.candidates) {
    if (c.constituency === constituency || c.constituency === 'ALL') {
      candMap.set(c.id, {
        id: c.id,
        firstname: c.firstname,
        lastname: c.lastname,
        platform: c.platform,
        photo: c.photo,
      });
      counts.set(c.id, 0);
    }
  }
  candMap.set(999, {
    id: 999,
    firstname: 'NOTA',
    lastname: '(None of the Above)',
    platform: 'NOTA',
    photo: 'avatar-nota.svg',
  });
  counts.set(999, 0);

  let totalValidVotes = 0;
  let invalidTamperedVotes = 0;

  const ballots = store.encryptedBallots.filter(
    (b) => b.election_id === electionId && b.constituency === constituency
  );

  for (const ballot of ballots) {
    const result = decryptBallotPayload(
      ballot.encrypted_vote_payload,
      constituency,
      ballot.block_hash,
      masterKey
    );

    if (!result.valid) {
      invalidTamperedVotes++;
      continue;
    }

    if (Number(result.data.election_id) === electionId) {
      const candId = Number(result.data.candidate_id);
      counts.set(candId, (counts.get(candId) ?? 0) + 1);
      totalValidVotes++;
    }
  }

  const sortedEntries = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  const maxNonNotaVotes = sortedEntries
    .filter(([candId]) => candId !== 999)
    .reduce((max, [, v]) => Math.max(max, v), 0);

  const rows: TallyRow[] = sortedEntries.map(([candId, votes]) => {
    const info = candMap.get(candId) ?? {
      id: candId,
      firstname: 'Unknown',
      lastname: '',
      platform: 'N/A',
      photo: 'avatar-default.svg',
    };
    const percentage =
      totalValidVotes > 0 ? Math.round((votes / totalValidVotes) * 10000) / 100 : 0;
    const isWinner =
      totalValidVotes > 0 && votes > 0 && candId !== 999 && votes === maxNonNotaVotes;
    return {
      candidate_id: candId,
      firstname: info.firstname,
      lastname: info.lastname,
      platform: info.platform,
      photo: info.photo,
      votes,
      percentage,
      isWinner,
    };
  });

  return {
    election,
    constituency,
    totalValidVotes,
    invalidTamperedVotes,
    rows,
  };
}

export interface KycActionResult {
  ok: boolean;
  message: string;
  generatedEpic?: string;
  generatedPassword?: string;
  newVoter?: Voter;
}

export function advanceKycApplication(
  store: VotingStore,
  appId: number,
  stage: 'BLO' | 'ERO',
  action: 'approve' | 'reject',
  admin?: Pick<AdminUser, 'id' | 'role'>
): KycActionResult {
  const app = store.voterApplications.find((a) => a.id === appId);
  if (!app) {
    return { ok: false, message: 'আবেদনটি খুঁজে পাওয়া যায়নি!' };
  }

  if (stage === 'BLO' && action === 'approve') {
    app.status = 'BLO_APPROVED';
    if (admin) {
      logSecurityEvent(store, admin.id, admin.role, `BLO verified Form 6 Ref: ${app.ref_no}`);
    }
    return {
      ok: true,
      message: `BLO ভেরিফিকেশন সফল হয়েছে (${app.ref_no}) এবং ERO অনুমোদনের জন্য পাঠানো হয়েছে।`,
    };
  }

  if (stage === 'ERO' && action === 'approve') {
    const partA = Math.floor(10 + Math.random() * 89);
    const partB = Math.floor(100 + Math.random() * 899);
    const partC = Math.floor(100000 + Math.random() * 899999);
    const epicNo = `WB/${partA}/${partB}/${partC}`;
    const defaultPassword = String(Math.floor(100000 + Math.random() * 899999));

    const aadhaarDigits = (app.nid_number || '').replace(/\D/g, '');
    const newVoter: Voter = {
      id: nextIdFor(store, 'voters'),
      voters_id: epicNo,
      passwordHash: bcrypt.hashSync(defaultPassword, 8),
      plainDemoPassword: defaultPassword,
      firstname: app.firstname,
      lastname: app.lastname,
      photo: app.photo || 'avatar-default.svg',
      phone: app.mobile,
      email: app.email,
      dob: app.dob,
      birth_place: app.birth_place,
      constituency: app.constituency,
      part_no: `Part-${Math.floor(101 + Math.random() * 88)}`,
      polling_station: `${app.city || app.district} Municipal Civic High School (Booth ${Math.floor(1 + Math.random() * 14)})`,
      aadhaar_number: aadhaarDigits.length === 12 ? aadhaarDigits : undefined,
      aadhaar_last4: aadhaarDigits.length >= 4 ? aadhaarDigits.slice(-4) : '0000',
      biometric_lock_enabled: true,
      is_verified: true,
      has_voted: false,
      gender: app.gender,
      relative_type: app.relative_type,
      relative_name: app.relative_name,
      state: app.state,
      district: app.district,
      house_no: app.house_no,
      street: app.street,
      city: app.city,
      post_office: app.post_office,
      tehsil: app.tehsil,
      pincode: app.pincode,
      dob_doc_type: app.dob_doc_type,
      dob_doc_ref: app.dob_doc_ref,
      dob_doc_file: app.dob_doc_file,
      address_doc_type: app.address_doc_type,
      address_doc_ref: app.address_doc_ref,
      address_doc_file: app.address_doc_file,
      updated_at: new Date().toISOString(),
    };

    store.voters.unshift(newVoter);
    app.status = 'ERO_APPROVED';
    app.epic_no = epicNo;
    app.voters_id = epicNo;
    app.is_verified = true;

    if (admin) {
      logSecurityEvent(
        store,
        admin.id,
        admin.role,
        `ERO approved Form 6 Ref: ${app.ref_no} — EPIC generated: ${epicNo}`
      );
    }

    return {
      ok: true,
      message: `আবেদন সফলভাবে অনুমোদিত হয়েছে! EPIC: ${epicNo} | ডেমো পাসওয়ার্ড: ${defaultPassword}`,
      generatedEpic: epicNo,
      generatedPassword: defaultPassword,
      newVoter,
    };
  }

  if (action === 'reject') {
    app.status = stage === 'BLO' ? 'BLO_REJECTED' : 'ERO_REJECTED';
    app.is_verified = false;
    if (admin) {
      logSecurityEvent(store, admin.id, admin.role, `${stage} rejected Form 6 Ref: ${app.ref_no}`);
    }
    return { ok: true, message: 'আবেদনটি বাতিল করা হয়েছে।' };
  }

  return { ok: false, message: 'অবৈধ অ্যাকশন।' };
}

export function movePositionPriority(
  store: VotingStore,
  positionId: number,
  direction: 'up' | 'down'
): { error: boolean; message?: string } {
  const ordered: Position[] = [...store.positions].sort((a, b) => a.priority - b.priority);
  const idx = ordered.findIndex((p) => p.id === positionId);
  if (idx === -1) {
    return { error: true, message: 'Position not found' };
  }

  const targetIdx = direction === 'up' ? idx - 1 : idx + 1;
  if (targetIdx < 0 || targetIdx >= ordered.length) {
    return { error: true, message: 'Cannot move position further' };
  }

  const currentPriority = ordered[idx].priority;
  ordered[idx].priority = ordered[targetIdx].priority;
  ordered[targetIdx].priority = currentPriority;

  return { error: false };
}

export function unlockBallotVault(
  store: VotingStore,
  electionId: number,
  providedKey: string,
  admin: Pick<AdminUser, 'id' | 'role'>,
  expectedKey: string = DEFAULT_VAULT_UNLOCK_KEY
): { ok: boolean; message: string } {
  const election = store.elections.find((e) => e.id === electionId);
  if (!election) {
    return { ok: false, message: 'নির্বাচনটি খুঁজে পাওয়া যায়নি।' };
  }

  if (providedKey.trim() !== expectedKey) {
    logSecurityEvent(
      store,
      admin.id,
      admin.role,
      `FAILED Key Attempt on Vault for Election ID: ${electionId}`
    );
    return { ok: false, message: 'ভুল ক্রিপ্টোগ্রাফিক মাস্টার কী প্রদান করা হয়েছে!' };
  }

  election.is_encrypted = false;
  election.status = 'completed';
  logSecurityEvent(
    store,
    admin.id,
    admin.role,
    `DECRYPTED Ballot Vault for Election ID: ${electionId}`
  );
  return {
    ok: true,
    message:
      'Cryptographic Vault Unlocked! Results are now decrypted and ready for official declaration.',
  };
}
