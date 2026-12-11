import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createSeededStore } from './store';
import {
  advanceKycApplication,
  castEncryptedVote,
  getActiveLiveElection,
  getCandidatesForConstituency,
  getVotingScheduleState,
  isElectionWithinWindow,
  movePositionPriority,
  tallyEncryptedVotes,
  unlockBallotVault,
} from './electionLogic';
import {
  loadStoreFromDatabase,
  openDatabase,
  persistStoreToDatabase,
} from './database';
import { decryptBallotPayload, encryptBallotPayload } from './crypto';
import {
  SESSION_COOKIE_NAME,
  isAllowedMutationOrigin,
  isBrowserHttpsRequest,
  upgradeSessionSetCookie,
} from './sessionHelpers';
import {
  createTranslator,
  maskAadhaarNumber,
  normalizeAadhaarDigits,
  normalizeLang,
  sanitizeLangRedirect,
  validateForm6Submission,
} from './i18n';
import {
  dispatchLiveEventNotification,
  dispatchLiveOtp,
  isValidEmailAddress,
  maskEmailAddress,
  maskPhoneNumber,
  normalizeMobileNumber,
} from './notifications';

test('AES-256-CBC ballot encryption round-trip and SHA-256 tamper detection', () => {
  const payload = {
    election_id: 1,
    candidate_id: 2,
    constituency: 'Kolkata North (AC-166)',
    cast_at: '2026-05-01T10:00:00.000Z',
    nonce: 'abc12345',
  };
  const { encryptedPayload, blockHash } = encryptBallotPayload(payload);

  const validResult = decryptBallotPayload(encryptedPayload, payload.constituency, blockHash);
  assert.equal(validResult.valid, true);
  if (validResult.valid) {
    assert.equal(validResult.data.candidate_id, 2);
    assert.equal(validResult.data.election_id, 1);
  }

  const tamperedResult = decryptBallotPayload(
    encryptedPayload,
    payload.constituency,
    'deadbeef00000000'
  );
  assert.equal(tamperedResult.valid, false);
  if (!tamperedResult.valid) {
    assert.equal(tamperedResult.reason, 'tampered');
  }
});

test('voter can cast encrypted vote once, double voting is blocked, and tally decrypts votes accurately', () => {
  const store = createSeededStore();
  const initialBallots = store.encryptedBallots.length;

  const first = castEncryptedVote(store, {
    voterId: 1,
    candidateId: 2,
    constituency: 'Kolkata North (AC-166)',
  });
  assert.equal(first.status, 'success');
  assert.ok(first.block_hash && first.block_hash.length === 64);
  assert.equal(store.encryptedBallots.length, initialBallots + 1);

  const second = castEncryptedVote(store, {
    voterId: 1,
    candidateId: 1,
    constituency: 'Kolkata North (AC-166)',
  });
  assert.equal(second.status, 'error');

  // Tamper one ballot hash and verify tally detects it without counting it
  const tamperedBallot = store.encryptedBallots.find(
    (b) => b.constituency === 'Kolkata North (AC-166)'
  );
  assert.ok(tamperedBallot);
  const originalHash = tamperedBallot.block_hash;
  tamperedBallot.block_hash = '0'.repeat(64);

  const tally = tallyEncryptedVotes(store, 1, 'Kolkata North (AC-166)');
  assert.equal(tally.invalidTamperedVotes, 1);
  assert.equal(tally.totalValidVotes, 2);

  // Restore hash and verify winner calculation
  tamperedBallot.block_hash = originalHash;
  const cleanTally = tallyEncryptedVotes(store, 1, 'Kolkata North (AC-166)');
  assert.equal(cleanTally.invalidTamperedVotes, 0);
  assert.equal(cleanTally.totalValidVotes, 3);
  const winner = cleanTally.rows.find((r) => r.isWinner);
  assert.equal(winner?.candidate_id, 2);
  assert.equal(winner?.votes, 2);
});

test('kill switch pause prevents casting votes', () => {
  const store = createSeededStore();
  store.elections[0].status = 'paused';
  const res = castEncryptedVote(store, {
    voterId: 1,
    candidateId: 1,
    constituency: 'Kolkata North (AC-166)',
  });
  assert.equal(res.status, 'error');
});

test('BLO and ERO two-stage KYC workflow generates EPIC and registers voter', () => {
  const store = createSeededStore();
  const pendingApp = store.voterApplications.find((a) => a.status === 'PENDING_BLO');
  assert.ok(pendingApp);

  const bloRes = advanceKycApplication(store, pendingApp.id, 'BLO', 'approve', {
    id: 1,
    role: 'super_admin',
  });
  assert.equal(bloRes.ok, true);
  assert.equal(pendingApp.status, 'BLO_APPROVED');

  const votersBefore = store.voters.length;
  const eroRes = advanceKycApplication(store, pendingApp.id, 'ERO', 'approve', {
    id: 1,
    role: 'super_admin',
  });
  assert.equal(eroRes.ok, true);
  assert.equal(pendingApp.status, 'ERO_APPROVED');
  assert.ok(eroRes.generatedEpic?.startsWith('WB/'));
  assert.equal(store.voters.length, votersBefore + 1);
});

test('ballot position priority moves up and down cleanly and vault unlock validates master key', () => {
  const store = createSeededStore();
  const firstBefore = [...store.positions].sort((a, b) => a.priority - b.priority)[0].id;
  const moveRes = movePositionPriority(store, 2, 'up');
  assert.equal(moveRes.error, false);
  const firstAfter = [...store.positions].sort((a, b) => a.priority - b.priority)[0].id;
  assert.notEqual(firstBefore, firstAfter);
  assert.equal(firstAfter, 2);

  const badUnlock = unlockBallotVault(store, 1, 'WRONG_KEY', { id: 1, role: 'super_admin' });
  assert.equal(badUnlock.ok, false);
  assert.equal(store.elections[0].is_encrypted, true);

  const goodUnlock = unlockBallotVault(store, 1, 'ELECTION@2026#SECURE', {
    id: 1,
    role: 'super_admin',
  });
  assert.equal(goodUnlock.ok, true);
  assert.equal(store.elections[0].is_encrypted, false);
  assert.equal(store.elections[0].status, 'completed');
});

test('constituency candidate filtering returns constituency candidates plus NOTA fallback', () => {
  const store = createSeededStore();
  const kolkataCands = getCandidatesForConstituency(store, 'Kolkata North (AC-166)');
  assert.ok(kolkataCands.length >= 4);
  assert.ok(kolkataCands.some((c) => c.id === 999));

  const emptyConstituency = getCandidatesForConstituency(store, 'Nonexistent AC');
  assert.ok(emptyConstituency.some((c) => c.id === 999));
});

test('session helpers upgrade cookies for HTTPS iframes/tabs and preserve HTTP localhost cookies', () => {
  assert.equal(
    isBrowserHttpsRequest({ 'x-forwarded-proto': 'https', host: 'example.com' }, false),
    true
  );
  assert.equal(
    isBrowserHttpsRequest({ host: 'ais-dev-abc.asia-east1.run.app' }, false),
    true
  );
  assert.equal(isBrowserHttpsRequest({ host: 'localhost:3000' }, false), false);

  const rawCookie = `${SESSION_COOKIE_NAME}=s%3Aabc; Path=/; HttpOnly; SameSite=Lax`;
  const upgraded = upgradeSessionSetCookie([rawCookie], SESSION_COOKIE_NAME, true);
  assert.ok(Array.isArray(upgraded));
  assert.match(upgraded[0], /SameSite=None/);
  assert.match(upgraded[0], /Secure/);
  assert.match(upgraded[0], /Partitioned/);
  assert.match(upgraded[0], /HttpOnly/);

  const unchanged = upgradeSessionSetCookie(rawCookie, SESSION_COOKIE_NAME, false);
  assert.equal(unchanged, rawCookie);

  assert.equal(
    isAllowedMutationOrigin({
      origin: 'https://ais-dev-abc.asia-east1.run.app',
      'x-forwarded-host': 'ais-dev-abc.asia-east1.run.app',
    }),
    true
  );
  assert.equal(
    isAllowedMutationOrigin({
      origin: 'https://evil.example.com',
      host: 'ais-dev-abc.asia-east1.run.app',
    }),
    false
  );
});

test('seeded BLO account exists with blo role and approves Stage 1 pending applications', () => {
  const store = createSeededStore();
  const blo = store.admins.find((a) => a.role === 'blo');
  assert.ok(blo);
  assert.equal(blo.username, 'blo_ramesh');

  const pendingApp = store.voterApplications.find((a) => a.status === 'PENDING_BLO');
  assert.ok(pendingApp);
  const res = advanceKycApplication(store, pendingApp.id, 'BLO', 'approve', {
    id: blo.id,
    role: blo.role,
  });
  assert.equal(res.ok, true);
  assert.equal(pendingApp.status, 'BLO_APPROVED');
});

test('i18n helpers normalize language, translate cleanly, and block open redirects', () => {
  assert.equal(normalizeLang('en'), 'en');
  assert.equal(normalizeLang('EN'), 'en');
  assert.equal(normalizeLang('bn'), 'bn');
  assert.equal(normalizeLang('fr'), 'bn');
  assert.equal(normalizeLang(undefined), 'bn');

  const tBn = createTranslator('bn');
  const tEn = createTranslator('en');
  assert.equal(tBn('বাংলা', 'English'), 'বাংলা');
  assert.equal(tEn('বাংলা', 'English'), 'English');

  assert.equal(sanitizeLangRedirect('/voter/register/new?step=2'), '/voter/register/new?step=2');
  assert.equal(sanitizeLangRedirect('//evil.example.com/phish'), '/');
  assert.equal(sanitizeLangRedirect('https://evil.example.com'), '/');
  assert.equal(sanitizeLangRedirect('/\\evil.example.com'), '/');
  assert.equal(sanitizeLangRedirect(''), '/');
});

test('4-page Indian Form 6 validator enforces 18+ age, 10-digit mobile, 6-digit PIN, and declaration', () => {
  const validPayload = {
    firstname: 'Ananya',
    lastname: 'Chatterjee',
    mobile: '9830123456',
    nidNumber: '451289341209',
    dob: '2002-04-15',
    constituency: 'Kolkata North (AC-166)',
    relativeName: 'Subrata Chatterjee',
    houseNo: '42B',
    street: 'Shyambazar Main Road',
    city: 'Kolkata',
    postOffice: 'Shyambazar PO',
    pincode: '700004',
    declarationAccepted: true,
  };
  assert.equal(validateForm6Submission(validPayload, 'en').ok, true);

  // Underage applicant rejected
  const underage = validateForm6Submission({ ...validPayload, dob: '2012-01-01' }, 'en');
  assert.equal(underage.ok, false);

  // Invalid PIN rejected
  const badPin = validateForm6Submission({ ...validPayload, pincode: '7000' }, 'en');
  assert.equal(badPin.ok, false);

  // Missing declaration rejected
  const noDecl = validateForm6Submission({ ...validPayload, declarationAccepted: false }, 'bn');
  assert.equal(noDecl.ok, false);

  // Mandatory file uploads, birthPlace, email, tehsil, doc refs, and 12-digit Aadhaar enforced
  const fullMandatory = {
    ...validPayload,
    birthPlace: 'Kolkata',
    email: 'ananya@example.com',
    tehsil: 'Kolkata North',
    dobDocRef: 'BC-2002-119',
    addressDocRef: 'UIDAI-4512-1209',
    hasPhotoUpload: true,
    hasDobDocUpload: true,
    hasAddressDocUpload: true,
  };
  assert.equal(validateForm6Submission(fullMandatory, 'en').ok, true);
  assert.equal(validateForm6Submission({ ...fullMandatory, hasPhotoUpload: false }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, hasDobDocUpload: false }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, hasAddressDocUpload: false }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, nidNumber: '12345' }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, email: 'invalid-email' }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, birthPlace: '' }, 'en').ok, false);
  assert.equal(validateForm6Submission({ ...fullMandatory, tehsil: '' }, 'en').ok, false);
});

test('voting scheduling strictly enforces start_time <= now <= end_time and blocks closed/upcoming/expired windows', () => {
  const store = createSeededStore();
  const now = new Date('2026-06-15T10:00:00.000Z');

  // Configure election 1 to be strictly in the future -> voting must be OFF
  store.elections[0].start_time = '2026-06-15T12:00:00.000Z';
  store.elections[0].end_time = '2026-06-15T18:00:00.000Z';
  store.elections[0].status = 'scheduled';
  store.elections[1].start_time = '2026-06-20T08:00:00.000Z';
  store.elections[1].end_time = '2026-06-20T18:00:00.000Z';
  store.elections[1].status = 'scheduled';

  const beforeState = getVotingScheduleState(store, now);
  assert.equal(beforeState.isOpen, false);
  assert.equal(beforeState.reason, 'upcoming');
  assert.equal(beforeState.nextScheduledElection?.id, 1);
  assert.equal(getActiveLiveElection(store, now), null);

  // Move current time inside scheduled window -> voting automatically turns ON
  const during = new Date('2026-06-15T14:00:00.000Z');
  assert.equal(isElectionWithinWindow(store.elections[0], during), true);
  const duringState = getVotingScheduleState(store, during);
  assert.equal(duringState.isOpen, true);
  assert.equal(duringState.activeElection?.id, 1);

  // Pause inside window -> voting immediately turns OFF
  store.elections[0].status = 'paused';
  const pausedState = getVotingScheduleState(store, during);
  assert.equal(pausedState.isOpen, false);

  // After end_time -> voting strictly OFF
  store.elections[0].status = 'live';
  const afterEnd = new Date('2026-06-15T19:00:00.000Z');
  assert.equal(isElectionWithinWindow(store.elections[0], afterEnd), false);
});

test('SQLite database persists all mutations (admin approvals, Form 6, biometric lock, service requests) across reopen', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eci-sqlite-test-'));
  const dbPath = path.join(tmpDir, 'test.sqlite');

  try {
    const db1 = openDatabase(dbPath);
    const store1 = loadStoreFromDatabase(db1);
    const pendingApp = store1.voterApplications.find((a) => a.status === 'PENDING_BLO');
    assert.ok(pendingApp);

    // Advance BLO -> ERO and add a Form 6B service request
    advanceKycApplication(store1, pendingApp.id, 'BLO', 'approve', { id: 4, role: 'blo' });
    const ero = advanceKycApplication(store1, pendingApp.id, 'ERO', 'approve', { id: 1, role: 'super_admin' });
    assert.equal(ero.ok, true);
    store1.voterServiceRequests.unshift(
      {
        id: 99,
        ref_no: 'ECI-6B-2026-TEST',
        voter_id: 1,
        voters_id: 'WB/16/166/482910',
        request_type: 'FORM_6B_AADHAAR_BIOMETRIC',
        summary: 'Biometric lock verified in SQLite test',
        status: 'VERIFIED',
        created_at: new Date().toISOString(),
      },
      {
        id: 100,
        ref_no: 'ECI-F7-2026-TEST',
        voter_id: 1,
        voters_id: 'WB/16/166/482910',
        request_type: 'FORM_7_DELETION',
        summary: 'Form 7 test request',
        status: 'SUBMITTED',
        created_at: new Date().toISOString(),
      },
      {
        id: 101,
        ref_no: 'ECI-BLO-2026-TEST',
        voter_id: 1,
        voters_id: 'WB/16/166/482910',
        request_type: 'BLO_CALL_REQUEST',
        summary: 'BLO Callback test request',
        status: 'SUBMITTED',
        created_at: new Date().toISOString(),
      },
      {
        id: 102,
        ref_no: 'ECI-NGRS-2026-TEST',
        voter_id: 1,
        voters_id: 'WB/16/166/482910',
        request_type: 'NGRS_COMPLAINT',
        summary: 'NGRS Grievance test request',
        status: 'IN_REVIEW',
        created_at: new Date().toISOString(),
      }
    );
    persistStoreToDatabase(db1, store1);
    db1.close();

    // Reopen from disk and confirm persistence
    const db2 = openDatabase(dbPath);
    const store2 = loadStoreFromDatabase(db2);
    const reloadedApp = store2.voterApplications.find((a) => a.id === pendingApp.id);
    assert.equal(reloadedApp?.status, 'ERO_APPROVED');
    assert.equal(reloadedApp?.epic_no, ero.generatedEpic);
    const enrolledVoter = store2.voters.find((v) => v.voters_id === ero.generatedEpic);
    assert.ok(enrolledVoter);
    assert.equal(enrolledVoter?.biometric_lock_enabled, true);
    assert.ok(store2.voterServiceRequests.some((sr) => sr.ref_no === 'ECI-6B-2026-TEST'));
    assert.ok(store2.voterServiceRequests.some((sr) => sr.ref_no === 'ECI-F7-2026-TEST'));
    assert.ok(store2.voterServiceRequests.some((sr) => sr.ref_no === 'ECI-BLO-2026-TEST'));
    assert.ok(store2.voterServiceRequests.some((sr) => sr.ref_no === 'ECI-NGRS-2026-TEST'));
    db2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Aadhaar normalization and masking protect full Aadhaar digits', () => {
  assert.equal(normalizeAadhaarDigits('9901-4422-4829'), '990144224829');
  assert.equal(maskAadhaarNumber('9901-4422-4829'), 'XXXX-XXXX-4829');
  assert.equal(maskAadhaarNumber(undefined), 'XXXX-XXXX-0000');
});

test('SMS & Email notification helpers normalize Indian mobiles, mask recipients, redact OTPs, and persist to SQLite', async () => {
  const norm10 = normalizeMobileNumber('98301 23456');
  assert.equal(norm10.valid, true);
  assert.equal(norm10.e164, '+919830123456');
  assert.equal(norm10.national10, '9830123456');

  const normWithCode = normalizeMobileNumber('+91-9830123456');
  assert.equal(normWithCode.valid, true);
  assert.equal(normWithCode.e164, '+919830123456');

  assert.equal(normalizeMobileNumber('12345').valid, false);
  assert.equal(maskPhoneNumber('9830123456'), '+91 ••••••3456');
  assert.equal(maskEmailAddress('ananya.voter@example.com'), 'an***@example.com');
  assert.equal(isValidEmailAddress('ananya.voter@example.com'), true);
  assert.equal(isValidEmailAddress('bad-email'), false);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eci-notif-test-'));
  const dbPath = path.join(tmpDir, 'notif.sqlite');
  try {
    const db1 = openDatabase(dbPath);
    const store1 = loadStoreFromDatabase(db1);

    const otpCode = '739184';
    const otpDispatch = await dispatchLiveOtp(store1, {
      voterId: 1,
      votersId: 'WB/16/166/482910',
      mobile: '9830123456',
      email: 'voter@example.com',
      otpCode,
      purpose: 'OTP_PORTAL_LOGIN',
      voterName: 'Arjun Sen',
      lang: 'en',
    });

    assert.equal(otpDispatch.sms.recipientMasked, '+91 ••••••3456');
    assert.equal(otpDispatch.email.recipientMasked, 'vo***@example.com');
    assert.equal(store1.notificationLogs.length, 2);

    // Ensure raw OTP digits are NEVER persisted in notification_logs
    for (const entry of store1.notificationLogs) {
      assert.equal(entry.message.includes(otpCode), false);
      assert.equal(entry.message.includes('******'), true);
    }

    await dispatchLiveEventNotification(store1, {
      voterId: 1,
      votersId: 'WB/16/166/482910',
      mobile: '9830123456',
      email: 'voter@example.com',
      eventType: 'FORM_8_PROFILE',
      subjectEn: 'Form 8 Profile Updated',
      subjectBn: 'ফর্ম ৮ আপডেট',
      messageEn: 'Your voter profile has been updated successfully.',
      messageBn: 'আপনার ভোটার প্রোফাইল আপডেট হয়েছে।',
      refNo: 'ECI-F8-2026-9999',
      lang: 'en',
    });
    assert.equal(store1.notificationLogs.length, 4);

    persistStoreToDatabase(db1, store1);
    db1.close();

    const db2 = openDatabase(dbPath);
    const store2 = loadStoreFromDatabase(db2);
    assert.equal(store2.notificationLogs.length, 4);
    assert.ok(store2.notificationLogs.some((n) => n.channel === 'SMS' && n.event_type === 'FORM_8_PROFILE'));
    assert.ok(store2.notificationLogs.some((n) => n.channel === 'EMAIL' && n.event_type === 'OTP_PORTAL_LOGIN'));
    db2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});



