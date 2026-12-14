import test from 'node:test';
import assert from 'node:assert/strict';
import { createSeededStore } from './store';
import {
  buildBloCsv,
  buildUnifiedPendingTasks,
  calculateAgeFromDob,
  computeBloDashboardStats,
  filterBloElectors,
  groupVotersIntoHouseholds,
  sanitizeCsvCell,
  validateBloQuickForm,
} from './bloLogic';

test('calculateAgeFromDob enforces exact 18th birthday boundary', () => {
  const ref = new Date('2026-05-01T00:00:00.000Z');
  assert.equal(calculateAgeFromDob('2008-05-01', ref), 18);
  assert.equal(calculateAgeFromDob('2008-05-02', ref), 17);
  assert.equal(calculateAgeFromDob('1938-01-10', ref), 88);
  assert.equal(calculateAgeFromDob('not-a-date', ref), null);
});

test('computeBloDashboardStats calculates elector gender, Aadhaar %, forms, H2H, and booth readiness', () => {
  const store = createSeededStore();
  const stats = computeBloDashboardStats(store, new Date('2026-05-01T00:00:00.000Z'));

  assert.equal(stats.totalElectors, store.voters.length);
  assert.equal(stats.maleElectors + stats.femaleElectors + stats.thirdGenderElectors, stats.totalElectors);
  assert.ok(stats.aadhaarLinkedPercent >= 0 && stats.aadhaarLinkedPercent <= 100);
  assert.equal(stats.form6Pending, store.voterApplications.filter((a) => a.status === 'PENDING_BLO').length);
  assert.ok(stats.totalHouseholds >= 1);
  assert.ok(stats.totalBoothsCount >= 3);
});

test('groupVotersIntoHouseholds merges shared house members and reflects H2H verification state', () => {
  const store = createSeededStore();
  const households = groupVotersIntoHouseholds(store.voters, store.bloHouseholds);
  assert.ok(households.length > 0);
  const first = households[0];
  assert.ok(first.members.length >= 1);

  const updated = groupVotersIntoHouseholds(store.voters, [
    {
      house_key: first.house_key,
      house_no: first.house_no,
      street: first.street,
      constituency: first.constituency,
      verified: true,
      verified_by: 'blo_ramesh',
      verified_at: '2026-05-01T10:00:00.000Z',
    },
  ]);
  const reloaded = updated.find((h) => h.house_key === first.house_key);
  assert.equal(reloaded?.verified, true);
  assert.equal(reloaded?.verified_by, 'blo_ramesh');
});

test('filterBloElectors supports name/EPIC search, gender, Aadhaar, and ASD roll filters', () => {
  const store = createSeededStore();
  store.voters[0].roll_status = 'SHIFTED';

  const byEpic = filterBloElectors(store.voters, { q: '482910' });
  assert.equal(byEpic.length, 1);
  assert.equal(byEpic[0].firstname, 'Arnab');

  const females = filterBloElectors(store.voters, { gender: 'Female' });
  assert.ok(females.length > 0);
  assert.ok(females.every((v) => v.gender === 'Female'));

  const unlinked = filterBloElectors(store.voters, { aadhaar: 'unlinked' });
  assert.ok(unlinked.every((v) => !v.aadhaar_last4 && !v.aadhaar_number));

  const asdOnly = filterBloElectors(store.voters, { rollStatus: 'ASD' });
  assert.equal(asdOnly.length, 1);
  assert.equal(asdOnly[0].roll_status, 'SHIFTED');
});

test('validateBloQuickForm enforces 18+ age on Form 6/6A and 12-digit Aadhaar on Form 6/6B', () => {
  const ref = new Date('2026-05-01T00:00:00.000Z');
  const underage = validateBloQuickForm(
    {
      form_type: 'FORM_6',
      firstname: 'Riya',
      lastname: 'Das',
      dob: '2010-08-15',
      mobile: '9830123456',
      aadhaar: '123456789012',
      relative_name: 'Subir Das',
      house_no: '12',
      street: 'College St',
      pincode: '700073',
    },
    'en',
    ref
  );
  assert.equal(underage.ok, false);

  const validForm6 = validateBloQuickForm(
    {
      form_type: 'FORM_6',
      firstname: 'Riya',
      lastname: 'Das',
      dob: '2004-08-15',
      mobile: '9830123456',
      aadhaar: '1234-5678-9012',
      relative_name: 'Subir Das',
      house_no: '12',
      street: 'College St',
      pincode: '700073',
    },
    'en',
    ref
  );
  assert.equal(validForm6.ok, true);

  const badForm6B = validateBloQuickForm(
    {
      form_type: 'FORM_6B',
      epic_no: 'WB/16/166/482910',
      aadhaar: '12345',
    },
    'en',
    ref
  );
  assert.equal(badForm6B.ok, false);
});

test('CSV sanitizer neutralizes spreadsheet formula injection and unified task queue sorts pending first', () => {
  assert.equal(sanitizeCsvCell('=CMD|"/c calc"!A0'), `"'=CMD|""/c calc""!A0"`);
  assert.equal(sanitizeCsvCell('+SUM(A1:A5)'), `'+SUM(A1:A5)`);
  const csv = buildBloCsv(['EPIC', 'Name'], [['WB/16/166/482910', 'Arnab, Mukherjee']]);
  assert.match(csv, /^EPIC,Name\nWB\/16\/166\/482910,"Arnab, Mukherjee"\n$/);

  const store = createSeededStore();
  const tasks = buildUnifiedPendingTasks(store.voterApplications, store.voterServiceRequests, store.voters);
  assert.ok(tasks.length >= store.voterApplications.length);
  const firstPendingIdx = tasks.findIndex(
    (t) => t.status === 'PENDING_BLO' || t.status === 'SUBMITTED' || t.status === 'IN_REVIEW'
  );
  assert.equal(firstPendingIdx, 0);
});
