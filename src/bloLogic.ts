import { createTranslator, normalizeAadhaarDigits, type AppLang } from './i18n';
import type {
  BloBoothFacility,
  BloHouseholdSurvey,
  RollStatus,
  Voter,
  VoterApplication,
  VoterServiceRequest,
  VotingStore,
} from './types';

export interface BloDashboardStats {
  totalElectors: number;
  maleElectors: number;
  femaleElectors: number;
  thirdGenderElectors: number;
  aadhaarLinkedCount: number;
  aadhaarLinkedPercent: number;
  seniorCitizensCount: number;
  pwdCount: number;
  activeElectors: number;
  asdElectors: number;
  pendingBlo: number;
  forwardedToEro: number;
  enrolledCount: number;
  rejectedCount: number;
  totalForm6: number;
  form6Pending: number;
  form6APending: number;
  form6BPending: number;
  form7Pending: number;
  form8Pending: number;
  callbacksPending: number;
  grievancesPending: number;
  totalPendingServiceTasks: number;
  totalHouseholds: number;
  verifiedHouseholds: number;
  h2hProgressPercent: number;
  boothsReadyCount: number;
  totalBoothsCount: number;
}

export interface HouseholdGroup {
  house_key: string;
  house_no: string;
  street: string;
  constituency: string;
  city: string;
  pincode: string;
  members: Voter[];
  verified: boolean;
  verified_by?: string;
  verified_at?: string;
  gps?: string;
  remarks?: string;
}

export interface BloElectorFilterQuery {
  q?: string;
  gender?: string;
  constituency?: string;
  aadhaar?: string;
  rollStatus?: string;
}

export interface BloUnifiedPendingTask {
  kind: 'FORM_6' | 'SERVICE';
  id: number;
  ref_no: string;
  applicant_name: string;
  epic_or_mobile: string;
  form_label: string;
  constituency: string;
  created_at: string;
  status: string;
  target_tab: 'checklist' | 'requests';
}

export function calculateAgeFromDob(dob?: string, refDate: Date = new Date()): number | null {
  if (!dob || !dob.trim()) return null;
  const parsed = new Date(dob);
  if (Number.isNaN(parsed.getTime())) return null;
  let age = refDate.getFullYear() - parsed.getFullYear();
  const monthDiff = refDate.getMonth() - parsed.getMonth();
  if (monthDiff < 0 || (monthDiff === 0 && refDate.getDate() < parsed.getDate())) {
    age--;
  }
  return age >= 0 ? age : null;
}

export function normalizeHouseKey(constituency?: string, houseNo?: string, street?: string): string {
  const c = (constituency || 'General').trim().toLowerCase();
  const h = (houseNo || 'Unassigned').trim().toLowerCase();
  const s = (street || '').trim().toLowerCase();
  return `${c}|${h}|${s}`;
}

export function createDefaultBloFacilities(): BloBoothFacility[] {
  const nowIso = new Date().toISOString();
  return [
    {
      id: 1,
      part_no: 'Part-118',
      constituency: 'Kolkata North (AC-166)',
      polling_station: 'Shyambazar AV School, Room No. 2',
      ramp: true,
      drinking_water: true,
      separate_toilets: true,
      electricity: true,
      furniture: true,
      signage: true,
      wheelchair: true,
      mobile_network: true,
      latitude: '22.6018',
      longitude: '88.3736',
      police_station_name: 'Shyampukur Police Station',
      police_distance_km: '0.6',
      hospital_name: 'R. G. Kar Medical College Hospital',
      hospital_distance_km: '1.2',
      remarks: 'All Assured Minimum Facilities (AMF) verified during pre-poll inspection.',
      updated_at: nowIso,
      updated_by: 'blo_ramesh',
    },
    {
      id: 2,
      part_no: 'Part-124',
      constituency: 'Kolkata North (AC-166)',
      polling_station: 'Hindu School, College Street, Booth 4',
      ramp: true,
      drinking_water: true,
      separate_toilets: true,
      electricity: true,
      furniture: true,
      signage: false,
      wheelchair: false,
      mobile_network: true,
      latitude: '22.5754',
      longitude: '88.3639',
      police_station_name: 'Amherst Street Police Station',
      police_distance_km: '0.8',
      hospital_name: 'Calcutta Medical College Hospital',
      hospital_distance_km: '0.5',
      remarks: 'Directional signage & PwD wheelchair requisitioned from AERO office.',
      updated_at: nowIso,
      updated_by: 'blo_ramesh',
    },
    {
      id: 3,
      part_no: 'Part-072',
      constituency: 'Howrah Central (AC-171)',
      polling_station: 'Shibpur Dinobundhoo Institution, Room 1',
      ramp: true,
      drinking_water: true,
      separate_toilets: false,
      electricity: true,
      furniture: true,
      signage: true,
      wheelchair: true,
      mobile_network: true,
      latitude: '22.5671',
      longitude: '88.3212',
      police_station_name: 'Shibpur Police Station',
      police_distance_km: '0.9',
      hospital_name: 'Howrah District Hospital',
      hospital_distance_km: '1.8',
      remarks: 'Temporary separate female toilet unit requested before polling day.',
      updated_at: nowIso,
      updated_by: 'blo_ramesh',
    },
  ];
}

export function groupVotersIntoHouseholds(
  voters: Voter[],
  surveys: BloHouseholdSurvey[] = []
): HouseholdGroup[] {
  const surveyByKey = new Map<string, BloHouseholdSurvey>();
  for (const s of surveys) {
    surveyByKey.set(s.house_key, s);
  }

  const groupMap = new Map<string, HouseholdGroup>();
  for (const voter of voters) {
    const houseNo = (voter.house_no || 'Unassigned').trim();
    const street = (voter.street || 'Main Locality').trim();
    const constituency = voter.constituency || 'General';
    const key = normalizeHouseKey(constituency, houseNo, street);

    let group = groupMap.get(key);
    if (!group) {
      const survey = surveyByKey.get(key);
      group = {
        house_key: key,
        house_no: houseNo,
        street,
        constituency,
        city: voter.city || voter.district || 'Kolkata',
        pincode: voter.pincode || '',
        members: [],
        verified: Boolean(survey?.verified),
        verified_by: survey?.verified_by,
        verified_at: survey?.verified_at,
        gps: survey?.gps,
        remarks: survey?.remarks,
      };
      groupMap.set(key, group);
    }
    group.members.push(voter);
  }

  return Array.from(groupMap.values()).sort((a, b) => {
    if (a.verified !== b.verified) return a.verified ? 1 : -1;
    return a.house_no.localeCompare(b.house_no, undefined, { numeric: true });
  });
}

export function isPendingServiceStatus(status: VoterServiceRequest['status']): boolean {
  return status === 'SUBMITTED' || status === 'IN_REVIEW';
}

export function computeBloDashboardStats(
  store: VotingStore,
  refDate: Date = new Date()
): BloDashboardStats {
  const voters = store.voters || [];
  const apps = store.voterApplications || [];
  const requests = store.voterServiceRequests || [];
  const households = groupVotersIntoHouseholds(voters, store.bloHouseholds || []);
  const facilities = store.bloFacilities || [];

  let maleElectors = 0;
  let femaleElectors = 0;
  let thirdGenderElectors = 0;
  let aadhaarLinkedCount = 0;
  let seniorCitizensCount = 0;
  let pwdCount = 0;
  let asdElectors = 0;

  for (const v of voters) {
    const g = (v.gender || '').toLowerCase();
    if (g === 'male') maleElectors++;
    else if (g === 'female') femaleElectors++;
    else if (g === 'other' || g === 'third gender') thirdGenderElectors++;

    if (v.aadhaar_last4 || v.aadhaar_number) aadhaarLinkedCount++;

    const age = calculateAgeFromDob(v.dob, refDate);
    if (age !== null && age >= 85) seniorCitizensCount++;

    if (v.is_pwd) pwdCount++;

    const rs: RollStatus = v.roll_status || 'ACTIVE';
    if (rs !== 'ACTIVE') asdElectors++;
  }

  const totalElectors = voters.length;
  const aadhaarLinkedPercent =
    totalElectors > 0 ? Math.round((aadhaarLinkedCount / totalElectors) * 100) : 0;

  const pendingBlo = apps.filter((a) => a.status === 'PENDING_BLO').length;
  const forwardedToEro = apps.filter((a) => a.status === 'BLO_APPROVED').length;
  const enrolledCount = apps.filter((a) => a.status === 'ERO_APPROVED').length;
  const rejectedCount = apps.filter(
    (a) => a.status === 'BLO_REJECTED' || a.status === 'ERO_REJECTED'
  ).length;

  const form6APending = requests.filter(
    (r) => r.request_type === 'FORM_6A_NRI' && isPendingServiceStatus(r.status)
  ).length;
  const form6BPending = requests.filter(
    (r) => r.request_type === 'FORM_6B_AADHAAR_BIOMETRIC' && isPendingServiceStatus(r.status)
  ).length;
  const form7Pending = requests.filter(
    (r) => r.request_type === 'FORM_7_DELETION' && isPendingServiceStatus(r.status)
  ).length;
  const form8Pending = requests.filter(
    (r) =>
      (r.request_type === 'FORM_8_PROFILE' || r.request_type === 'FORM_8_DOCUMENTS') &&
      isPendingServiceStatus(r.status)
  ).length;
  const callbacksPending = requests.filter(
    (r) => r.request_type === 'BLO_CALL_REQUEST' && isPendingServiceStatus(r.status)
  ).length;
  const grievancesPending = requests.filter(
    (r) => r.request_type === 'NGRS_COMPLAINT' && isPendingServiceStatus(r.status)
  ).length;

  const verifiedHouseholds = households.filter((h) => h.verified).length;
  const h2hProgressPercent =
    households.length > 0 ? Math.round((verifiedHouseholds / households.length) * 100) : 0;

  const boothsReadyCount = facilities.filter(
    (f) => f.ramp && f.drinking_water && f.separate_toilets && f.electricity && f.furniture
  ).length;

  return {
    totalElectors,
    maleElectors,
    femaleElectors,
    thirdGenderElectors,
    aadhaarLinkedCount,
    aadhaarLinkedPercent,
    seniorCitizensCount,
    pwdCount,
    activeElectors: totalElectors - asdElectors,
    asdElectors,
    pendingBlo,
    forwardedToEro,
    enrolledCount,
    rejectedCount,
    totalForm6: apps.length,
    form6Pending: pendingBlo,
    form6APending,
    form6BPending,
    form7Pending,
    form8Pending,
    callbacksPending,
    grievancesPending,
    totalPendingServiceTasks:
      form6APending + form6BPending + form7Pending + form8Pending + callbacksPending + grievancesPending,
    totalHouseholds: households.length,
    verifiedHouseholds,
    h2hProgressPercent,
    boothsReadyCount,
    totalBoothsCount: facilities.length,
  };
}

export function filterBloElectors(voters: Voter[], query: BloElectorFilterQuery): Voter[] {
  const q = (query.q || '').trim().toLowerCase();
  const gender = (query.gender || '').trim().toLowerCase();
  const constituency = (query.constituency || '').trim();
  const aadhaar = (query.aadhaar || '').trim().toLowerCase();
  const rollStatus = (query.rollStatus || '').trim().toUpperCase();

  return voters.filter((v) => {
    if (q) {
      const fullName = `${v.firstname} ${v.lastname}`.toLowerCase();
      const hay = `${fullName} ${v.voters_id} ${v.phone} ${v.house_no || ''} ${v.street || ''} ${v.relative_name || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    if (gender && gender !== 'all') {
      if ((v.gender || '').toLowerCase() !== gender) return false;
    }
    if (constituency && constituency !== 'all') {
      if (v.constituency !== constituency) return false;
    }
    if (aadhaar === 'linked' && !(v.aadhaar_last4 || v.aadhaar_number)) return false;
    if (aadhaar === 'unlinked' && (v.aadhaar_last4 || v.aadhaar_number)) return false;

    const currentStatus: RollStatus = v.roll_status || 'ACTIVE';
    if (rollStatus && rollStatus !== 'ALL') {
      if (rollStatus === 'ASD') {
        if (currentStatus === 'ACTIVE') return false;
      } else if (currentStatus !== rollStatus) {
        return false;
      }
    }
    return true;
  });
}

export function getServiceRequestFormLabel(type: VoterServiceRequest['request_type']): string {
  switch (type) {
    case 'FORM_6A_NRI':
      return 'Form 6A (NRI)';
    case 'FORM_6B_AADHAAR_BIOMETRIC':
      return 'Form 6B (Aadhaar)';
    case 'FORM_7_DELETION':
      return 'Form 7 (Deletion)';
    case 'FORM_8_PROFILE':
    case 'FORM_8_DOCUMENTS':
      return 'Form 8 (Correction)';
    case 'BLO_CALL_REQUEST':
      return 'Book a Call';
    case 'NGRS_COMPLAINT':
      return 'NGRS Grievance';
    default:
      return type;
  }
}

export function buildUnifiedPendingTasks(
  apps: VoterApplication[],
  requests: VoterServiceRequest[],
  voters: Voter[]
): BloUnifiedPendingTask[] {
  const voterById = new Map<number, Voter>();
  for (const v of voters) voterById.set(v.id, v);

  const tasks: BloUnifiedPendingTask[] = [];
  for (const app of apps) {
    tasks.push({
      kind: 'FORM_6',
      id: app.id,
      ref_no: app.ref_no,
      applicant_name: `${app.firstname} ${app.lastname}`.trim(),
      epic_or_mobile: app.epic_no || app.mobile,
      form_label: 'Form 6 (New Voter)',
      constituency: app.constituency,
      created_at: app.created_at,
      status: app.status,
      target_tab: 'checklist',
    });
  }

  for (const sr of requests) {
    const voter = voterById.get(sr.voter_id);
    const isCitizenRequest =
      sr.request_type === 'BLO_CALL_REQUEST' || sr.request_type === 'NGRS_COMPLAINT';
    tasks.push({
      kind: 'SERVICE',
      id: sr.id,
      ref_no: sr.ref_no,
      applicant_name: voter ? `${voter.firstname} ${voter.lastname}` : sr.voters_id,
      epic_or_mobile: sr.voters_id,
      form_label: getServiceRequestFormLabel(sr.request_type),
      constituency: voter?.constituency || 'Assigned AC',
      created_at: sr.created_at,
      status: sr.status,
      target_tab: isCitizenRequest ? 'requests' : 'checklist',
    });
  }

  return tasks.sort((a, b) => {
    const aPending =
      a.status === 'PENDING_BLO' || a.status === 'SUBMITTED' || a.status === 'IN_REVIEW';
    const bPending =
      b.status === 'PENDING_BLO' || b.status === 'SUBMITTED' || b.status === 'IN_REVIEW';
    if (aPending !== bPending) return aPending ? -1 : 1;
    return Date.parse(b.created_at) - Date.parse(a.created_at);
  });
}

export function sanitizeCsvCell(value: unknown): string {
  let str = value === null || value === undefined ? '' : String(value);
  str = str.replace(/\r?\n/g, ' ').trim();
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildBloCsv(headers: string[], rows: unknown[][]): string {
  const lines = [
    headers.map(sanitizeCsvCell).join(','),
    ...rows.map((r) => r.map(sanitizeCsvCell).join(',')),
  ];
  return `${lines.join('\n')}\n`;
}

export type BloQuickFormType = 'FORM_6' | 'FORM_6A' | 'FORM_6B' | 'FORM_7' | 'FORM_8';

export interface BloQuickFormInput {
  form_type: BloQuickFormType;
  firstname?: string;
  lastname?: string;
  firstname_bn?: string;
  lastname_bn?: string;
  dob?: string;
  gender?: string;
  mobile?: string;
  email?: string;
  aadhaar?: string;
  relative_type?: string;
  relative_name?: string;
  constituency?: string;
  house_no?: string;
  street?: string;
  city?: string;
  post_office?: string;
  pincode?: string;
  epic_no?: string;
  passport_no?: string;
  reason_or_detail?: string;
}

export function validateBloQuickForm(
  input: BloQuickFormInput,
  lang: AppLang = 'bn',
  refDate: Date = new Date()
): { ok: true } | { ok: false; message: string } {
  const t = createTranslator(lang);

  if (input.form_type === 'FORM_6') {
    if (!input.firstname?.trim() || !input.lastname?.trim()) {
      return {
        ok: false,
        message: t('আবেদনকারীর প্রথম ও শেষ নাম লিখুন।', 'Please enter applicant first and last name.'),
      };
    }
    const age = calculateAgeFromDob(input.dob, refDate);
    if (age === null) {
      return {
        ok: false,
        message: t('বৈধ জন্ম তারিখ প্রদান করুন।', 'Please enter a valid Date of Birth.'),
      };
    }
    if (age < 18) {
      return {
        ok: false,
        message: t(
          'ভারতের নির্বাচনী বিধি অনুযায়ী Form 6 আবেদনের জন্য বয়স অন্তত ১৮ বছর হতে হবে।',
          'Under ECI rules, the citizen must be at least 18 years old for Form 6 registration.'
        ),
      };
    }
    const mob = (input.mobile || '').replace(/\D/g, '');
    if (mob.length < 10) {
      return {
        ok: false,
        message: t('বৈধ ১০-অঙ্কের মোবাইল নম্বর দিন।', 'Please provide a valid 10-digit mobile number.'),
      };
    }
    const aadhaar = normalizeAadhaarDigits(input.aadhaar || '');
    if (aadhaar.length !== 12) {
      return {
        ok: false,
        message: t('১২-অঙ্কের বৈধ আধার নম্বর দিন।', 'Please provide a valid 12-digit Aadhaar number.'),
      };
    }
    if (!input.relative_name?.trim() || !input.house_no?.trim() || !input.street?.trim()) {
      return {
        ok: false,
        message: t(
          'অভিভাবকের নাম, বাড়ি নম্বর ও রাস্তা/পাড়ার নাম পূরণ করুন।',
          'Please fill relative name, house number, and street/locality.'
        ),
      };
    }
    if (!/^\d{6}$/.test((input.pincode || '').trim())) {
      return {
        ok: false,
        message: t('বৈধ ৬-অঙ্কের পিন কোড দিন।', 'Please enter a valid 6-digit PIN code.'),
      };
    }
    return { ok: true };
  }

  if (input.form_type === 'FORM_6A') {
    if (!input.firstname?.trim() || !input.passport_no?.trim() || !input.constituency?.trim()) {
      return {
        ok: false,
        message: t(
          'Form 6A (প্রবাসী ভোটার)-এর জন্য নাম, পাসপোর্ট নম্বর এবং বিধানসভা কেন্দ্র আবশ্যক।',
          'Name, Indian Passport number, and constituency are required for Form 6A (Overseas Elector).'
        ),
      };
    }
    const age = calculateAgeFromDob(input.dob, refDate);
    if (age === null || age < 18) {
      return {
        ok: false,
        message: t(
          'প্রবাসী ভোটারের বয়স অন্তত ১৮ বছর হতে হবে।',
          'Overseas elector must be at least 18 years old.'
        ),
      };
    }
    return { ok: true };
  }

  if (input.form_type === 'FORM_6B') {
    if (!input.epic_no?.trim()) {
      return {
        ok: false,
        message: t('Form 6B-এর জন্য ভোটারের EPIC নম্বর আবশ্যক।', 'Voter EPIC number is required for Form 6B.'),
      };
    }
    const aadhaar = normalizeAadhaarDigits(input.aadhaar || '');
    if (aadhaar.length !== 12) {
      return {
        ok: false,
        message: t('১২-অঙ্কের বৈধ আধার নম্বর লিখুন।', 'Please enter a valid 12-digit Aadhaar number.'),
      };
    }
    return { ok: true };
  }

  if (input.form_type === 'FORM_7' || input.form_type === 'FORM_8') {
    if (!input.epic_no?.trim() || !input.reason_or_detail?.trim()) {
      return {
        ok: false,
        message: t(
          'EPIC নম্বর এবং কারণ/সংশোধনের বিবরণ পূরণ করা আবশ্যক।',
          'EPIC number and deletion reason / correction details are required.'
        ),
      };
    }
    return { ok: true };
  }

  return { ok: false, message: t('অবৈধ ফর্মের ধরন।', 'Invalid form type.') };
}
