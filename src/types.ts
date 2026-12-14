export type AdminRole = 'super_admin' | 'election_officer' | 'auditor' | 'blo';

export interface AdminUser {
  id: number;
  username: string;
  passwordHash: string;
  firstname: string;
  lastname: string;
  photo: string;
  role: AdminRole;
  created_on: string;
  two_factor_secret: string | null;
}

export type RollStatus = 'ACTIVE' | 'ABSENT' | 'SHIFTED' | 'EXPIRED';

export interface Voter {
  id: number;
  voters_id: string;
  passwordHash: string;
  plainDemoPassword?: string;
  firstname: string;
  lastname: string;
  photo: string;
  phone: string;
  email?: string;
  dob?: string;
  birth_place?: string;
  constituency: string;
  part_no?: string;
  polling_station?: string;
  aadhaar_number?: string;
  aadhaar_last4?: string;
  biometric_lock_enabled?: boolean;
  is_verified: boolean;
  has_voted: boolean;
  gender?: string;
  relative_type?: string;
  relative_name?: string;
  state?: string;
  district?: string;
  house_no?: string;
  street?: string;
  city?: string;
  post_office?: string;
  tehsil?: string;
  pincode?: string;
  dob_doc_type?: string;
  dob_doc_ref?: string;
  dob_doc_file?: string;
  address_doc_type?: string;
  address_doc_ref?: string;
  address_doc_file?: string;
  roll_status?: RollStatus;
  is_pwd?: boolean;
  updated_at?: string;
}

export type KycStatus =
  | 'PENDING_BLO'
  | 'BLO_APPROVED'
  | 'ERO_APPROVED'
  | 'BLO_REJECTED'
  | 'ERO_REJECTED';

export interface VoterApplication {
  id: number;
  ref_no: string;
  voters_id: string;
  epic_no?: string;
  firstname: string;
  lastname: string;
  firstname_bn: string;
  lastname_bn: string;
  dob?: string;
  birth_place?: string;
  mobile: string;
  phone: string;
  email: string;
  nid_number: string;
  gender: string;
  relative_type: string;
  relative_name: string;
  disability_category?: string;
  family_epic?: string;
  constituency: string;
  state: string;
  district: string;
  house_no: string;
  street: string;
  city: string;
  post_office: string;
  tehsil?: string;
  pincode: string;
  resident_since?: string;
  photo: string;
  dob_doc_type?: string;
  dob_doc_ref?: string;
  dob_doc_file: string;
  address_doc_type?: string;
  address_doc_ref?: string;
  address_doc_file: string;
  declaration_place?: string;
  declaration_date?: string;
  blo_remarks?: string;
  blo_gps?: string;
  blo_checklist_verified?: boolean;
  status: KycStatus;
  is_verified: boolean;
  created_at: string;
}

export interface VoterServiceRequest {
  id: number;
  ref_no: string;
  voter_id: number;
  voters_id: string;
  request_type:
    | 'FORM_8_PROFILE'
    | 'FORM_8_DOCUMENTS'
    | 'FORM_6B_AADHAAR_BIOMETRIC'
    | 'FORM_7_DELETION'
    | 'FORM_6A_NRI'
    | 'BLO_CALL_REQUEST'
    | 'NGRS_COMPLAINT';
  summary: string;
  status: 'COMPLETED' | 'VERIFIED' | 'SUBMITTED' | 'IN_REVIEW';
  blo_remarks?: string;
  created_at: string;
}

export interface BloHouseholdSurvey {
  house_key: string;
  house_no: string;
  street: string;
  constituency: string;
  verified: boolean;
  verified_by?: string;
  verified_at?: string;
  gps?: string;
  remarks?: string;
}

export interface BloBoothFacility {
  id: number;
  part_no: string;
  constituency: string;
  polling_station: string;
  ramp: boolean;
  drinking_water: boolean;
  separate_toilets: boolean;
  electricity: boolean;
  furniture: boolean;
  signage: boolean;
  wheelchair: boolean;
  mobile_network: boolean;
  latitude: string;
  longitude: string;
  police_station_name: string;
  police_distance_km: string;
  hospital_name: string;
  hospital_distance_km: string;
  remarks: string;
  updated_at: string;
  updated_by: string;
}

export interface Position {
  id: number;
  description: string;
  max_vote: number;
  priority: number;
}

export interface Candidate {
  id: number;
  position_id: number;
  firstname: string;
  lastname: string;
  photo: string;
  symbol: string;
  platform: string;
  constituency: string;
}

export type ElectionStatus = 'scheduled' | 'live' | 'paused' | 'completed';

export interface Election {
  id: number;
  title: string;
  start_time: string;
  end_time: string;
  status: ElectionStatus;
  is_encrypted: boolean;
}

export interface VoteRecord {
  id: number;
  voters_id: number;
  voter_epic: string;
  candidate_id: number;
  position_id: number;
  election_id: number;
  timestamp: string;
}

export interface EncryptedBallot {
  id: number;
  election_id: number;
  constituency: string;
  encrypted_vote_payload: string;
  block_hash: string;
  timestamp: string;
}

export interface VoterElectionHistory {
  id: number;
  voter_id: number;
  election_id: number;
  voted_at: string;
}

export interface AuditLog {
  id: number;
  user_id: number;
  user_role: string;
  action: string;
  ip_address: string;
  user_agent: string;
  log_time: string;
}

export interface VoterLoginLog {
  id: number;
  voter_id: number;
  voters_id: string;
  captured_photo: string;
  distance_score: string;
  ip_address: string;
  login_time: string;
}

export type NotificationChannel = 'SMS' | 'EMAIL';
export type NotificationDeliveryStatus = 'DELIVERED_LIVE' | 'LOCAL_DISPATCH' | 'FAILED';

export interface NotificationLog {
  id: number;
  voter_id?: number;
  voters_id?: string;
  channel: NotificationChannel;
  recipient_masked: string;
  event_type: string;
  subject: string;
  message: string;
  provider: string;
  status: NotificationDeliveryStatus;
  provider_message_id?: string;
  error_detail?: string;
  created_at: string;
}

export interface BallotPayload {
  election_id: number;
  candidate_id: number;
  constituency: string;
  cast_at: string;
  nonce: string;
}

export interface VotingStore {
  electionTitle: string;
  admins: AdminUser[];
  voters: Voter[];
  voterApplications: VoterApplication[];
  voterServiceRequests: VoterServiceRequest[];
  bloHouseholds: BloHouseholdSurvey[];
  bloFacilities: BloBoothFacility[];
  positions: Position[];
  candidates: Candidate[];
  elections: Election[];
  votes: VoteRecord[];
  encryptedBallots: EncryptedBallot[];
  voterElectionHistory: VoterElectionHistory[];
  auditLogs: AuditLog[];
  voterLoginLogs: VoterLoginLog[];
  notificationLogs: NotificationLog[];
  nextId: Record<string, number>;
}
