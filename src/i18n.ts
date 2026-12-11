export type AppLang = 'bn' | 'en';

export function normalizeLang(val: unknown): AppLang {
  return typeof val === 'string' && val.trim().toLowerCase() === 'en' ? 'en' : 'bn';
}

export function sanitizeLangRedirect(raw: unknown): string {
  if (typeof raw !== 'string') return '/';
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith('/') ||
    trimmed.startsWith('//') ||
    trimmed.includes('\\') ||
    /[\r\n]/.test(trimmed)
  ) {
    return '/';
  }
  return trimmed;
}

export function createTranslator(lang: AppLang): (bn: string, en: string) => string {
  return (bn: string, en: string): string => (lang === 'en' ? en : bn);
}

export interface Form6ValidationInput {
  state?: string;
  district?: string;
  firstname: string;
  lastname: string;
  gender?: string;
  mobile: string;
  email?: string;
  nidNumber: string;
  dob: string;
  birthPlace?: string;
  constituency: string;
  relativeType?: string;
  relativeName: string;
  houseNo: string;
  street: string;
  city: string;
  postOffice: string;
  tehsil?: string;
  pincode: string;
  residentSince?: string;
  dobDocType?: string;
  dobDocRef?: string;
  addressDocType?: string;
  addressDocRef?: string;
  hasPhotoUpload?: boolean;
  hasDobDocUpload?: boolean;
  hasAddressDocUpload?: boolean;
  declarationPlace?: string;
  declarationDate?: string;
  declarationAccepted: boolean;
}

export function normalizeAadhaarDigits(raw: string): string {
  return raw.replace(/\D/g, '');
}

export function maskAadhaarNumber(raw: string | undefined): string {
  const digits = normalizeAadhaarDigits(raw || '');
  if (digits.length < 4) return 'XXXX-XXXX-0000';
  return `XXXX-XXXX-${digits.slice(-4)}`;
}

export function validateForm6Submission(
  input: Form6ValidationInput,
  lang: AppLang = 'bn'
): { ok: true } | { ok: false; message: string } {
  const t = createTranslator(lang);
  if (
    !input.firstname ||
    !input.lastname ||
    !input.mobile ||
    !input.nidNumber ||
    !input.constituency ||
    !input.dob
  ) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ১ ও পাতা ২-এর সকল বাধ্যতামূলক তথ্য (নাম, জন্মতারিখ, মোবাইল, আধার ও কেন্দ্র) পূরণ করুন।',
        'Please complete all mandatory personal, date of birth, mobile, Aadhaar, and constituency fields on Pages 1 and 2.'
      ),
    };
  }

  if (input.birthPlace !== undefined && !input.birthPlace.trim()) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ১-এ জন্মস্থানের তথ্য প্রদান করুন।',
        'Please enter your Place of Birth on Page 1.'
      ),
    };
  }

  if (input.email !== undefined && (!input.email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email.trim()))) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে একটি বৈধ ইমেইল ঠিকানা প্রদান করুন।',
        'Please provide a valid email address on Page 1.'
      ),
    };
  }

  const mobileDigits = input.mobile.replace(/\D/g, '');
  if (mobileDigits.length < 10 || !/^\d{10}$/.test(mobileDigits.slice(-10))) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে একটি বৈধ ১০-অঙ্কের মোবাইল নম্বর লিখুন।',
        'Please enter a valid 10-digit mobile number.'
      ),
    };
  }

  const birthDate = new Date(input.dob);
  if (Number.isNaN(birthDate.getTime())) {
    return {
      ok: false,
      message: t('বৈধ জন্ম তারিখ প্রদান করুন।', 'Please provide a valid date of birth.'),
    };
  }
  const today = new Date();
  let age = today.getFullYear() - birthDate.getFullYear();
  const monthDiff = today.getMonth() - birthDate.getMonth();
  if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birthDate.getDate())) {
    age--;
  }
  if (age < 18) {
    return {
      ok: false,
      message: t(
        'ভারতের নির্বাচনী নিয়ম অনুযায়ী নতুন ভোটার আবেদনের জন্য বয়স অন্তত ১৮ বছর হতে হবে।',
        'Under Indian electoral law, applicants must be at least 18 years old to submit Form 6.'
      ),
    };
  }

  const aadhaarDigits = normalizeAadhaarDigits(input.nidNumber);
  if (aadhaarDigits.length !== 12) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে ১২-অঙ্কের বৈধ আধার নম্বর প্রদান করুন।',
        'Please provide a valid 12-digit Aadhaar number on Page 2.'
      ),
    };
  }

  if (!input.relativeName) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ২-এ পিতা/মাতা বা অভিভাবকের নাম লিখুন।',
        'Please enter your Father, Mother, or Guardian name on Page 2.'
      ),
    };
  }

  if (!input.houseNo || !input.street || !input.city || !input.postOffice) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ৩-এ বর্তমান বসবাসের সম্পূর্ণ ঠিকানা পূরণ করুন।',
        'Please complete your present ordinary residence address on Page 3.'
      ),
    };
  }

  if (input.tehsil !== undefined && !input.tehsil.trim()) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ৩-এ ব্লক / তহসিল / মহকুমার নাম লিখুন।',
        'Please enter your Tehsil / Taluka / Block on Page 3.'
      ),
    };
  }

  if (!/^\d{6}$/.test(input.pincode)) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে ৬-অঙ্কের বৈধ ভারতীয় পিন কোড লিখুন।',
        'Please enter a valid 6-digit Indian PIN code.'
      ),
    };
  }

  if (input.dobDocRef !== undefined && !input.dobDocRef.trim()) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ৪-এ জন্মতারিখের প্রমাণপত্রের নম্বর উল্লেখ করুন।',
        'Please enter your Proof of Date of Birth document number on Page 4.'
      ),
    };
  }

  if (input.addressDocRef !== undefined && !input.addressDocRef.trim()) {
    return {
      ok: false,
      message: t(
        'অনুগ্রহ করে পাতা ৪-এ ঠিকানার প্রমাণপত্রের নম্বর উল্লেখ করুন।',
        'Please enter your Proof of Residence document number on Page 4.'
      ),
    };
  }

  if (input.hasPhotoUpload === false) {
    return {
      ok: false,
      message: t(
        'পাতা ৪-এ আবেদনকারীর পাসপোর্ট সাইজ ছবি আপলোড করা বাধ্যতামূলক।',
        'Uploading a passport-size applicant photograph is mandatory on Page 4.'
      ),
    };
  }

  if (input.hasDobDocUpload === false) {
    return {
      ok: false,
      message: t(
        'পাতা ৪-এ জন্মতারিখের স্ব-প্রত্যয়িত প্রমাণপত্র আপলোড করা বাধ্যতামূলক।',
        'Uploading a self-attested Proof of Date of Birth document is mandatory on Page 4.'
      ),
    };
  }

  if (input.hasAddressDocUpload === false) {
    return {
      ok: false,
      message: t(
        'পাতা ৪-এ বর্তমান বাসস্থানের স্ব-প্রত্যয়িত প্রমাণপত্র আপলোড করা বাধ্যতামূলক।',
        'Uploading a self-attested Proof of Ordinary Residence document is mandatory on Page 4.'
      ),
    };
  }

  if (!input.declarationAccepted) {
    return {
      ok: false,
      message: t(
        'আবেদন জমা দেওয়ার জন্য পাতা ৪-এর নাগরিক ঘোষণা (Declaration) সম্মত হওয়া বাধ্যতামূলক।',
        'You must accept the Citizen Declaration on Page 4 before submitting Form 6.'
      ),
    };
  }

  return { ok: true };
}
