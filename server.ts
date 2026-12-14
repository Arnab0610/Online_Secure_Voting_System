import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import cookieParser from 'cookie-parser';
import session from 'express-session';
import bcrypt from 'bcryptjs';
import multer from 'multer';
import { computeBlockHash } from './src/crypto';
import {
  advanceKycApplication,
  castEncryptedVote,
  getActiveLiveElection,
  getCandidatesForConstituency,
  getDistinctConstituencies,
  getVotingScheduleState,
  hasVoterVotedInElection,
  isElectionWithinWindow,
  logSecurityEvent,
  movePositionPriority,
  nextIdFor,
  tallyEncryptedVotes,
  unlockBallotVault,
} from './src/electionLogic';
import { db, saveDatabase } from './src/database';
import {
  SESSION_COOKIE_NAME,
  isAllowedMutationOrigin,
  isBrowserHttpsRequest,
  upgradeSessionSetCookie,
} from './src/sessionHelpers';
import {
  type AppLang,
  createTranslator,
  maskAadhaarNumber,
  normalizeAadhaarDigits,
  normalizeLang,
  sanitizeLangRedirect,
  validateForm6Submission,
} from './src/i18n';
import {
  type MultiChannelDispatchSummary,
  dispatchLiveEventNotification,
  dispatchLiveOtp,
  getGatewayStatus,
  isValidEmailAddress,
  normalizeMobileNumber,
} from './src/notifications';
import {
  type BloQuickFormType,
  buildBloCsv,
  buildUnifiedPendingTasks,
  calculateAgeFromDob,
  computeBloDashboardStats,
  filterBloElectors,
  groupVotersIntoHouseholds,
  normalizeHouseKey,
  validateBloQuickForm,
} from './src/bloLogic';
import {
  SlidingWindowRateLimiter,
  buildSecurityHeaders,
  buildShieldMeta,
  injectSecurityShieldIntoHtml,
  validateViolationReport,
} from './src/securityShield';
import type {
  AdminRole,
  AdminUser,
  ElectionStatus,
  RollStatus,
  Voter,
  VoterServiceRequest,
} from './src/types';

interface PendingOtpSession {
  voterId: number;
  epic: string;
  voterName: string;
  code: string;
  mobileMasked: string;
  emailMasked: string;
  smsStatus: string;
  emailStatus: string;
  smsProvider: string;
  emailProvider: string;
  anyLiveDelivered: boolean;
  expiresAt: number;
}

declare module 'express-session' {
  interface SessionData {
    lang?: AppLang;
    adminId?: number;
    bloId?: number;
    voterId?: number;
    voterProfileId?: number;
    voterOtpVerified?: boolean;
    voterBiometricVerified?: boolean;
    pendingVoterOtp?: PendingOtpSession;
    pendingPortalOtp?: PendingOtpSession;
    form6ContactOtp?: {
      mobile: string;
      email: string;
      code: string;
      expiresAt: number;
      verified: boolean;
    };
    pendingVoterBiometric?: {
      voterId: number;
      epic: string;
      voterName: string;
      maskedAadhaar: string;
      aadhaarLast4: string;
      challengeToken: string;
    };
    lastVoteReceipt?: {
      electionTitle: string;
      constituency: string;
      ballotId: number;
      blockHash: string;
      timestamp: string;
    };
    lastForm6Receipt?: {
      refNo: string;
      fullName: string;
      constituency: string;
      submittedAt: string;
      smsTarget?: string;
      emailTarget?: string;
      smsStatus?: string;
      emailStatus?: string;
    };
    form6Captcha?: string;
    flashError?: string;
    flashSuccess?: string;
  }
}

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ROOT_DIR = process.cwd();
const KYC_UPLOAD_DIR = path.resolve(ROOT_DIR, 'public', 'uploads', 'kyc');
fs.mkdirSync(KYC_UPLOAD_DIR, { recursive: true });

const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const ALLOWED_UPLOAD_MIME_EXT: Record<string, string> = {
  'image/jpeg': '.jpg',
  'image/jpg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
  'application/pdf': '.pdf',
};

const ALLOWED_PHOTO_MIMES = new Set(['image/jpeg', 'image/jpg', 'image/png', 'image/webp']);

const kycStorage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    fs.mkdirSync(KYC_UPLOAD_DIR, { recursive: true });
    cb(null, KYC_UPLOAD_DIR);
  },
  filename: (_req, file, cb) => {
    const ext = ALLOWED_UPLOAD_MIME_EXT[file.mimetype.toLowerCase()] || '.bin';
    const safeName = `${Date.now()}-${crypto.randomBytes(12).toString('hex')}${ext}`;
    cb(null, safeName);
  },
});

const uploadKyc = multer({
  storage: kycStorage,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5 MB max per file
    files: 4,
  },
  fileFilter: (_req, file, cb) => {
    const mime = (file.mimetype || '').toLowerCase();
    const ext = path.extname(file.originalname || '').toLowerCase();
    const allowedExts = ['.jpg', '.jpeg', '.png', '.webp', '.pdf'];
    if (!ALLOWED_UPLOAD_MIME_EXT[mime] || (ext && !allowedExts.includes(ext))) {
      cb(new Error('INVALID_FILE_TYPE'));
      return;
    }
    if (file.fieldname === 'applicant_photo' && !ALLOWED_PHOTO_MIMES.has(mime)) {
      cb(new Error('PHOTO_MUST_BE_IMAGE'));
      return;
    }
    cb(null, true);
  },
});

function cleanupUploadedFiles(filesMap?: Record<string, Express.Multer.File[]>): void {
  if (!filesMap) return;
  for (const list of Object.values(filesMap)) {
    for (const file of list || []) {
      const resolved = path.resolve(file.path);
      if (resolved.startsWith(KYC_UPLOAD_DIR + path.sep) && fs.existsSync(resolved)) {
        try {
          fs.unlinkSync(resolved);
        } catch {
          // ignore cleanup failure
        }
      }
    }
  }
}

function resolveAssetUrl(fileVal: string | undefined, fallback = '/images/avatar-default.svg'): string {
  if (!fileVal) return fallback;
  if (fileVal.startsWith('/uploads/kyc/') || fileVal.startsWith('/images/')) {
    return fileVal;
  }
  return `/images/${fileVal}`;
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(ROOT_DIR, 'views'));

const SECURITY_HEADERS = buildSecurityHeaders();
const authRateLimiter = new SlidingWindowRateLimiter(20, 15 * 60 * 1000);
const violationRateLimiter = new SlidingWindowRateLimiter(30, 5 * 60 * 1000);

// Apply baseline anti-capture & MIME-sniffing protection headers to all responses (including static assets)
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', SECURITY_HEADERS['X-Content-Type-Options']);
  res.setHeader('Referrer-Policy', SECURITY_HEADERS['Referrer-Policy']);
  res.setHeader('Permissions-Policy', SECURITY_HEADERS['Permissions-Policy']);
  res.setHeader(
    'X-Permitted-Cross-Domain-Policies',
    SECURITY_HEADERS['X-Permitted-Cross-Domain-Policies']
  );
  next();
});

app.use(express.static(path.join(ROOT_DIR, 'public')));
app.use('/images', express.static(path.join(ROOT_DIR, 'public', 'images')));
app.use(
  '/uploads/kyc',
  (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', 'inline');
    next();
  },
  express.static(KYC_UPLOAD_DIR)
);
app.use('/src/assets/images', express.static(path.join(ROOT_DIR, 'src', 'assets', 'images')));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

// Prevent proxy/browser caching of dynamic auth/portal pages, enforce CSP, and upgrade session cookies on HTTPS
app.use((req: Request, res: Response, next: NextFunction) => {
  for (const [headerName, headerValue] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(headerName, headerValue);
  }

  const isHttps = isBrowserHttpsRequest(req.headers, req.secure);
  if (isHttps) {
    const origSetHeader = res.setHeader.bind(res);
    res.setHeader = ((name: string, value: number | string | readonly string[]) => {
      if (name.toLowerCase() === 'set-cookie') {
        const normalized = Array.isArray(value) ? [...value] : (value as string | number);
        return origSetHeader(
          name,
          upgradeSessionSetCookie(normalized, SESSION_COOKIE_NAME, true)
        );
      }
      return origSetHeader(name, value);
    }) as typeof res.setHeader;
  }

  next();
});

app.use(
  session({
    name: SESSION_COOKIE_NAME,
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    proxy: true,
    cookie: {
      httpOnly: true,
      secure: false,
      sameSite: 'lax',
      path: '/',
      maxAge: 4 * 60 * 60 * 1000,
    },
  })
);

// Same-origin CSRF check for cookie-authenticated state-changing browser requests
app.use((req: Request, res: Response, next: NextFunction) => {
  const method = req.method.toUpperCase();
  if (
    (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') &&
    !req.path.startsWith('/api/')
  ) {
    if (!isAllowedMutationOrigin(req.headers)) {
      res.status(403).send('Forbidden: Cross-origin request rejected.');
      return;
    }
  }
  next();
});

// Global Bengali / English one-click language state + persistent SQLite auto-commit on mutations
app.use((req: Request, res: Response, next: NextFunction) => {
  const cookieLang = typeof req.cookies?.eci_lang === 'string' ? req.cookies.eci_lang : undefined;
  const activeLang: AppLang = normalizeLang(req.session.lang || cookieLang);
  res.locals.lang = activeLang;
  res.locals.t = createTranslator(activeLang);
  res.locals.currentPath = sanitizeLangRedirect(req.originalUrl);
  res.locals.assetUrl = resolveAssetUrl;

  const method = req.method.toUpperCase();
  if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
    res.on('finish', () => {
      try {
        saveDatabase();
      } catch (err) {
        console.error('SQLite persistence error:', err);
      }
    });
  }
  next();
});

// Automatically inject the ECI Anti-Capture, Anti-Print & Forensic Watermark Shield into every HTML page
app.use((req: Request, res: Response, next: NextFunction) => {
  const origRender = res.render.bind(res);
  res.render = ((
    view: string,
    optionsOrCb?: object | ((err: Error, html: string) => void),
    cb?: (err: Error, html: string) => void
  ) => {
    const hasCallback = typeof optionsOrCb === 'function' || typeof cb === 'function';
    const userCallback =
      typeof optionsOrCb === 'function' ? optionsOrCb : typeof cb === 'function' ? cb : undefined;
    const renderOpts = typeof optionsOrCb === 'object' && optionsOrCb !== null ? optionsOrCb : {};

    const resolveActor = (): { role: 'admin' | 'blo' | 'voter' | 'guest'; actorLabel?: string } => {
      if (req.session.adminId) {
        const adm = db.admins.find((a) => a.id === req.session.adminId);
        return { role: 'admin', actorLabel: adm?.username || 'ADMIN' };
      }
      if (req.session.bloId) {
        const blo = db.admins.find((a) => a.id === req.session.bloId);
        return { role: 'blo', actorLabel: blo?.username || 'BLO' };
      }
      if (req.session.voterId || req.session.voterProfileId) {
        const vid = req.session.voterId || req.session.voterProfileId;
        const voter = db.voters.find((v) => v.id === vid);
        return { role: 'voter', actorLabel: voter?.voters_id || 'VOTER' };
      }
      return { role: 'guest' };
    };

    const done = (err: Error | null, html?: string) => {
      if (err) {
        if (hasCallback && userCallback) {
          userCallback(err, '');
          return;
        }
        next(err);
        return;
      }

      const actor = resolveActor();
      const meta = buildShieldMeta({
        sessionId: req.sessionID || 'anon',
        role: actor.role,
        actorLabel: actor.actorLabel,
        lang: res.locals.lang === 'en' ? 'en' : 'bn',
        path: req.path || '/',
        secret: SESSION_SECRET,
      });
      const protectedHtml = injectSecurityShieldIntoHtml(html || '', meta);

      if (hasCallback && userCallback) {
        userCallback(null as unknown as Error, protectedHtml);
        return;
      }
      res.send(protectedHtml);
    };

    origRender(view, renderOpts, done);
  }) as typeof res.render;

  next();
});

// Brute-force sliding-window rate limiter for authentication & OTP endpoints
const PROTECTED_AUTH_POST_PATHS = new Set([
  '/voter/login',
  '/voter/verify-otp',
  '/voter/services/login',
  '/admin/login',
  '/blo/login',
]);

app.use((req: Request, res: Response, next: NextFunction) => {
  if (req.method.toUpperCase() === 'POST' && PROTECTED_AUTH_POST_PATHS.has(req.path)) {
    const ip = getClientIp(req);
    const verdict = authRateLimiter.check(`${ip}:${req.path}`);
    if (!verdict.allowed) {
      res.setHeader('Retry-After', String(verdict.retryAfterSec));
      logSecurityEvent(
        db,
        0,
        'security',
        `Rate limit triggered on ${req.path} (retry in ${verdict.retryAfterSec}s)`,
        ip
      );
      req.session.flashError =
        res.locals.lang === 'en'
          ? `Too many authentication attempts. Please wait ${verdict.retryAfterSec} seconds and try again.`
          : `অতিরিক্ত লগইন চেষ্টা করা হয়েছে। নিরাপত্তার কারণে ${verdict.retryAfterSec} সেকেন্ড পর আবার চেষ্টা করুন।`;
      saveSessionAndRedirect(req, res, req.path === '/voter/verify-otp' ? '/voter/login' : req.path);
      return;
    }
  }
  next();
});

// Authenticated/same-origin client anti-capture security violation reporting endpoint
app.post('/security/report-violation', (req: Request, res: Response) => {
  if (req.headers['x-requested-with'] !== 'ECI-Shield') {
    res.status(403).end();
    return;
  }

  const ip = getClientIp(req);
  const quota = violationRateLimiter.check(ip);
  if (!quota.allowed) {
    res.status(429).end();
    return;
  }

  const report = validateViolationReport(req.body);
  if (!report) {
    res.status(400).end();
    return;
  }

  let actorId = 0;
  let actorRole = 'guest';
  if (req.session.adminId) {
    actorId = req.session.adminId;
    actorRole = 'admin';
  } else if (req.session.bloId) {
    actorId = req.session.bloId;
    actorRole = 'blo';
  } else if (req.session.voterId || req.session.voterProfileId) {
    actorId = req.session.voterId || req.session.voterProfileId || 0;
    actorRole = 'voter';
  }

  logSecurityEvent(
    db,
    actorId,
    actorRole,
    `[Anti-Capture Shield] Blocked ${report.type} on ${report.pagePath} (${report.detail})`,
    ip
  );
  res.status(204).end();
});

app.get('/set-lang/:lang', (req: Request, res: Response) => {
  const nextLang: AppLang = normalizeLang(req.params.lang);
  req.session.lang = nextLang;
  const isHttps = isBrowserHttpsRequest(req.headers, req.secure);
  res.cookie('eci_lang', nextLang, {
    httpOnly: false,
    secure: isHttps,
    sameSite: isHttps ? 'none' : 'lax',
    path: '/',
    maxAge: 30 * 24 * 60 * 60 * 1000,
  });
  const redirectTarget = sanitizeLangRedirect(req.query.redirect);
  saveSessionAndRedirect(req, res, redirectTarget);
});

function saveSessionAndRedirect(req: Request, res: Response, targetUrl: string): void {
  req.session.save((err) => {
    if (err) {
      console.error('Failed to persist session before redirect:', err);
    }
    res.redirect(targetUrl);
  });
}

function consumeFlash(req: Request): { error: string | null; success: string | null } {
  const error = req.session.flashError ?? null;
  const success = req.session.flashSuccess ?? null;
  delete req.session.flashError;
  delete req.session.flashSuccess;
  return { error, success };
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket.remoteAddress || '127.0.0.1';
}

function getAdminFromSession(req: Request): AdminUser | null {
  if (!req.session.adminId) return null;
  const admin = db.admins.find((a) => a.id === req.session.adminId) ?? null;
  if (!admin || admin.role === 'blo') return null;
  return admin;
}

function getBloFromSession(req: Request): AdminUser | null {
  if (!req.session.bloId) return null;
  const blo = db.admins.find((a) => a.id === req.session.bloId) ?? null;
  if (!blo || blo.role !== 'blo') return null;
  return blo;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const admin = getAdminFromSession(req);
  if (!admin) {
    res.redirect('/admin/login');
    return;
  }
  res.locals.adminUser = admin;
  res.locals.electionTitle = db.electionTitle;
  const flash = consumeFlash(req);
  res.locals.error = flash.error;
  res.locals.success = flash.success;
  next();
}

function requireBlo(req: Request, res: Response, next: NextFunction): void {
  const blo = getBloFromSession(req);
  if (!blo) {
    res.redirect('/blo/login');
    return;
  }
  res.locals.bloUser = blo;
  res.locals.electionTitle = db.electionTitle;
  const flash = consumeFlash(req);
  res.locals.error = flash.error;
  res.locals.success = flash.success;
  next();
}

function getVoterProfileFromSession(req: Request): Voter | null {
  if (!req.session.voterProfileId) return null;
  return db.voters.find((v) => v.id === req.session.voterProfileId) ?? null;
}

function requireVoterProfile(req: Request, res: Response, next: NextFunction): void {
  const voter = getVoterProfileFromSession(req);
  if (!voter) {
    res.redirect('/voter/services/login');
    return;
  }
  res.locals.profileVoter = voter;
  res.locals.electionTitle = db.electionTitle;
  const flash = consumeFlash(req);
  res.locals.error = flash.error;
  res.locals.success = flash.success;
  next();
}

function asString(val: unknown): string {
  return typeof val === 'string' ? val.trim() : '';
}

function asInt(val: unknown): number {
  const n = Number(val);
  return Number.isFinite(n) ? Math.trunc(n) : 0;
}

function generateCaptchaCode(length = 6): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += chars[crypto.randomInt(0, chars.length)];
  }
  return out;
}

function generateSixDigitOtp(): string {
  return String(crypto.randomInt(100000, 1000000));
}

function formatDispatchNote(
  summary: MultiChannelDispatchSummary,
  t: (bn: string, en: string) => string
): string {
  const smsPart =
    summary.sms.status === 'DELIVERED_LIVE'
      ? `SMS (${summary.sms.recipientMasked})`
      : `SMS Outbox (${summary.sms.recipientMasked})`;
  const emailPart = summary.email.attempted
    ? summary.email.status === 'DELIVERED_LIVE'
      ? ` & Email (${summary.email.recipientMasked})`
      : ` & Email Outbox (${summary.email.recipientMasked})`
    : '';
  return t(
    `নিশ্চিতকরণ বার্তা পাঠানো হয়েছে: ${smsPart}${emailPart}।`,
    `Confirmation dispatched via ${smsPart}${emailPart}.`
  );
}

// ============================================================
// HEALTH CHECK
// ============================================================
app.get('/api/health', (_req: Request, res: Response) => {
  const scheduleState = getVotingScheduleState(db);
  res.json({
    status: 'ok',
    service: 'eci-digital-evm-voting-system',
    database: 'sqlite-persistent',
    votingOpen: scheduleState.isOpen,
    scheduleReason: scheduleState.reason,
    activeElection: scheduleState.activeElection?.title ?? null,
    totalEncryptedBallots: db.encryptedBallots.length,
  });
});

// ============================================================
// LANDING GATEWAY, DEDICATED VOTER LOGIN, FORM 6 & EVM BALLOT
// ============================================================
app.get('/', (_req: Request, res: Response) => {
  const scheduleState = getVotingScheduleState(db);
  res.render('index', {
    electionTitle: db.electionTitle,
    activeElection: scheduleState.activeElection,
    scheduleState,
    totalVoters: db.voters.length,
  });
});

app.get('/voter/login', (req: Request, res: Response) => {
  const scheduleState = getVotingScheduleState(db);
  if (
    req.session.voterId &&
    req.session.voterOtpVerified &&
    req.session.voterBiometricVerified &&
    scheduleState.isOpen
  ) {
    res.redirect('/ballot');
    return;
  }

  // If voting schedule is closed, clear any stale intermediate voter auth steps
  if (!scheduleState.isOpen) {
    delete req.session.pendingVoterOtp;
    delete req.session.pendingVoterBiometric;
    delete req.session.voterId;
    delete req.session.voterOtpVerified;
    delete req.session.voterBiometricVerified;
  }

  const flash = consumeFlash(req);

  res.render('voter_login', {
    electionTitle: db.electionTitle,
    activeElection: scheduleState.activeElection,
    scheduleState,
    pendingOtp: req.session.pendingVoterOtp ?? null,
    pendingBiometric: req.session.pendingVoterBiometric ?? null,
    gatewayStatus: getGatewayStatus(),
    error: flash.error,
    success: flash.success,
    prefillEpic: asString(req.query.epic),
  });
});

app.get('/voter/register', (req: Request, res: Response) => {
  const flash = consumeFlash(req);
  res.render('voter_register_hub', {
    electionTitle: db.electionTitle,
    error: flash.error,
    success: flash.success,
  });
});

app.get('/api/captcha/refresh', (req: Request, res: Response) => {
  const code = generateCaptchaCode(6);
  req.session.form6Captcha = code;
  req.session.save(() => {
    res.json({ code });
  });
});

app.get('/voter/register/new', (req: Request, res: Response) => {
  const flash = consumeFlash(req);
  const form6Receipt = req.session.lastForm6Receipt ?? null;
  delete req.session.lastForm6Receipt;
  const captchaCode = generateCaptchaCode(6);
  req.session.form6Captcha = captchaCode;
  req.session.save(() => {
    res.render('voter_register_form6', {
      electionTitle: db.electionTitle,
      constituencies: getDistinctConstituencies(db),
      error: flash.error,
      success: flash.success,
      form6Receipt,
      form6Captcha: captchaCode,
      profileVoter: getVoterProfileFromSession(req),
    });
  });
});

app.post('/api/form6/send-otp', async (req: Request, res: Response) => {
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const mobile = asString(req.body.mobile);
  const email = asString(req.body.email);
  const fullName = asString(req.body.name) || 'New Voter Applicant';

  const norm = normalizeMobileNumber(mobile);
  if (!norm.valid) {
    res.status(400).json({
      ok: false,
      message:
        activeLang === 'bn'
          ? 'অনুগ্রহ করে ১০-অঙ্কের সঠিক মোবাইল নম্বর দিন।'
          : 'Please enter a valid 10-digit mobile number.',
    });
    return;
  }
  if (!isValidEmailAddress(email)) {
    res.status(400).json({
      ok: false,
      message:
        activeLang === 'bn'
          ? 'অনুগ্রহ করে সঠিক ইমেইল আইডি দিন।'
          : 'Please enter a valid email address.',
    });
    return;
  }

  const otpCode = generateSixDigitOtp();
  const dispatch = await dispatchLiveOtp(db, {
    mobile: norm.e164,
    email,
    otpCode,
    purpose: 'OTP_FORM6_VERIFY',
    voterName: fullName,
    lang: activeLang,
  });
  saveDatabase();

  req.session.form6ContactOtp = {
    mobile: norm.national10,
    email: email.toLowerCase(),
    code: otpCode,
    expiresAt: Date.now() + 5 * 60 * 1000,
    verified: false,
  };
  req.session.save(() => {
    res.json({
      ok: true,
      smsStatus: dispatch.sms.status,
      emailStatus: dispatch.email.status,
      mobileMasked: dispatch.sms.recipientMasked,
      emailMasked: dispatch.email.recipientMasked,
      anyLiveDelivered: dispatch.anyLiveDelivered,
      previewOtp: dispatch.anyLiveDelivered ? undefined : otpCode,
      message: dispatch.anyLiveDelivered
        ? activeLang === 'bn'
          ? `লাইভ OTP পাঠানো হয়েছে: মোবাইল (${dispatch.sms.recipientMasked}) ও ইমেইল (${dispatch.email.recipientMasked})।`
          : `Live OTP sent to Mobile (${dispatch.sms.recipientMasked}) & Email (${dispatch.email.recipientMasked}).`
        : activeLang === 'bn'
          ? `OTP তৈরি ও ডিসপ্যাচ হয়েছে (${dispatch.sms.recipientMasked} ও ${dispatch.email.recipientMasked})।`
          : `OTP dispatched for ${dispatch.sms.recipientMasked} & ${dispatch.email.recipientMasked}.`,
    });
  });
});

app.post('/api/form6/verify-otp', (req: Request, res: Response) => {
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const entered = asString(req.body.otp);
  const state = req.session.form6ContactOtp;

  if (!state || Date.now() > state.expiresAt) {
    res.status(400).json({
      ok: false,
      message:
        activeLang === 'bn'
          ? 'OTP-এর মেয়াদ শেষ হয়ে গেছে। অনুগ্রহ করে নতুন OTP পাঠান।'
          : 'OTP has expired. Please request a new OTP.',
    });
    return;
  }
  if (entered !== state.code) {
    res.status(400).json({
      ok: false,
      message:
        activeLang === 'bn'
          ? 'ভুল ৬-অঙ্কের OTP। অনুগ্রহ করে আবার চেষ্টা করুন।'
          : 'Incorrect 6-digit OTP. Please try again.',
    });
    return;
  }
  state.verified = true;
  req.session.save(() => {
    res.json({
      ok: true,
      message:
        activeLang === 'bn'
          ? 'মোবাইল ও ইমেইল OTP সফলভাবে যাচাই সম্পন্ন হয়েছে।'
          : 'Mobile & Email OTP verified successfully.',
    });
  });
});

app.get('/voter/services/login', (req: Request, res: Response) => {
  if (getVoterProfileFromSession(req)) {
    res.redirect('/voter/services/dashboard');
    return;
  }
  const flash = consumeFlash(req);
  res.render('voter_services_login', {
    electionTitle: db.electionTitle,
    error: flash.error,
    success: flash.success,
    pendingPortalOtp: req.session.pendingPortalOtp ?? null,
    gatewayStatus: getGatewayStatus(),
  });
});

app.post('/voter/services/login', async (req: Request, res: Response) => {
  const votersId = asString(req.body.voters_id);
  const password = asString(req.body.password);
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const t = res.locals.t as (bn: string, en: string) => string;

  const voter = db.voters.find(
    (v) => v.voters_id.toLowerCase() === votersId.toLowerCase()
  );
  if (!voter || !bcrypt.compareSync(password, voter.passwordHash)) {
    req.session.flashError = t(
      'ভুল ভোটার আইডি (EPIC) অথবা পাসওয়ার্ড। অনুগ্রহ করে আবার চেষ্টা করুন।',
      'Invalid Voter ID (EPIC) or password. Please try again.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }

  const otpCode = generateSixDigitOtp();
  const dispatch = await dispatchLiveOtp(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    otpCode,
    purpose: 'OTP_PORTAL_LOGIN',
    voterName: `${voter.firstname} ${voter.lastname}`,
    lang: activeLang,
  });
  saveDatabase();

  req.session.pendingPortalOtp = {
    voterId: voter.id,
    epic: voter.voters_id,
    voterName: `${voter.firstname} ${voter.lastname}`,
    code: otpCode,
    mobileMasked: dispatch.sms.recipientMasked,
    emailMasked: dispatch.email.recipientMasked,
    smsStatus: dispatch.sms.status,
    emailStatus: dispatch.email.status,
    smsProvider: dispatch.sms.provider,
    emailProvider: dispatch.email.provider,
    anyLiveDelivered: dispatch.anyLiveDelivered,
    expiresAt: Date.now() + 5 * 60 * 1000,
  };
  saveSessionAndRedirect(req, res, '/voter/services/login');
});

app.post('/voter/services/resend-otp', async (req: Request, res: Response) => {
  const pending = req.session.pendingPortalOtp;
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const t = res.locals.t as (bn: string, en: string) => string;
  if (!pending) {
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }
  const voter = db.voters.find((v) => v.id === pending.voterId);
  if (!voter) {
    delete req.session.pendingPortalOtp;
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }
  const otpCode = generateSixDigitOtp();
  const dispatch = await dispatchLiveOtp(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    otpCode,
    purpose: 'OTP_PORTAL_LOGIN',
    voterName: `${voter.firstname} ${voter.lastname}`,
    lang: activeLang,
  });
  saveDatabase();

  req.session.pendingPortalOtp = {
    ...pending,
    code: otpCode,
    mobileMasked: dispatch.sms.recipientMasked,
    emailMasked: dispatch.email.recipientMasked,
    smsStatus: dispatch.sms.status,
    emailStatus: dispatch.email.status,
    smsProvider: dispatch.sms.provider,
    emailProvider: dispatch.email.provider,
    anyLiveDelivered: dispatch.anyLiveDelivered,
    expiresAt: Date.now() + 5 * 60 * 1000,
  };
  req.session.flashSuccess = t(
    `নতুন ৬-অঙ্কের OTP পাঠানো হয়েছে (${dispatch.sms.recipientMasked} ও ${dispatch.email.recipientMasked})।`,
    `A fresh 6-digit OTP has been dispatched to ${dispatch.sms.recipientMasked} and ${dispatch.email.recipientMasked}.`
  );
  saveSessionAndRedirect(req, res, '/voter/services/login');
});

app.post('/voter/services/verify-otp', (req: Request, res: Response) => {
  const pending = req.session.pendingPortalOtp;
  const enteredOtp = asString(req.body.otp);
  const t = res.locals.t as (bn: string, en: string) => string;

  if (!pending || Date.now() > pending.expiresAt) {
    delete req.session.pendingPortalOtp;
    req.session.flashError = t(
      'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। অনুগ্রহ করে আবার লগইন করুন।',
      'OTP session expired. Please sign in again.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }

  if (enteredOtp !== pending.code) {
    req.session.flashError = t(
      'ভুল ৬-অঙ্কের OTP কোড। অনুগ্রহ করে মোবাইল SMS বা ইমেইলে প্রাপ্ত সঠিক কোড দিন।',
      'Invalid 6-digit OTP code. Please enter the code sent to your mobile SMS or email.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }

  const voter = db.voters.find((v) => v.id === pending.voterId);
  delete req.session.pendingPortalOtp;
  if (!voter) {
    saveSessionAndRedirect(req, res, '/voter/services/login');
    return;
  }

  req.session.voterProfileId = voter.id;
  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter signed into Citizen Service Portal with OTP verification (${voter.voters_id})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  saveDatabase();
  saveSessionAndRedirect(req, res, '/voter/services/dashboard');
});

app.post('/voter/services/cancel-otp', (req: Request, res: Response) => {
  delete req.session.pendingPortalOtp;
  saveSessionAndRedirect(req, res, '/voter/services/login');
});

app.get('/voter/services/dashboard', requireVoterProfile, (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const scheduleState = getVotingScheduleState(db);
  const serviceRequests = db.voterServiceRequests.filter((sr) => sr.voter_id === voter.id);
  const voterApplications = db.voterApplications.filter(
    (appItem) =>
      appItem.voters_id.toLowerCase() === voter.voters_id.toLowerCase() ||
      (appItem.epic_no && appItem.epic_no.toLowerCase() === voter.voters_id.toLowerCase()) ||
      appItem.mobile === voter.phone
  );
  const voterNotifications = (db.notificationLogs || []).filter(
    (n) =>
      n.voter_id === voter.id ||
      (n.voters_id && n.voters_id.toLowerCase() === voter.voters_id.toLowerCase())
  );
  const assignedBlo = db.admins.find((a) => a.role === 'blo') ?? null;
  const activeTab = asString(req.query.tab) || 'portal';
  const hasVotedActive = scheduleState.activeElection
    ? hasVoterVotedInElection(db, voter.id, scheduleState.activeElection.id)
    : voter.has_voted;
  const electoralRollSummary = db.voters.map((v) => ({
    voters_id: v.voters_id,
    firstname: v.firstname,
    lastname: v.lastname,
    gender: v.gender || 'Male',
    relative_type: v.relative_type || 'Father',
    relative_name: v.relative_name || '—',
    constituency: v.constituency,
    state: v.state || 'West Bengal',
    district: v.district || 'Kolkata',
    part_no: v.part_no || 'Part 142',
    polling_station: v.polling_station || 'Primary Polling Booth',
    is_verified: v.is_verified,
  }));

  res.render('voter_services_dashboard', {
    constituencies: getDistinctConstituencies(db),
    scheduleState,
    serviceRequests,
    voterApplications,
    voterNotifications,
    gatewayStatus: getGatewayStatus(),
    assignedBlo,
    maskedAadhaar: voter.aadhaar_last4
      ? `XXXX-XXXX-${voter.aadhaar_last4}`
      : maskAadhaarNumber(voter.aadhaar_number),
    activeTab,
    hasVotedActive,
    electoralRollSummary,
    elections: db.elections,
  });
});

app.post('/voter/services/update-profile', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const phone = asString(req.body.phone).slice(0, 20);
  const email = asString(req.body.email).slice(0, 120);
  const dob = asString(req.body.dob).slice(0, 20);
  const birthPlace = asString(req.body.birth_place).slice(0, 80);
  const gender = asString(req.body.gender).slice(0, 20);
  const relativeType = asString(req.body.relative_type).slice(0, 30);
  const relativeName = asString(req.body.relative_name).slice(0, 80);
  const houseNo = asString(req.body.house_no).slice(0, 40);
  const street = asString(req.body.street).slice(0, 120);
  const city = asString(req.body.city).slice(0, 80);
  const postOffice = asString(req.body.post_office).slice(0, 80);
  const tehsil = asString(req.body.tehsil).slice(0, 80);
  const pincode = asString(req.body.pincode).slice(0, 6);
  const constituency = asString(req.body.constituency).slice(0, 100);

  if (pincode && !/^\d{6}$/.test(pincode)) {
    req.session.flashError = t(
      'পিন কোড অবশ্যই ৬-অঙ্কের সংখ্যা হতে হবে।',
      'PIN code must be a valid 6-digit number.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=form8');
    return;
  }

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    req.session.flashError = t(
      'অনুগ্রহ করে একটি বৈধ ইমেইল ঠিকানা লিখুন।',
      'Please enter a valid email address.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=form8');
    return;
  }

  if (phone) voter.phone = phone;
  if (email) voter.email = email;
  if (dob) voter.dob = dob;
  if (birthPlace) voter.birth_place = birthPlace;
  if (['Male', 'Female', 'Other'].includes(gender)) voter.gender = gender;
  if (['Father', 'Mother', 'Husband', 'Wife', 'Guardian'].includes(relativeType)) {
    voter.relative_type = relativeType;
  }
  if (relativeName) voter.relative_name = relativeName;
  if (houseNo) voter.house_no = houseNo;
  if (street) voter.street = street;
  if (city) voter.city = city;
  if (postOffice) voter.post_office = postOffice;
  if (tehsil) voter.tehsil = tehsil;
  if (pincode) voter.pincode = pincode;
  if (constituency) voter.constituency = constituency;
  voter.updated_at = new Date().toISOString();

  const refNo = `ECI-F8-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'FORM_8_PROFILE',
    summary: `Form 8 profile & address updated (${voter.street || ''}, ${voter.city || ''} ${voter.pincode || ''})`,
    status: 'COMPLETED',
    created_at: voter.updated_at,
  });

  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} submitted Form 8 profile & address update (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    eventType: 'FORM_8_PROFILE',
    subjectEn: 'Form 8 Profile & Address Updated Successfully',
    subjectBn: 'ফর্ম ৮ — ব্যক্তিগত তথ্য ও ঠিকানা সফলভাবে আপডেট হয়েছে',
    messageEn: `Dear ${voter.firstname}, your Form 8 voter profile & residential address update for EPIC ${voter.voters_id} has been saved successfully.`,
    messageBn: `প্রিয় ${voter.firstname}, আপনার EPIC (${voter.voters_id})-এর ফর্ম ৮ প্রোফাইল ও ঠিকানা আপডেট সফলভাবে সম্পন্ন হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();
  req.session.flashSuccess = `${t(
    `আপনার ব্যক্তিগত তথ্য ও ঠিকানা সফলভাবে আপডেট ও ডেটাবেসে সংরক্ষিত হয়েছে (Ref: ${refNo})।`,
    `Your personal details and residential address have been updated and saved (Ref: ${refNo}).`
  )} ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=form8');
});

app.post('/voter/services/update-documents', requireVoterProfile, (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const uploader = uploadKyc.fields([
    { name: 'applicant_photo', maxCount: 1 },
    { name: 'dob_doc_upload', maxCount: 1 },
    { name: 'address_doc_upload', maxCount: 1 },
  ]);

  uploader(req, res, async (uploadErr?: unknown) => {
    if (uploadErr) {
      const msg =
        uploadErr instanceof Error && uploadErr.message === 'PHOTO_MUST_BE_IMAGE'
          ? t('পাসপোর্ট ছবির জন্য কেবল JPG, PNG বা WEBP ছবি আপলোড করুন।', 'Applicant photo must be a JPG, PNG, or WEBP image.')
          : t('ফাইল আপলোড ব্যর্থ হয়েছে। কেবল ৫ MB-এর মধ্যে JPG, PNG, WEBP বা PDF ফাইল অনুমোদিত।', 'File upload failed. Only JPG, PNG, WEBP, or PDF files up to 5 MB are allowed.');
      req.session.flashError = msg;
      saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=documents');
      return;
    }

    const files = (req.files as Record<string, Express.Multer.File[]> | undefined) || {};
    const allowedDobDocs = [
      'Birth Certificate',
      'Aadhaar Card',
      'PAN Card',
      'Class 10/12 Certificate',
      'Indian Passport',
    ];
    const allowedAddrDocs = [
      'Aadhaar Card',
      'Electricity / Water / Gas Bill',
      'Bank / Post Office Passbook',
      'Indian Passport',
      'Registered Rent / Sale Deed',
    ];

    const dobDocType = asString(req.body.dob_doc_type);
    const dobDocRef = asString(req.body.dob_doc_ref).slice(0, 80);
    const addrDocType = asString(req.body.address_doc_type);
    const addrDocRef = asString(req.body.address_doc_ref).slice(0, 80);

    if (allowedDobDocs.includes(dobDocType)) voter.dob_doc_type = dobDocType;
    if (dobDocRef) voter.dob_doc_ref = dobDocRef;
    if (files.dob_doc_upload?.[0]) {
      voter.dob_doc_file = `/uploads/kyc/${files.dob_doc_upload[0].filename}`;
    } else if (!voter.dob_doc_file) {
      voter.dob_doc_file = 'doc-birth.svg';
    }

    if (allowedAddrDocs.includes(addrDocType)) voter.address_doc_type = addrDocType;
    if (addrDocRef) voter.address_doc_ref = addrDocRef;
    if (files.address_doc_upload?.[0]) {
      voter.address_doc_file = `/uploads/kyc/${files.address_doc_upload[0].filename}`;
    } else if (!voter.address_doc_file) {
      voter.address_doc_file = 'doc-address.svg';
    }

    if (files.applicant_photo?.[0]) {
      voter.photo = `/uploads/kyc/${files.applicant_photo[0].filename}`;
    }
    voter.updated_at = new Date().toISOString();

    const refNo = `ECI-DOC-2026-${Math.floor(1000 + Math.random() * 8999)}`;
    db.voterServiceRequests.unshift({
      id: nextIdFor(db, 'voterServiceRequests'),
      ref_no: refNo,
      voter_id: voter.id,
      voters_id: voter.voters_id,
      request_type: 'FORM_8_DOCUMENTS',
      summary: `KYC documents & photo updated (${voter.dob_doc_type || 'DOB'} / ${voter.address_doc_type || 'Residence'})`,
      status: 'VERIFIED',
      created_at: voter.updated_at,
    });

    logSecurityEvent(
      db,
      voter.id,
      'voter_self_service',
      `Voter ${voter.voters_id} updated KYC documents (${refNo})`,
      getClientIp(req),
      req.headers['user-agent'] || 'Voter-Services'
    );
    const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
    const dispatch = await dispatchLiveEventNotification(db, {
      voterId: voter.id,
      votersId: voter.voters_id,
      mobile: voter.phone,
      email: voter.email,
      eventType: 'FORM_8_DOCUMENTS',
      subjectEn: 'KYC Documents & Photograph Uploaded Successfully',
      subjectBn: 'KYC নথিপত্র ও ছবি সফলভাবে আপলোড হয়েছে',
      messageEn: `Dear ${voter.firstname}, your KYC documents & photograph for EPIC ${voter.voters_id} (${voter.dob_doc_type || 'DOB Proof'} & ${voter.address_doc_type || 'Address Proof'}) have been uploaded and stored securely.`,
      messageBn: `প্রিয় ${voter.firstname}, আপনার EPIC (${voter.voters_id})-এর KYC নথিপত্র ও ছবি সফলভাবে আপলোড ও সংরক্ষিত হয়েছে।`,
      refNo,
      lang: activeLang,
    });
    saveDatabase();
    req.session.flashSuccess = `${t(
      `আপনার KYC নথিপত্র ও ছবি সফলভাবে আপলোড ও সংরক্ষিত হয়েছে (Ref: ${refNo})।`,
      `Your KYC documents and photograph have been uploaded and saved (Ref: ${refNo}).`
    )} ${formatDispatchNote(dispatch, t)}`;
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=documents');
  });
});

app.post('/voter/services/update-biometric', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const rawAadhaar = asString(req.body.aadhaar_number);
  const biometricToggle = asString(req.body.biometric_lock_enabled) === 'true';

  if (rawAadhaar) {
    const digits = normalizeAadhaarDigits(rawAadhaar);
    if (digits.length !== 12) {
      req.session.flashError = t(
        'অনুগ্রহ করে ১২-অঙ্কের বৈধ আধার নম্বর প্রদান করুন।',
        'Please enter a valid 12-digit Aadhaar number.'
      );
      saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=biometric');
      return;
    }
    voter.aadhaar_number = digits;
    voter.aadhaar_last4 = digits.slice(-4);
  }

  if (biometricToggle && !voter.aadhaar_last4 && !voter.aadhaar_number) {
    req.session.flashError = t(
      'বায়োমেট্রিক লক চালু করতে আগে ১২-অঙ্কের আধার নম্বর লিংক করুন।',
      'Please link your 12-digit Aadhaar number before enabling Biometric Lock.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=biometric');
    return;
  }

  voter.biometric_lock_enabled = biometricToggle;
  voter.updated_at = new Date().toISOString();

  const refNo = `ECI-6B-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  const masked = voter.aadhaar_last4 ? `XXXX-XXXX-${voter.aadhaar_last4}` : maskAadhaarNumber(voter.aadhaar_number);
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'FORM_6B_AADHAAR_BIOMETRIC',
    summary: biometricToggle
      ? `Form 6B Aadhaar Biometric Lock ENABLED (${masked})`
      : `Form 6B Aadhaar Biometric Lock DISABLED (${masked})`,
    status: 'VERIFIED',
    created_at: voter.updated_at,
  });

  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} updated Form 6B Aadhaar Biometric Lock = ${biometricToggle ? 'ON' : 'OFF'} (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    eventType: 'FORM_6B_AADHAAR_BIOMETRIC',
    subjectEn: biometricToggle ? 'Form 6B Aadhaar Biometric Lock Enabled' : 'Form 6B Aadhaar Biometric Lock Updated',
    subjectBn: biometricToggle ? 'ফর্ম ৬বি — আধার বায়োমেট্রিক লক সক্রিয় হয়েছে' : 'ফর্ম ৬বি — আধার বায়োমেট্রিক সেটিংস আপডেট হয়েছে',
    messageEn: `Dear ${voter.firstname}, your Form 6B Aadhaar-linked Biometric Lock (${masked}) for EPIC ${voter.voters_id} is now ${biometricToggle ? 'ENABLED' : 'UPDATED'}.`,
    messageBn: `প্রিয় ${voter.firstname}, আপনার EPIC (${voter.voters_id})-এর সাথে যুক্ত আধার বায়োমেট্রিক লক (${masked}) সফলভাবে ${biometricToggle ? 'চালু' : 'আপডেট'} করা হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();

  req.session.flashSuccess = `${
    biometricToggle
      ? t(
          `আধার লিংকড বায়োমেট্রিক লক (${masked}) সফলভাবে সক্রিয় করা হয়েছে (Ref: ${refNo})।`,
          `Aadhaar-linked Biometric Lock (${masked}) has been enabled successfully (Ref: ${refNo}).`
        )
      : t(
          `আধার বায়োমেট্রিক লক আপডেট করা হয়েছে (Ref: ${refNo})।`,
          `Aadhaar Biometric Lock preferences updated (Ref: ${refNo}).`
        )
  } ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=biometric');
});

app.post('/voter/services/form6a-submit', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const passportNo = asString(req.body.passport_number).slice(0, 30);
  const country = asString(req.body.overseas_country).slice(0, 60);
  const overseasAddress = asString(req.body.overseas_address).slice(0, 180);
  const constituency = asString(req.body.constituency).slice(0, 100) || voter.constituency;

  if (!passportNo || !country || !overseasAddress) {
    req.session.flashError = t(
      'ফর্ম ৬এ জমা দিতে পাসপোর্ট নম্বর, বসবাসের দেশ এবং বিদেশের ঠিকানা আবশ্যিক।',
      'Passport number, country of residence, and overseas address are required to submit Form 6A.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=form6a');
    return;
  }

  const refNo = `ECI-6A-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'FORM_6A_NRI',
    summary: `Form 6A Overseas Elector application (${country}, Passport: ${passportNo}, AC: ${constituency})`,
    status: 'SUBMITTED',
    created_at: new Date().toISOString(),
  });
  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} submitted Form 6A NRI application (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    eventType: 'FORM_6A_NRI',
    subjectEn: 'Form 6A Overseas Elector Application Submitted',
    subjectBn: 'ফর্ম ৬এ — প্রবাসী ভোটার আবেদন সফলভাবে জমা হয়েছে',
    messageEn: `Dear ${voter.firstname}, your Form 6A Overseas Elector application (${country}, AC: ${constituency}) has been registered.`,
    messageBn: `প্রিয় ${voter.firstname}, আপনার প্রবাসী ভোটার আবেদন (ফর্ম ৬এ, দেশ: ${country}) সফলভাবে জমা হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();
  req.session.flashSuccess = `${t(
    `প্রবাসী ভোটার আবেদন (ফর্ম ৬এ) সফলভাবে জমা হয়েছে (Ref: ${refNo})।`,
    `Overseas Elector application (Form 6A) submitted successfully (Ref: ${refNo}).`
  )} ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=track');
});

app.post('/voter/services/form7-submit', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const applicationFor = asString(req.body.application_for).slice(0, 40) || 'Self';
  const targetEpic = asString(req.body.target_epic).slice(0, 40) || voter.voters_id;
  const reason = asString(req.body.deletion_reason).slice(0, 60);
  const remarks = asString(req.body.remarks).slice(0, 200);

  if (!targetEpic || !reason) {
    req.session.flashError = t(
      'ফর্ম ৭ জমা দিতে EPIC নম্বর এবং নাম বাদ দেওয়ার/আপত্তির কারণ নির্বাচন করা আবশ্যিক।',
      'EPIC number and reason for deletion/objection are required to submit Form 7.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=form7');
    return;
  }

  const refNo = `ECI-F7-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'FORM_7_DELETION',
    summary: `Form 7 (${applicationFor}) for EPIC ${targetEpic} — Reason: ${reason}${remarks ? ` (${remarks})` : ''}`,
    status: 'SUBMITTED',
    created_at: new Date().toISOString(),
  });
  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} submitted Form 7 deletion/objection request (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    eventType: 'FORM_7_DELETION',
    subjectEn: 'Form 7 Objection / Deletion Application Submitted',
    subjectBn: 'ফর্ম ৭ — আপত্তি / নাম বাদ আবেদন জমা হয়েছে',
    messageEn: `Dear ${voter.firstname}, your Form 7 application for EPIC ${targetEpic} (${reason}) has been logged for ERO review.`,
    messageBn: `প্রিয় ${voter.firstname}, EPIC ${targetEpic}-এর জন্য আপনার ফর্ম ৭ আবেদন সফলভাবে নথিভুক্ত হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();
  req.session.flashSuccess = `${t(
    `ফর্ম ৭ (নাম বাদ / আপত্তি) আবেদন সফলভাবে নথিভুক্ত হয়েছে (Ref: ${refNo})।`,
    `Form 7 deletion/objection application submitted successfully (Ref: ${refNo}).`
  )} ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=track');
});

app.post('/voter/services/book-blo-call', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const refType = asString(req.body.ref_type) === 'Form Reference' ? 'Form Reference' : 'EPIC';
  const refValue = asString(req.body.ref_value).slice(0, 50) || voter.voters_id;
  const callbackPhone = asString(req.body.callback_phone).slice(0, 20) || voter.phone;
  const preferredSlot = asString(req.body.preferred_slot).slice(0, 60) || '10:00 AM – 01:00 PM';
  const queryNote = asString(req.body.query_note).slice(0, 200);

  if (!refValue || !callbackPhone) {
    req.session.flashError = t(
      'বিএলও কল বুক করতে EPIC/আবেদন নম্বর এবং মোবাইল নম্বর প্রদান করুন।',
      'Please provide your EPIC/Reference number and mobile number to book a BLO callback.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=blo');
    return;
  }

  const refNo = `ECI-BLO-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'BLO_CALL_REQUEST',
    summary: `BLO Call Requested (${refType}: ${refValue}, Phone: ${callbackPhone}, Slot: ${preferredSlot})${queryNote ? ` — ${queryNote}` : ''}`,
    status: 'SUBMITTED',
    created_at: new Date().toISOString(),
  });
  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} booked BLO callback (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: callbackPhone,
    email: voter.email,
    eventType: 'BLO_CALL_REQUEST',
    subjectEn: 'BLO Callback Request Booked Successfully',
    subjectBn: 'বিএলও (BLO) কলব্যাক সফলভাবে বুক হয়েছে',
    messageEn: `Dear ${voter.firstname}, your BLO callback request for ${refValue} (${preferredSlot}) is confirmed. Your assigned Booth Level Officer will contact you.`,
    messageBn: `প্রিয় ${voter.firstname}, ${refValue}-এর জন্য আপনার বিএলও কলব্যাক (${preferredSlot}) নিশ্চিত হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();
  req.session.flashSuccess = `${t(
    `আপনার বিএলও (BLO) কলব্যাক অনুরোধ সফলভাবে বুক হয়েছে (Ref: ${refNo})। নির্ধারিত সময়ে বিএলও যোগাযোগ করবেন।`,
    `Your BLO callback request has been booked successfully (Ref: ${refNo}). Your assigned BLO will contact you shortly.`
  )} ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=track');
});

app.post('/voter/services/submit-grievance', requireVoterProfile, async (req: Request, res: Response) => {
  const voter = getVoterProfileFromSession(req)!;
  const t = res.locals.t as (bn: string, en: string) => string;

  const grievanceType = asString(req.body.grievance_type) === 'Suggestion' ? 'Suggestion' : 'Complaint';
  const category = asString(req.body.category).slice(0, 60) || 'Electoral Roll / EPIC';
  const subject = asString(req.body.subject).slice(0, 120);
  const description = asString(req.body.description).slice(0, 400);

  if (!subject || !description) {
    req.session.flashError = t(
      'অভিযোগ বা পরামর্শ নথিভুক্ত করতে বিষয় এবং বিস্তারিত বিবরণ লিখুন।',
      'Please enter both a subject and detailed description to submit your complaint or suggestion.'
    );
    saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=ngrs');
    return;
  }

  const refNo = `ECI-NGRS-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'NGRS_COMPLAINT',
    summary: `NGRS ${grievanceType} [${category}]: ${subject}`,
    status: 'IN_REVIEW',
    created_at: new Date().toISOString(),
  });
  logSecurityEvent(
    db,
    voter.id,
    'voter_self_service',
    `Voter ${voter.voters_id} registered NGRS ${grievanceType} (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'Voter-Services'
  );
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const dispatch = await dispatchLiveEventNotification(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    eventType: 'NGRS_COMPLAINT',
    subjectEn: `NGRS ${grievanceType} Registered Successfully`,
    subjectBn: `NGRS ${grievanceType === 'Suggestion' ? 'পরামর্শ' : 'অভিযোগ'} সফলভাবে নথিভুক্ত হয়েছে`,
    messageEn: `Dear ${voter.firstname}, your NGRS ${grievanceType.toLowerCase()} [${category}] ("${subject}") has been registered with ECI.`,
    messageBn: `প্রিয় ${voter.firstname}, আপনার NGRS ${grievanceType === 'Suggestion' ? 'পরামর্শ' : 'অভিযোগ'} ("${subject}") সফলভাবে নথিভুক্ত হয়েছে।`,
    refNo,
    lang: activeLang,
  });
  saveDatabase();
  req.session.flashSuccess = `${t(
    `জাতীয় অভিযোগ প্রতিকার ব্যবস্থায় (NGRS) আপনার ${grievanceType === 'Suggestion' ? 'পরামর্শ' : 'অভিযোগ'} নথিভুক্ত হয়েছে (Ref: ${refNo})।`,
    `Your ${grievanceType.toLowerCase()} has been registered in the National Grievance Redressal System (Ref: ${refNo}).`
  )} ${formatDispatchNote(dispatch, t)}`;
  saveSessionAndRedirect(req, res, '/voter/services/dashboard?tab=track');
});

function handleVoterServicesLogout(req: Request, res: Response): void {
  delete req.session.voterProfileId;
  saveSessionAndRedirect(req, res, '/voter/services/login');
}

app.post('/voter/services/logout', handleVoterServicesLogout);
app.get('/voter/services/logout', handleVoterServicesLogout);

app.post('/voter/login', async (req: Request, res: Response) => {
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const t = res.locals.t as (bn: string, en: string) => string;
  const scheduleState = getVotingScheduleState(db);
  if (!scheduleState.isOpen || !scheduleState.activeElection) {
    req.session.flashError = t(
      'নির্ধারিত সময়সূচী সক্রিয় না থাকায় বর্তমানে ভোটিং সিস্টেম বন্ধ রয়েছে।',
      'The voting system is currently OFF because no scheduled election window is active right now.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const votersId = asString(req.body.voters_id);
  const password = asString(req.body.password);

  const voter = db.voters.find(
    (v) => v.voters_id.toLowerCase() === votersId.toLowerCase()
  );
  if (!voter || !bcrypt.compareSync(password, voter.passwordHash)) {
    req.session.flashError = t(
      'ভুল ভোটার আইডি (EPIC) অথবা পাসওয়ার্ড। অনুগ্রহ করে আবার চেষ্টা করুন।',
      'Invalid Voter ID (EPIC) or password. Please try again.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (!voter.is_verified) {
    req.session.flashError = t(
      'আপনার KYC এখনো অনুমোদিত হয়নি। BLO/ERO ভেরিফিকেশনের জন্য অপেক্ষা করুন।',
      'Your KYC is not yet approved. Please await BLO/ERO verification.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (hasVoterVotedInElection(db, voter.id, scheduleState.activeElection.id)) {
    req.session.flashError = t(
      'আপনি ইতিমধ্যেই এই নির্বাচনে আপনার ভোট প্রদান করেছেন।',
      'You have already cast your vote in this election.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  delete req.session.pendingVoterBiometric;
  delete req.session.voterBiometricVerified;
  delete req.session.voterOtpVerified;

  const otpCode = generateSixDigitOtp();
  const dispatch = await dispatchLiveOtp(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    otpCode,
    purpose: 'OTP_EVM_LOGIN',
    voterName: `${voter.firstname} ${voter.lastname}`,
    lang: activeLang,
  });
  saveDatabase();

  req.session.pendingVoterOtp = {
    voterId: voter.id,
    epic: voter.voters_id,
    voterName: `${voter.firstname} ${voter.lastname}`,
    code: otpCode,
    mobileMasked: dispatch.sms.recipientMasked,
    emailMasked: dispatch.email.recipientMasked,
    smsStatus: dispatch.sms.status,
    emailStatus: dispatch.email.status,
    smsProvider: dispatch.sms.provider,
    emailProvider: dispatch.email.provider,
    anyLiveDelivered: dispatch.anyLiveDelivered,
    expiresAt: Date.now() + 5 * 60 * 1000,
  };
  saveSessionAndRedirect(req, res, '/voter/login');
});

app.post('/voter/resend-otp', async (req: Request, res: Response) => {
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const t = res.locals.t as (bn: string, en: string) => string;
  const pending = req.session.pendingVoterOtp;
  if (!pending) {
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }
  const voter = db.voters.find((v) => v.id === pending.voterId);
  if (!voter) {
    delete req.session.pendingVoterOtp;
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }
  const otpCode = generateSixDigitOtp();
  const dispatch = await dispatchLiveOtp(db, {
    voterId: voter.id,
    votersId: voter.voters_id,
    mobile: voter.phone,
    email: voter.email,
    otpCode,
    purpose: 'OTP_EVM_LOGIN',
    voterName: `${voter.firstname} ${voter.lastname}`,
    lang: activeLang,
  });
  saveDatabase();

  req.session.pendingVoterOtp = {
    ...pending,
    code: otpCode,
    mobileMasked: dispatch.sms.recipientMasked,
    emailMasked: dispatch.email.recipientMasked,
    smsStatus: dispatch.sms.status,
    emailStatus: dispatch.email.status,
    smsProvider: dispatch.sms.provider,
    emailProvider: dispatch.email.provider,
    anyLiveDelivered: dispatch.anyLiveDelivered,
    expiresAt: Date.now() + 5 * 60 * 1000,
  };
  req.session.flashSuccess = t(
    `নতুন ৬-অঙ্কের EVM OTP পাঠানো হয়েছে (${dispatch.sms.recipientMasked} ও ${dispatch.email.recipientMasked})।`,
    `A fresh 6-digit EVM OTP has been sent to ${dispatch.sms.recipientMasked} and ${dispatch.email.recipientMasked}.`
  );
  saveSessionAndRedirect(req, res, '/voter/login');
});

app.post('/voter/verify-otp', (req: Request, res: Response) => {
  const t = res.locals.t as (bn: string, en: string) => string;
  const scheduleState = getVotingScheduleState(db);
  if (!scheduleState.isOpen || !scheduleState.activeElection) {
    delete req.session.pendingVoterOtp;
    delete req.session.pendingVoterBiometric;
    req.session.flashError = t(
      'ভোটগ্রহণের নির্ধারিত সময়সূচী শেষ বা স্থগিত হয়েছে।',
      'The scheduled voting window is currently closed or paused.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const pending = req.session.pendingVoterOtp;
  const enteredOtp = asString(req.body.otp);

  if (!pending || Date.now() > pending.expiresAt) {
    delete req.session.pendingVoterOtp;
    req.session.flashError = t(
      'OTP সেশনের মেয়াদ শেষ হয়ে গেছে। অনুগ্রহ করে আবার লগইন করুন।',
      'OTP session expired. Please sign in again.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (enteredOtp !== pending.code) {
    req.session.flashError = t(
      'ভুল OTP কোড। অনুগ্রহ করে মোবাইল SMS বা ইমেইলে প্রাপ্ত সঠিক ৬-অঙ্কের কোড দিন।',
      'Invalid OTP code. Please enter the 6-digit verification code sent to your mobile SMS or email.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const voter = db.voters.find((v) => v.id === pending.voterId);
  if (!voter) {
    delete req.session.pendingVoterOtp;
    req.session.flashError = t('ভোটার তথ্য পাওয়া যায়নি।', 'Voter record not found.');
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  delete req.session.pendingVoterOtp;
  req.session.voterOtpVerified = true;

  // Step 3: Enforce Aadhaar-Linked Biometric Lock if enabled on voter profile
  const requiresBiometric = voter.biometric_lock_enabled !== false;
  if (requiresBiometric) {
    const last4 =
      voter.aadhaar_last4 ||
      normalizeAadhaarDigits(voter.aadhaar_number || '').slice(-4) ||
      '4829';
    req.session.pendingVoterBiometric = {
      voterId: voter.id,
      epic: voter.voters_id,
      voterName: `${voter.firstname} ${voter.lastname}`,
      maskedAadhaar: `XXXX-XXXX-${last4}`,
      aadhaarLast4: last4,
      challengeToken: crypto.randomBytes(16).toString('hex'),
    };
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  req.session.voterId = voter.id;
  req.session.voterBiometricVerified = true;
  db.voterLoginLogs.unshift({
    id: nextIdFor(db, 'voterLoginLogs'),
    voter_id: voter.id,
    voters_id: voter.voters_id,
    captured_photo: voter.photo || 'avatar-default.svg',
    distance_score: '0.212 (OTP Verified)',
    ip_address: getClientIp(req),
    login_time: new Date().toISOString(),
  });
  saveDatabase();
  saveSessionAndRedirect(req, res, '/ballot');
});

app.post('/voter/verify-biometric', (req: Request, res: Response) => {
  const t = res.locals.t as (bn: string, en: string) => string;
  const scheduleState = getVotingScheduleState(db);
  if (!scheduleState.isOpen || !scheduleState.activeElection) {
    delete req.session.pendingVoterBiometric;
    delete req.session.voterOtpVerified;
    req.session.flashError = t(
      'ভোটগ্রহণের নির্ধারিত সময়সূচী বন্ধ থাকায় ব্যালট আনলক করা যাবে না।',
      'Cannot unlock ballot because the scheduled voting window is currently OFF.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const pending = req.session.pendingVoterBiometric;
  if (!pending || !req.session.voterOtpVerified) {
    req.session.flashError = t(
      'সেশন মেয়াদোত্তীর্ণ হয়েছে। অনুগ্রহ করে পুনরায় লগইন ও OTP যাচাই করুন।',
      'Session expired. Please complete login and OTP verification again.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const submittedLast4 = normalizeAadhaarDigits(asString(req.body.aadhaar_last4));
  const biometricScanVerified = asString(req.body.biometric_scan_verified) === 'true';
  const challengeToken = asString(req.body.challenge_token);

  if (challengeToken !== pending.challengeToken) {
    req.session.flashError = t(
      'নিরাপত্তা চ্যালেঞ্জ টোকেন মেলেনি। অনুগ্রহ করে আবার চেষ্টা করুন।',
      'Security challenge token mismatch. Please try again.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (!biometricScanVerified) {
    req.session.flashError = t(
      'আধার বায়োমেট্রিক লক আনলক করতে আগে ফিঙ্গারপ্রিন্ট / বায়োমেট্রিক স্ক্যান সম্পন্ন করুন।',
      'Please complete the fingerprint / biometric scan before unlocking your ballot.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (submittedLast4 !== pending.aadhaarLast4) {
    req.session.flashError = t(
      'লিংক করা আধার কার্ডের শেষ ৪টি সংখ্যা মেলেনি। অনুগ্রহ করে সঠিক সংখ্যা দিন।',
      'Last 4 digits of your linked Aadhaar number did not match. Please try again.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const voter = db.voters.find((v) => v.id === pending.voterId);
  if (!voter) {
    delete req.session.pendingVoterBiometric;
    req.session.flashError = t('ভোটার তথ্য পাওয়া যায়নি।', 'Voter record not found.');
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  req.session.voterId = voter.id;
  req.session.voterOtpVerified = true;
  req.session.voterBiometricVerified = true;
  delete req.session.pendingVoterBiometric;

  db.voterLoginLogs.unshift({
    id: nextIdFor(db, 'voterLoginLogs'),
    voter_id: voter.id,
    voters_id: voter.voters_id,
    captured_photo: voter.photo || 'avatar-default.svg',
    distance_score: `0.118 (OTP + Aadhaar Biometric ${pending.maskedAadhaar} Verified)`,
    ip_address: getClientIp(req),
    login_time: new Date().toISOString(),
  });
  logSecurityEvent(
    db,
    voter.id,
    'voter',
    `Voter ${voter.voters_id} passed OTP + Aadhaar Biometric Lock (${pending.maskedAadhaar})`,
    getClientIp(req),
    req.headers['user-agent'] || 'EVM-Auth'
  );
  saveDatabase();
  saveSessionAndRedirect(req, res, '/ballot');
});

app.post('/voter/cancel-auth', (req: Request, res: Response) => {
  delete req.session.pendingVoterOtp;
  delete req.session.pendingVoterBiometric;
  delete req.session.voterId;
  delete req.session.voterOtpVerified;
  delete req.session.voterBiometricVerified;
  saveSessionAndRedirect(req, res, '/voter/login');
});

app.post('/voter/register', (req: Request, res: Response) => {
  const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const t = res.locals.t as (bn: string, en: string) => string;

  const uploader = uploadKyc.fields([
    { name: 'applicant_photo', maxCount: 1 },
    { name: 'dob_doc_upload', maxCount: 1 },
    { name: 'address_doc_upload', maxCount: 1 },
  ]);

  uploader(req, res, async (uploadErr?: unknown) => {
    const files = (req.files as Record<string, Express.Multer.File[]> | undefined) || {};
    if (uploadErr) {
      cleanupUploadedFiles(files);
      const errMsg =
        uploadErr instanceof Error && uploadErr.message === 'PHOTO_MUST_BE_IMAGE'
          ? t('পাসপোর্ট সাইজ ছবির জন্য কেবল JPG, PNG বা WEBP ফাইল আপলোড করুন।', 'Applicant photograph must be a JPG, PNG, or WEBP image.')
          : t('ডকুমেন্ট আপলোড ব্যর্থ হয়েছে। সর্বোচ্চ ৫ MB-এর মধ্যে JPG, PNG, WEBP বা PDF ফাইল আপলোড করুন।', 'Document upload failed. Please upload JPG, PNG, WEBP, or PDF files up to 5 MB.');
      req.session.flashError = errMsg;
      saveSessionAndRedirect(req, res, '/voter/register/new');
      return;
    }

    const state = asString(req.body.state).slice(0, 60) || 'West Bengal';
    const district = asString(req.body.district).slice(0, 60) || 'Kolkata';
    const constituency = asString(req.body.constituency).slice(0, 100);
    const firstname = asString(req.body.firstname).slice(0, 60);
    const lastname = asString(req.body.lastname).slice(0, 60);
    const firstnameBn = asString(req.body.firstname_bn).slice(0, 60);
    const lastnameBn = asString(req.body.lastname_bn).slice(0, 60);
    const gender = asString(req.body.gender).slice(0, 20) || 'Male';
    const dob = asString(req.body.dob).slice(0, 20);
    const birthPlace = asString(req.body.birth_place).slice(0, 80);
    const mobile = asString(req.body.mobile).slice(0, 20);
    const email = asString(req.body.email).slice(0, 120);
    const relativeType = asString(req.body.relative_type).slice(0, 30) || 'Father';
    const relativeName = asString(req.body.relative_name).slice(0, 80);
    const nid = asString(req.body.nid_number).slice(0, 40);
    const disabilityCategory = asString(req.body.disability_category).slice(0, 40) || 'None';
    const familyEpic = asString(req.body.family_epic).slice(0, 30);
    const houseNo = asString(req.body.house_no).slice(0, 40);
    const street = asString(req.body.street).slice(0, 120);
    const city = asString(req.body.city).slice(0, 80);
    const postOffice = asString(req.body.post_office).slice(0, 80);
    const tehsil = asString(req.body.tehsil).slice(0, 80);
    const pincode = asString(req.body.pincode).slice(0, 6);
    const residentSince = asString(req.body.resident_since).slice(0, 20);
    const dobDocType = asString(req.body.dob_doc_type).slice(0, 60) || 'Birth Certificate';
    const dobDocRef = asString(req.body.dob_doc_ref).slice(0, 80);
    const addressDocType = asString(req.body.address_doc_type).slice(0, 60) || 'Aadhaar Card';
    const addressDocRef = asString(req.body.address_doc_ref).slice(0, 80);
    const declarationPlace = asString(req.body.declaration_place).slice(0, 80) || city || district;
    const declarationDate = asString(req.body.declaration_date).slice(0, 20) || new Date().toISOString().slice(0, 10);
    const declarationAccepted = req.body.declaration_accepted === 'on' || req.body.declaration_accepted === 'true';

    const photoFile = files.applicant_photo?.[0];
    const dobFile = files.dob_doc_upload?.[0];
    const addrFile = files.address_doc_upload?.[0];

    const validation = validateForm6Submission(
      {
        state,
        district,
        firstname,
        lastname,
        gender,
        mobile,
        email,
        nidNumber: nid,
        dob,
        birthPlace,
        constituency,
        relativeType,
        relativeName,
        houseNo,
        street,
        city,
        postOffice,
        tehsil,
        pincode,
        residentSince,
        dobDocType,
        dobDocRef,
        addressDocType,
        addressDocRef,
        hasPhotoUpload: Boolean(photoFile),
        hasDobDocUpload: Boolean(dobFile),
        hasAddressDocUpload: Boolean(addrFile),
        declarationPlace,
        declarationDate,
        declarationAccepted,
      },
      activeLang
    );

    if (!validation.ok) {
      cleanupUploadedFiles(files);
      req.session.flashError = validation.message;
      saveSessionAndRedirect(req, res, '/voter/register/new');
      return;
    }

    const expectedCaptcha = req.session.form6Captcha;
    const submittedCaptcha = asString(req.body.captcha_input).toUpperCase();
    if (expectedCaptcha && submittedCaptcha !== expectedCaptcha.toUpperCase()) {
      cleanupUploadedFiles(files);
      req.session.flashError = t(
        'ক্যাপচা কোড মেলেনি। অনুগ্রহ করে প্রদর্শিত সঠিক ক্যাপচা কোডটি লিখুন।',
        'Captcha verification failed. Please enter the exact Captcha code shown in Section L.'
      );
      saveSessionAndRedirect(req, res, '/voter/register/new');
      return;
    }
    delete req.session.form6Captcha;
    delete req.session.form6ContactOtp;

    const refNo = `ECI-F6-2026-${Math.floor(1000 + Math.random() * 8999)}`;
    db.voterApplications.unshift({
      id: nextIdFor(db, 'voterApplications'),
      ref_no: refNo,
      voters_id: 'PENDING',
      firstname,
      lastname,
      firstname_bn: firstnameBn,
      lastname_bn: lastnameBn,
      dob,
      birth_place: birthPlace,
      mobile,
      phone: mobile,
      email,
      nid_number: normalizeAadhaarDigits(nid),
      gender,
      relative_type: relativeType,
      relative_name: relativeName,
      disability_category: disabilityCategory,
      family_epic: familyEpic,
      constituency,
      state,
      district,
      house_no: houseNo,
      street,
      city,
      post_office: postOffice,
      tehsil,
      pincode,
      resident_since: residentSince,
      photo: `/uploads/kyc/${photoFile!.filename}`,
      dob_doc_type: dobDocType,
      dob_doc_ref: dobDocRef,
      dob_doc_file: `/uploads/kyc/${dobFile!.filename}`,
      address_doc_type: addressDocType,
      address_doc_ref: addressDocRef,
      address_doc_file: `/uploads/kyc/${addrFile!.filename}`,
      declaration_place: declarationPlace,
      declaration_date: declarationDate,
      status: 'PENDING_BLO',
      is_verified: false,
      created_at: new Date().toISOString(),
    });

    logSecurityEvent(
      db,
      0,
      'voter_applicant',
      `New Form 6 submitted with mandatory KYC files — Ref: ${refNo} (${firstname} ${lastname}, ${constituency})`,
      getClientIp(req),
      req.headers['user-agent'] || 'Voter-Portal'
    );
    const dispatch = await dispatchLiveEventNotification(db, {
      votersId: refNo,
      mobile,
      email,
      eventType: 'FORM_6_SUBMITTED',
      subjectEn: 'Form 6 New Voter Application Submitted Successfully',
      subjectBn: 'ফর্ম ৬ — নতুন ভোটার আবেদন সফলভাবে জমা হয়েছে',
      messageEn: `Dear ${firstname} ${lastname}, your Form 6 New Voter Application for ${constituency} has been submitted with all mandatory KYC documents. BLO verification is underway.`,
      messageBn: `প্রিয় ${firstname} ${lastname}, ${constituency} কেন্দ্রের জন্য আপনার নতুন ভোটার আবেদন (ফর্ম ৬) ও নথিপত্র সফলভাবে জমা হয়েছে।`,
      refNo,
      lang: activeLang,
    });
    saveDatabase();

    req.session.lastForm6Receipt = {
      refNo,
      fullName: `${firstname} ${lastname}`,
      constituency,
      submittedAt: new Date().toISOString(),
      smsTarget: dispatch.sms.recipientMasked,
      emailTarget: dispatch.email.recipientMasked,
      smsStatus: dispatch.sms.status,
      emailStatus: dispatch.email.status,
    };
    req.session.flashSuccess = `${t(
      `Form 6 আবেদন ও বাধ্যতামূলক নথিপত্র সফলভাবে জমা ও ডেটাবেসে সংরক্ষিত হয়েছে! Reference No: ${refNo}`,
      `Form 6 application with mandatory documents submitted and saved to database! Reference No: ${refNo}`
    )} ${formatDispatchNote(dispatch, t)}`;
    saveSessionAndRedirect(req, res, '/voter/register/new');
  });
});

app.post('/voter/logout', (req: Request, res: Response) => {
  delete req.session.voterId;
  delete req.session.voterOtpVerified;
  delete req.session.voterBiometricVerified;
  delete req.session.pendingVoterOtp;
  delete req.session.pendingVoterBiometric;
  saveSessionAndRedirect(req, res, '/voter/login');
});

function renderBallot(req: Request, res: Response): void {
  const t = res.locals.t as (bn: string, en: string) => string;
  if (!req.session.voterId || !req.session.voterOtpVerified || !req.session.voterBiometricVerified) {
    req.session.flashError = t(
      'ইভিএম ব্যালট খুলতে অনুগ্রহ করে ভোটার লগইন, OTP এবং আধার বায়োমেট্রিক লক যাচাই সম্পন্ন করুন।',
      'Please complete Voter Login, OTP, and Aadhaar Biometric Lock verification to open the EVM ballot.'
    );
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const voter = db.voters.find((v) => v.id === req.session.voterId);
  if (!voter) {
    delete req.session.voterId;
    delete req.session.voterOtpVerified;
    delete req.session.voterBiometricVerified;
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const activeElection = getActiveLiveElection(db);
  if (!activeElection) {
    req.session.flashError = t(
      'নির্ধারিত ভোটগ্রহণের সময়সূচী বর্তমানে বন্ধ রয়েছে।',
      'The scheduled voting window is currently closed.'
    );
    delete req.session.voterId;
    delete req.session.voterOtpVerified;
    delete req.session.voterBiometricVerified;
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  if (hasVoterVotedInElection(db, voter.id, activeElection.id)) {
    req.session.flashError = t(
      'আপনি ইতিমধ্যেই এই নির্বাচনে ভোট দিয়েছেন।',
      'You have already voted in this election.'
    );
    delete req.session.voterId;
    delete req.session.voterOtpVerified;
    delete req.session.voterBiometricVerified;
    saveSessionAndRedirect(req, res, '/voter/login');
    return;
  }

  const constituency = voter.constituency || 'Kolkata North (AC-166)';
  const candidates = getCandidatesForConstituency(db, constituency);

  res.render('ballot_paper', {
    voter,
    activeElection,
    constituency,
    candidates,
  });
}

app.get('/ballot', renderBallot);
app.get('/ballot_paper.php', renderBallot);

app.post('/submit-vote', async (req: Request, res: Response) => {
  if (!req.session.voterId || !req.session.voterOtpVerified || !req.session.voterBiometricVerified) {
    res.status(401).json({ status: 'error', message: 'অনুমোদিত ভোটার সেশন পাওয়া যায়নি।' });
    return;
  }

  const voter = db.voters.find((v) => v.id === req.session.voterId);
  const candidateId = asInt(req.body.candidate_id);
  const activeElection = getActiveLiveElection(db);

  if (!voter || !activeElection) {
    res.status(400).json({ status: 'error', message: 'নির্বাচনের নির্ধারিত সময়সূচী বন্ধ রয়েছে অথবা ভোটার তথ্য বৈধ নয়।' });
    return;
  }

  const result = castEncryptedVote(db, {
    voterId: voter.id,
    candidateId,
    constituency: voter.constituency,
  });

  if (result.status === 'success' && result.block_hash && result.ballot_id) {
    req.session.lastVoteReceipt = {
      electionTitle: activeElection.title,
      constituency: voter.constituency,
      ballotId: result.ballot_id,
      blockHash: result.block_hash,
      timestamp: new Date().toISOString(),
    };
    delete req.session.voterId;
    delete req.session.voterOtpVerified;
    delete req.session.voterBiometricVerified;

    logSecurityEvent(
      db,
      voter.id,
      'voter',
      `Encrypted Ballot #${result.ballot_id} recorded in ${voter.constituency} (SHA-256 verified)`,
      getClientIp(req),
      req.headers['user-agent'] || 'EVM-Client'
    );
    const activeLang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
    await dispatchLiveEventNotification(db, {
      voterId: voter.id,
      votersId: voter.voters_id,
      mobile: voter.phone,
      email: voter.email,
      eventType: 'VOTE_CAST_RECEIPT',
      subjectEn: 'Digital EVM Vote Recorded Successfully',
      subjectBn: 'ডিজিটাল ইভিএম — আপনার ভোট সফলভাবে সংরক্ষিত হয়েছে',
      messageEn: `Dear ${voter.firstname}, your encrypted ballot (#${result.ballot_id}) for ${activeElection.title} (${voter.constituency}) has been sealed on the ECI audit ledger. Candidate choice remains strictly secret.`,
      messageBn: `প্রিয় ${voter.firstname}, ${activeElection.title} (${voter.constituency})-এ আপনার এনক্রিপ্টেড ব্যালট (#${result.ballot_id}) সফলভাবে সংরক্ষিত হয়েছে। আপনার ভোট সম্পূর্ণ গোপন রয়েছে।`,
      refNo: `BALLOT-${result.ballot_id}`,
      lang: activeLang,
    });
    saveDatabase();
    req.session.save(() => {
      res.json(result);
    });
    return;
  }

  res.json(result);
});

app.get('/vote-success', (req: Request, res: Response) => {
  const receipt = req.session.lastVoteReceipt;
  if (!receipt) {
    res.redirect('/');
    return;
  }
  res.render('vote_success', { receipt });
});

// ============================================================
// COMPATIBILITY JSON API ROUTES (/api/* and /api/*.php)
// ============================================================
function handleApiLogin(req: Request, res: Response): void {
  const votersId = asString(req.body.voters_id);
  const password = asString(req.body.password);
  const voter = db.voters.find((v) => v.voters_id.toLowerCase() === votersId.toLowerCase());

  if (!voter || !bcrypt.compareSync(password, voter.passwordHash)) {
    res.status(401).json({ status: 'error', message: 'Invalid Voter ID or Password' });
    return;
  }

  const activeElection = getActiveLiveElection(db);
  res.json({
    status: 'success',
    voter: {
      id: voter.id,
      voters_id: voter.voters_id,
      firstname: voter.firstname,
      lastname: voter.lastname,
      constituency: voter.constituency,
      is_verified: voter.is_verified,
      has_voted: activeElection ? hasVoterVotedInElection(db, voter.id, activeElection.id) : voter.has_voted,
    },
  });
}

function handleApiGetCandidates(req: Request, res: Response): void {
  const constituency = asString(req.query.constituency);
  const list = constituency
    ? getCandidatesForConstituency(db, constituency)
    : db.candidates;
  res.json({ status: 'success', candidates: list });
}

function handleApiCastVote(req: Request, res: Response): void {
  const voterId = asInt(req.body.voter_id);
  const candidateId = asInt(req.body.candidate_id);
  const constituency = asString(req.body.constituency) || undefined;

  const result = castEncryptedVote(db, { voterId, candidateId, constituency });
  res.status(result.status === 'success' ? 200 : 400).json(result);
}

app.post('/api/login', handleApiLogin);
app.post('/api/login.php', handleApiLogin);
app.get('/api/get_candidates', handleApiGetCandidates);
app.get('/api/get_candidates.php', handleApiGetCandidates);
app.post('/api/cast_vote', handleApiCastVote);
app.post('/api/cast_vote.php', handleApiCastVote);

// ============================================================
// OFFICIAL SIGN-IN ROLE SELECTOR, ADMIN AUTH & BLO AUTH ROUTES
// ============================================================
function renderOfficialPortalSelect(req: Request, res: Response): void {
  if (getAdminFromSession(req)) {
    res.redirect('/admin/home');
    return;
  }
  if (getBloFromSession(req)) {
    res.redirect('/blo/dashboard');
    return;
  }
  res.render('admin/portal_select', {
    electionTitle: db.electionTitle,
  });
}

function renderAdminLogin(req: Request, res: Response): void {
  if (getAdminFromSession(req)) {
    res.redirect('/admin/home');
    return;
  }
  const flash = consumeFlash(req);
  res.render('admin/login', {
    loginMode: 'admin',
    error: flash.error,
    success: flash.success,
  });
}

function renderBloLogin(req: Request, res: Response): void {
  if (getBloFromSession(req)) {
    res.redirect('/blo/dashboard');
    return;
  }
  const flash = consumeFlash(req);
  res.render('admin/login', {
    loginMode: 'blo',
    error: flash.error,
    success: flash.success,
  });
}

app.get('/admin', renderOfficialPortalSelect);
app.get('/admin/', renderOfficialPortalSelect);
app.get('/admin/index.php', renderOfficialPortalSelect);
app.get('/admin/login', renderAdminLogin);
app.get('/blo', renderBloLogin);
app.get('/blo/login', renderBloLogin);

app.post('/admin/login', (req: Request, res: Response) => {
  const username = asString(req.body.username);
  const password = asString(req.body.password);

  const admin = db.admins.find(
    (a) => a.username.toLowerCase() === username.toLowerCase()
  );
  if (!admin || !bcrypt.compareSync(password, admin.passwordHash)) {
    req.session.flashError = 'অ্যাডমিন ইউজারনেম অথবা পাসওয়ার্ড সঠিক নয়।';
    saveSessionAndRedirect(req, res, '/admin/login');
    return;
  }
  if (admin.role === 'blo') {
    req.session.flashError = 'এই অ্যাকাউন্টটি BLO কর্মকর্তার জন্য। অনুগ্রহ করে বিএলও লগইন (BLO Login) ব্যবহার করুন।';
    saveSessionAndRedirect(req, res, '/admin/login');
    return;
  }

  delete req.session.bloId;
  req.session.adminId = admin.id;
  logSecurityEvent(
    db,
    admin.id,
    admin.role,
    `Admin signed in: ${admin.username}`,
    getClientIp(req),
    req.headers['user-agent'] || 'Admin-Portal'
  );
  saveSessionAndRedirect(req, res, '/admin/home');
});

app.post('/blo/login', (req: Request, res: Response) => {
  const username = asString(req.body.username);
  const password = asString(req.body.password);

  const blo = db.admins.find(
    (a) => a.username.toLowerCase() === username.toLowerCase()
  );
  if (!blo || !bcrypt.compareSync(password, blo.passwordHash)) {
    req.session.flashError = 'বিএলও (BLO) ইউজারনেম অথবা পাসওয়ার্ড সঠিক নয়।';
    saveSessionAndRedirect(req, res, '/blo/login');
    return;
  }
  if (blo.role !== 'blo') {
    req.session.flashError = 'এই অ্যাকাউন্টটি BLO পোর্টালের জন্য নয়। অনুগ্রহ করে অ্যাডমিন লগইন ব্যবহার করুন।';
    saveSessionAndRedirect(req, res, '/blo/login');
    return;
  }

  delete req.session.adminId;
  req.session.bloId = blo.id;
  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO Officer signed in: ${blo.username}`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveSessionAndRedirect(req, res, '/blo/dashboard');
});

const ALLOWED_BLO_TABS = new Set([
  'overview',
  'checklist',
  'roll',
  'forms',
  'h2h',
  'facilities',
  'requests',
  'reports',
]);

function normalizeBloTab(raw: unknown): string {
  const val = asString(raw).toLowerCase();
  return ALLOWED_BLO_TABS.has(val) ? val : 'overview';
}

app.get('/blo/dashboard', requireBlo, (req: Request, res: Response) => {
  const activeTab = normalizeBloTab(req.query.tab);
  const stats = computeBloDashboardStats(db);
  const constituencies = getDistinctConstituencies(db);

  const rollFilters = {
    q: asString(req.query.q),
    gender: asString(req.query.gender) || 'all',
    constituency: asString(req.query.constituency) || 'all',
    aadhaar: asString(req.query.aadhaar) || 'all',
    rollStatus: asString(req.query.rollStatus) || 'ALL',
  };
  const filteredVoters = filterBloElectors(db.voters, rollFilters);

  const formFilter = asString(req.query.formFilter) || 'ALL';
  const households = groupVotersIntoHouseholds(db.voters, db.bloHouseholds);
  const unifiedTasks = buildUnifiedPendingTasks(
    db.voterApplications,
    db.voterServiceRequests,
    db.voters
  );
  const voterById = new Map<number, Voter>();
  for (const v of db.voters) voterById.set(v.id, v);

  const formServiceRequests = db.voterServiceRequests
    .filter((sr) => sr.request_type !== 'BLO_CALL_REQUEST' && sr.request_type !== 'NGRS_COMPLAINT')
    .filter((sr) => {
      if (formFilter === 'FORM_6A') return sr.request_type === 'FORM_6A_NRI';
      if (formFilter === 'FORM_6B') return sr.request_type === 'FORM_6B_AADHAAR_BIOMETRIC';
      if (formFilter === 'FORM_7') return sr.request_type === 'FORM_7_DELETION';
      if (formFilter === 'FORM_8')
        return sr.request_type === 'FORM_8_PROFILE' || sr.request_type === 'FORM_8_DOCUMENTS';
      return true;
    })
    .map((sr) => ({
      ...sr,
      voter: voterById.get(sr.voter_id) || null,
    }));

  const citizenRequests = db.voterServiceRequests
    .filter((sr) => sr.request_type === 'BLO_CALL_REQUEST' || sr.request_type === 'NGRS_COMPLAINT')
    .map((sr) => ({
      ...sr,
      voter: voterById.get(sr.voter_id) || null,
    }));

  const bloAuditLogs = db.auditLogs.filter((l) => l.user_role === 'blo').slice(0, 15);
  const selectedFormType = (['FORM_6', 'FORM_6A', 'FORM_6B', 'FORM_7', 'FORM_8'].includes(
    asString(req.query.formType).toUpperCase()
  )
    ? asString(req.query.formType).toUpperCase()
    : 'FORM_6') as BloQuickFormType;

  const selectedFacilityId = asInt(req.query.boothId) || db.bloFacilities[0]?.id || 1;
  const activeFacility =
    db.bloFacilities.find((f) => f.id === selectedFacilityId) || db.bloFacilities[0] || null;

  const statusOrder: Record<string, number> = {
    PENDING_BLO: 0,
    BLO_APPROVED: 1,
    ERO_APPROVED: 2,
    BLO_REJECTED: 3,
    ERO_REJECTED: 4,
  };
  const sortedApplications = [...db.voterApplications].sort((a, b) => {
    const diff = (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9);
    if (diff !== 0) return diff;
    return Date.parse(b.created_at) - Date.parse(a.created_at);
  });

  res.render('blo/dashboard', {
    activeTab,
    applications: sortedApplications,
    filteredVoters,
    allVoters: db.voters,
    rollFilters,
    formFilter,
    constituencies,
    households,
    unifiedTasks,
    formServiceRequests,
    citizenRequests,
    facilities: db.bloFacilities,
    activeFacility,
    bloAuditLogs,
    selectedFormType,
    prefill: {
      house_no: asString(req.query.prefillHouse),
      street: asString(req.query.prefillStreet),
      constituency: asString(req.query.prefillAC),
    },
    calculateAge: (dob?: string) => calculateAgeFromDob(dob),
    maskAadhaar: (raw?: string) => maskAadhaarNumber(raw),
    stats: {
      ...stats,
      total: db.voterApplications.length,
    },
  });
});

app.post('/blo/kyc-action', requireBlo, async (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const appId = asInt(req.body.id);
  const action = asString(req.body.action) === 'reject' ? 'reject' : 'approve';
  const returnTab = normalizeBloTab(req.body.return_tab || 'checklist');
  const bloRemarks = asString(req.body.blo_remarks).slice(0, 400);
  const bloGps = asString(req.body.blo_gps).slice(0, 80);
  const checklistOk =
    req.body.chk_address === 'on' && req.body.chk_age === 'on' && req.body.chk_docs === 'on';

  const targetApp = db.voterApplications.find((a) => a.id === appId);
  if (targetApp) {
    if (bloRemarks) targetApp.blo_remarks = bloRemarks;
    if (bloGps) targetApp.blo_gps = bloGps;
    if (checklistOk) targetApp.blo_checklist_verified = true;
  }

  // Strictly enforce Stage 1 (BLO) on the server regardless of client input
  const result = advanceKycApplication(db, appId, 'BLO', action, blo);
  if (result.ok) {
    if (targetApp) {
      await dispatchLiveEventNotification(db, {
        votersId: targetApp.ref_no,
        mobile: targetApp.mobile || targetApp.phone,
        email: targetApp.email,
        eventType: action === 'approve' ? 'KYC_BLO_APPROVED' : 'KYC_BLO_REJECTED',
        subjectEn:
          action === 'approve'
            ? 'Form 6 Verified by BLO — Forwarded to ERO'
            : 'Form 6 Application Update from BLO',
        subjectBn:
          action === 'approve'
            ? 'ফর্ম ৬ — বিএলও যাচাই সম্পন্ন, ইআরও-তে প্রেরিত'
            : 'ফর্ম ৬ আবেদন সংক্রান্ত বিএলও আপডেট',
        messageEn:
          action === 'approve'
            ? `Dear ${targetApp.firstname}, your Form 6 (${targetApp.ref_no}) has passed Stage-1 BLO verification and is now forwarded to the ERO for final EPIC generation.`
            : `Dear ${targetApp.firstname}, your Form 6 (${targetApp.ref_no}) could not be approved at BLO verification. Please review your documents and reapply.`,
        messageBn:
          action === 'approve'
            ? `প্রিয় ${targetApp.firstname}, আপনার ফর্ম ৬ (${targetApp.ref_no}) বিএলও যাচাইয়ে অনুমোদিত হয়ে চূড়ান্ত EPIC তৈরির জন্য ইআরও-র কাছে পাঠানো হয়েছে।`
            : `প্রিয় ${targetApp.firstname}, আপনার ফর্ম ৬ (${targetApp.ref_no}) বিএলও যাচাইয়ে অনুমোদিত হয়নি।`,
        refNo: targetApp.ref_no,
        lang: res.locals.lang === 'en' ? 'en' : 'bn',
      });
    }
    saveDatabase();
    req.session.flashSuccess = result.message;
  } else {
    req.session.flashError = result.message;
  }
  saveSessionAndRedirect(req, res, `/blo/dashboard?tab=${encodeURIComponent(returnTab)}`);
});

app.post('/blo/service-action', requireBlo, async (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const reqId = asInt(req.body.id);
  const nextStatusRaw = asString(req.body.status).toUpperCase();
  const returnTab = normalizeBloTab(req.body.return_tab || 'checklist');
  const remarks = asString(req.body.blo_remarks).slice(0, 300);

  const allowedStatuses: VoterServiceRequest['status'][] = ['IN_REVIEW', 'VERIFIED', 'COMPLETED'];
  if (!allowedStatuses.includes(nextStatusRaw as VoterServiceRequest['status'])) {
    req.session.flashError = res.locals.t('অবৈধ স্ট্যাটাস নির্বাচন করা হয়েছে।', 'Invalid status selected.');
    saveSessionAndRedirect(req, res, `/blo/dashboard?tab=${encodeURIComponent(returnTab)}`);
    return;
  }

  const target = db.voterServiceRequests.find((sr) => sr.id === reqId);
  if (!target) {
    req.session.flashError = res.locals.t('অনুরোধটি খুঁজে পাওয়া যায়নি।', 'Service request not found.');
    saveSessionAndRedirect(req, res, `/blo/dashboard?tab=${encodeURIComponent(returnTab)}`);
    return;
  }

  target.status = nextStatusRaw as VoterServiceRequest['status'];
  if (remarks) target.blo_remarks = remarks;

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO updated ${target.request_type} (${target.ref_no}) to ${target.status}${remarks ? ` — ${remarks}` : ''}`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );

  const voter = db.voters.find((v) => v.id === target.voter_id || v.voters_id === target.voters_id);
  if (voter) {
    await dispatchLiveEventNotification(db, {
      voterId: voter.id,
      votersId: voter.voters_id,
      mobile: voter.phone,
      email: voter.email,
      eventType: target.request_type,
      subjectEn: `BLO Update on ${target.ref_no}: ${target.status}`,
      subjectBn: `${target.ref_no} — বিএলও আপডেট (${target.status})`,
      messageEn: `Dear ${voter.firstname}, your request ${target.ref_no} has been marked ${target.status} by your Booth Level Officer.${remarks ? ` Remarks: ${remarks}` : ''}`,
      messageBn: `প্রিয় ${voter.firstname}, আপনার অনুরোধ ${target.ref_no} বিএলও কর্তৃক ${target.status} হিসেবে আপডেট করা হয়েছে।`,
      refNo: target.ref_no,
      lang: res.locals.lang === 'en' ? 'en' : 'bn',
    });
  }

  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `অনুরোধ ${target.ref_no} সফলভাবে ${target.status} হিসেবে আপডেট হয়েছে।`,
    `Request ${target.ref_no} updated to ${target.status}.`
  );
  saveSessionAndRedirect(req, res, `/blo/dashboard?tab=${encodeURIComponent(returnTab)}`);
});

app.post('/blo/link-aadhaar', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const voterId = asInt(req.body.voter_id);
  const aadhaarDigits = normalizeAadhaarDigits(asString(req.body.aadhaar_number));

  const voter = db.voters.find((v) => v.id === voterId);
  if (!voter) {
    req.session.flashError = res.locals.t('ভোটার খুঁজে পাওয়া যায়নি।', 'Voter record not found.');
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
    return;
  }
  if (aadhaarDigits.length !== 12) {
    req.session.flashError = res.locals.t(
      'Form 6B আধার লিঙ্ক করার জন্য সঠিক ১২-অঙ্কের আধার নম্বর দিন।',
      'Please enter a valid 12-digit Aadhaar number for Form 6B seeding.'
    );
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
    return;
  }

  voter.aadhaar_number = aadhaarDigits;
  voter.aadhaar_last4 = aadhaarDigits.slice(-4);
  voter.biometric_lock_enabled = true;
  voter.updated_at = new Date().toISOString();

  const refNo = `ECI-6B-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: voter.id,
    voters_id: voter.voters_id,
    request_type: 'FORM_6B_AADHAAR_BIOMETRIC',
    summary: `BLO Form 6B Aadhaar seeding verified (${maskAadhaarNumber(aadhaarDigits)})`,
    status: 'VERIFIED',
    blo_remarks: `Seeded by BLO ${blo.username}`,
    created_at: new Date().toISOString(),
  });

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO linked Aadhaar (Form 6B) for voter ${voter.voters_id} (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `${voter.firstname} ${voter.lastname} (${voter.voters_id})-এর আধার সফলভাবে যুক্ত হয়েছে (${refNo})।`,
    `Aadhaar linked via Form 6B for ${voter.firstname} ${voter.lastname} (${refNo}).`
  );
  saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
});

app.post('/blo/mark-asd', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const voterId = asInt(req.body.voter_id);
  const nextRollStatus = asString(req.body.roll_status).toUpperCase() as RollStatus;
  const isPwd = req.body.is_pwd === 'on' || req.body.is_pwd === '1';
  const remark = asString(req.body.remark).slice(0, 240);

  const allowedRollStatuses: RollStatus[] = ['ACTIVE', 'ABSENT', 'SHIFTED', 'EXPIRED'];
  if (!allowedRollStatuses.includes(nextRollStatus)) {
    req.session.flashError = res.locals.t('অবৈধ ভোটার স্ট্যাটাস।', 'Invalid elector roll status.');
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
    return;
  }

  const voter = db.voters.find((v) => v.id === voterId);
  if (!voter) {
    req.session.flashError = res.locals.t('ভোটার খুঁজে পাওয়া যায়নি।', 'Voter record not found.');
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
    return;
  }

  voter.roll_status = nextRollStatus;
  voter.is_pwd = isPwd;
  voter.updated_at = new Date().toISOString();

  if (nextRollStatus !== 'ACTIVE') {
    const refNo = `ECI-F7-2026-${Math.floor(1000 + Math.random() * 8999)}`;
    db.voterServiceRequests.unshift({
      id: nextIdFor(db, 'voterServiceRequests'),
      ref_no: refNo,
      voter_id: voter.id,
      voters_id: voter.voters_id,
      request_type: 'FORM_7_DELETION',
      summary: `BLO ASD Field Tag: Marked ${nextRollStatus}${remark ? ` — ${remark}` : ''}`,
      status: 'VERIFIED',
      blo_remarks: remark || `Tagged ${nextRollStatus} during BLO field roll audit`,
      created_at: new Date().toISOString(),
    });
  }

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO updated elector ${voter.voters_id} roll status to ${nextRollStatus} (PwD=${isPwd})`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `${voter.firstname} ${voter.lastname}-এর রোল স্ট্যাটাস ${nextRollStatus} হিসেবে সংরক্ষিত হয়েছে।`,
    `Elector ${voter.firstname} ${voter.lastname} roll status updated to ${nextRollStatus}.`
  );
  saveSessionAndRedirect(req, res, '/blo/dashboard?tab=roll');
});

app.post('/blo/submit-form', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const lang: AppLang = res.locals.lang === 'en' ? 'en' : 'bn';
  const formType = asString(req.body.form_type).toUpperCase() as BloQuickFormType;

  const validation = validateBloQuickForm(
    {
      form_type: formType,
      firstname: asString(req.body.firstname),
      lastname: asString(req.body.lastname),
      firstname_bn: asString(req.body.firstname_bn),
      lastname_bn: asString(req.body.lastname_bn),
      dob: asString(req.body.dob),
      gender: asString(req.body.gender),
      mobile: asString(req.body.mobile),
      email: asString(req.body.email),
      aadhaar: asString(req.body.aadhaar),
      relative_type: asString(req.body.relative_type),
      relative_name: asString(req.body.relative_name),
      constituency: asString(req.body.constituency),
      house_no: asString(req.body.house_no),
      street: asString(req.body.street),
      city: asString(req.body.city),
      post_office: asString(req.body.post_office),
      pincode: asString(req.body.pincode),
      epic_no: asString(req.body.epic_no),
      passport_no: asString(req.body.passport_no),
      reason_or_detail: asString(req.body.reason_or_detail),
    },
    lang
  );

  if (!validation.ok) {
    req.session.flashError = validation.message;
    saveSessionAndRedirect(req, res, `/blo/dashboard?tab=forms&formType=${encodeURIComponent(formType)}`);
    return;
  }

  const nowIso = new Date().toISOString();

  if (formType === 'FORM_6') {
    const refNo = `ECI-F6-2026-${Math.floor(1000 + Math.random() * 8999)}`;
    const aadhaarDigits = normalizeAadhaarDigits(asString(req.body.aadhaar));
    const gender = asString(req.body.gender) || 'Male';
    const preVerified = req.body.blo_preverify === 'on';
    const newAppId = nextIdFor(db, 'voterApplications');
    db.voterApplications.unshift({
      id: newAppId,
      ref_no: refNo,
      voters_id: 'PENDING',
      firstname: asString(req.body.firstname),
      lastname: asString(req.body.lastname),
      firstname_bn: asString(req.body.firstname_bn),
      lastname_bn: asString(req.body.lastname_bn),
      dob: asString(req.body.dob),
      mobile: asString(req.body.mobile),
      phone: asString(req.body.mobile),
      email: asString(req.body.email) || 'citizen@eci.local',
      nid_number: `AADHAAR-${aadhaarDigits.slice(0, 4)}-${aadhaarDigits.slice(4, 8)}-${aadhaarDigits.slice(8, 12)}`,
      gender,
      relative_type: asString(req.body.relative_type) || 'Father',
      relative_name: asString(req.body.relative_name),
      constituency: asString(req.body.constituency) || 'Kolkata North (AC-166)',
      state: 'West Bengal',
      district: asString(req.body.city) || 'Kolkata',
      house_no: asString(req.body.house_no),
      street: asString(req.body.street),
      city: asString(req.body.city) || 'Kolkata',
      post_office: asString(req.body.post_office) || 'Head PO',
      pincode: asString(req.body.pincode),
      photo: gender.toLowerCase() === 'female' ? 'avatar-woman.svg' : 'avatar-man.svg',
      dob_doc_type: 'Birth Certificate',
      dob_doc_ref: `BLO-DOB-${newAppId}`,
      dob_doc_file: 'doc-birth.svg',
      address_doc_type: 'Aadhaar Card',
      address_doc_ref: maskAadhaarNumber(aadhaarDigits),
      address_doc_file: 'doc-address.svg',
      blo_remarks: preVerified
        ? `Submitted & field-verified on spot by BLO ${blo.username}`
        : `Submitted via BLO App by ${blo.username}`,
      blo_checklist_verified: preVerified,
      status: preVerified ? 'BLO_APPROVED' : 'PENDING_BLO',
      is_verified: false,
      created_at: nowIso,
    });

    logSecurityEvent(
      db,
      blo.id,
      blo.role,
      `BLO filed Form 6 (${refNo}) on behalf of ${asString(req.body.firstname)} ${asString(req.body.lastname)}`,
      getClientIp(req),
      req.headers['user-agent'] || 'BLO-Portal'
    );
    saveDatabase();
    req.session.flashSuccess = res.locals.t(
      `Form 6 সফলভাবে জমা হয়েছে (Ref: ${refNo})।`,
      `Form 6 submitted successfully on behalf of citizen (Ref: ${refNo}).`
    );
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=checklist');
    return;
  }

  const epicInput = asString(req.body.epic_no).toUpperCase();
  const matchedVoter = epicInput
    ? db.voters.find((v) => v.voters_id.toUpperCase() === epicInput)
    : undefined;

  let reqType: VoterServiceRequest['request_type'] = 'FORM_8_PROFILE';
  let refPrefix = 'ECI-F8';
  let summary = '';

  if (formType === 'FORM_6A') {
    reqType = 'FORM_6A_NRI';
    refPrefix = 'ECI-6A';
    summary = `BLO Form 6A (NRI): ${asString(req.body.firstname)} ${asString(req.body.lastname)} · Passport ${asString(req.body.passport_no)} · ${asString(req.body.constituency)}`;
  } else if (formType === 'FORM_6B') {
    reqType = 'FORM_6B_AADHAAR_BIOMETRIC';
    refPrefix = 'ECI-6B';
    const digits = normalizeAadhaarDigits(asString(req.body.aadhaar));
    summary = `BLO Form 6B Aadhaar seeding (${maskAadhaarNumber(digits)}) for ${epicInput}`;
    if (matchedVoter) {
      matchedVoter.aadhaar_number = digits;
      matchedVoter.aadhaar_last4 = digits.slice(-4);
      matchedVoter.biometric_lock_enabled = true;
      matchedVoter.updated_at = nowIso;
    }
  } else if (formType === 'FORM_7') {
    reqType = 'FORM_7_DELETION';
    refPrefix = 'ECI-F7';
    summary = `BLO Form 7 Deletion/Objection (${epicInput}): ${asString(req.body.reason_or_detail)}`;
  } else {
    reqType = 'FORM_8_PROFILE';
    refPrefix = 'ECI-F8';
    summary = `BLO Form 8 Correction/Shifting (${epicInput}): ${asString(req.body.reason_or_detail)}`;
  }

  const refNo = `${refPrefix}-2026-${Math.floor(1000 + Math.random() * 8999)}`;
  db.voterServiceRequests.unshift({
    id: nextIdFor(db, 'voterServiceRequests'),
    ref_no: refNo,
    voter_id: matchedVoter?.id ?? 0,
    voters_id: matchedVoter?.voters_id ?? (epicInput || 'NRI-APPLICANT'),
    request_type: reqType,
    summary,
    status: formType === 'FORM_6B' && matchedVoter ? 'VERIFIED' : 'SUBMITTED',
    blo_remarks: `Filed via BLO App (${blo.username})`,
    created_at: nowIso,
  });

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO submitted ${formType} (${refNo})`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `${formType.replace('_', ' ')} সফলভাবে জমা হয়েছে (Ref: ${refNo})।`,
    `${formType.replace('_', ' ')} submitted successfully (Ref: ${refNo}).`
  );
  saveSessionAndRedirect(req, res, '/blo/dashboard?tab=checklist');
});

app.post('/blo/h2h-verify', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const houseNo = asString(req.body.house_no);
  const street = asString(req.body.street);
  const constituency = asString(req.body.constituency);
  const houseKey = asString(req.body.house_key) || normalizeHouseKey(constituency, houseNo, street);
  const verified = asString(req.body.verified) !== '0';
  const gps = asString(req.body.gps).slice(0, 80);
  const remarks = asString(req.body.remarks).slice(0, 300);

  if (!houseKey || !houseNo) {
    req.session.flashError = res.locals.t('বাড়ির তথ্য সঠিক নয়।', 'Invalid household details.');
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=h2h');
    return;
  }

  const existing = db.bloHouseholds.find((h) => h.house_key === houseKey);
  const nowIso = new Date().toISOString();
  if (existing) {
    existing.verified = verified;
    existing.verified_by = verified ? blo.username : undefined;
    existing.verified_at = verified ? nowIso : undefined;
    if (gps) existing.gps = gps;
    if (remarks) existing.remarks = remarks;
  } else {
    db.bloHouseholds.push({
      house_key: houseKey,
      house_no: houseNo,
      street,
      constituency,
      verified,
      verified_by: verified ? blo.username : undefined,
      verified_at: verified ? nowIso : undefined,
      gps: gps || undefined,
      remarks: remarks || undefined,
    });
  }

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO H2H Survey: House ${houseNo}, ${street} marked ${verified ? 'VERIFIED' : 'PENDING'}`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `বাড়ি নং ${houseNo} (${street})-এর H2H সার্ভে আপডেট হয়েছে।`,
    `House No. ${houseNo} (${street}) H2H survey status updated.`
  );
  saveSessionAndRedirect(req, res, '/blo/dashboard?tab=h2h');
});

app.post('/blo/facilities', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const facilityId = asInt(req.body.facility_id);
  const fac = db.bloFacilities.find((f) => f.id === facilityId);
  if (!fac) {
    req.session.flashError = res.locals.t('পোলিং স্টেশন খুঁজে পাওয়া যায়নি।', 'Polling station not found.');
    saveSessionAndRedirect(req, res, '/blo/dashboard?tab=facilities');
    return;
  }

  const lat = asString(req.body.latitude).slice(0, 24);
  const lng = asString(req.body.longitude).slice(0, 24);
  if (lat && (Number.isNaN(Number(lat)) || Number(lat) < -90 || Number(lat) > 90)) {
    req.session.flashError = res.locals.t('বৈধ অক্ষাংশ (Latitude) দিন।', 'Please provide a valid latitude (-90 to 90).');
    saveSessionAndRedirect(req, res, `/blo/dashboard?tab=facilities&boothId=${fac.id}`);
    return;
  }
  if (lng && (Number.isNaN(Number(lng)) || Number(lng) < -180 || Number(lng) > 180)) {
    req.session.flashError = res.locals.t('বৈধ দ্রাঘিমাংশ (Longitude) দিন।', 'Please provide a valid longitude (-180 to 180).');
    saveSessionAndRedirect(req, res, `/blo/dashboard?tab=facilities&boothId=${fac.id}`);
    return;
  }

  fac.ramp = req.body.ramp === 'on';
  fac.drinking_water = req.body.drinking_water === 'on';
  fac.separate_toilets = req.body.separate_toilets === 'on';
  fac.electricity = req.body.electricity === 'on';
  fac.furniture = req.body.furniture === 'on';
  fac.signage = req.body.signage === 'on';
  fac.wheelchair = req.body.wheelchair === 'on';
  fac.mobile_network = req.body.mobile_network === 'on';
  if (lat) fac.latitude = lat;
  if (lng) fac.longitude = lng;
  fac.police_station_name = asString(req.body.police_station_name).slice(0, 120) || fac.police_station_name;
  fac.police_distance_km = asString(req.body.police_distance_km).slice(0, 12) || fac.police_distance_km;
  fac.hospital_name = asString(req.body.hospital_name).slice(0, 120) || fac.hospital_name;
  fac.hospital_distance_km = asString(req.body.hospital_distance_km).slice(0, 12) || fac.hospital_distance_km;
  fac.remarks = asString(req.body.remarks).slice(0, 400);
  fac.updated_at = new Date().toISOString();
  fac.updated_by = blo.username;

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO updated AMF/EMF facilities for ${fac.part_no} (${fac.polling_station})`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  saveDatabase();
  req.session.flashSuccess = res.locals.t(
    `${fac.part_no} (${fac.polling_station})-এর AMF/EMF তথ্য সফলভাবে সংরক্ষিত হয়েছে।`,
    `AMF/EMF polling station checklist saved for ${fac.part_no} (${fac.polling_station}).`
  );
  saveSessionAndRedirect(req, res, `/blo/dashboard?tab=facilities&boothId=${fac.id}`);
});

app.get('/blo/export/:reportType', requireBlo, (req: Request, res: Response) => {
  const blo = getBloFromSession(req)!;
  const reportType = asString(req.params.reportType).toLowerCase();

  let filename = 'eci-blo-report.csv';
  let csv = '';

  if (reportType === 'electoral-roll') {
    filename = 'eci-blo-electoral-roll.csv';
    csv = buildBloCsv(
      ['EPIC No', 'Name', 'Gender', 'DOB', 'Mobile', 'Constituency', 'Part No', 'House No', 'Street', 'Aadhaar Linked', 'Roll Status', 'PwD'],
      db.voters.map((v) => [
        v.voters_id,
        `${v.firstname} ${v.lastname}`,
        v.gender || '',
        v.dob || '',
        v.phone,
        v.constituency,
        v.part_no || '',
        v.house_no || '',
        v.street || '',
        v.aadhaar_last4 ? `XXXX-XXXX-${v.aadhaar_last4}` : 'Not Linked',
        v.roll_status || 'ACTIVE',
        v.is_pwd ? 'Yes' : 'No',
      ])
    );
  } else if (reportType === 'applications') {
    filename = 'eci-blo-form6-applications.csv';
    csv = buildBloCsv(
      ['Ref No', 'Applicant Name', 'Mobile', 'Constituency', 'House & Street', 'Status', 'BLO GPS', 'BLO Remarks', 'Submitted At'],
      db.voterApplications.map((a) => [
        a.ref_no,
        `${a.firstname} ${a.lastname}`,
        a.mobile,
        a.constituency,
        `${a.house_no}, ${a.street}`,
        a.status,
        a.blo_gps || '',
        a.blo_remarks || '',
        a.created_at,
      ])
    );
  } else if (reportType === 'h2h-survey') {
    filename = 'eci-blo-h2h-survey.csv';
    const households = groupVotersIntoHouseholds(db.voters, db.bloHouseholds);
    csv = buildBloCsv(
      ['House No', 'Street', 'Constituency', 'Family Members Count', 'Members (EPIC)', 'H2H Status', 'Verified By', 'GPS', 'Remarks'],
      households.map((h) => [
        h.house_no,
        h.street,
        h.constituency,
        h.members.length,
        h.members.map((m) => `${m.firstname} ${m.lastname} (${m.voters_id})`).join('; '),
        h.verified ? 'VERIFIED' : 'PENDING',
        h.verified_by || '',
        h.gps || '',
        h.remarks || '',
      ])
    );
  } else if (reportType === 'asd-list') {
    filename = 'eci-blo-asd-list.csv';
    const asd = db.voters.filter((v) => (v.roll_status || 'ACTIVE') !== 'ACTIVE');
    csv = buildBloCsv(
      ['EPIC No', 'Name', 'Constituency', 'House No', 'Street', 'ASD Category', 'Mobile'],
      asd.map((v) => [
        v.voters_id,
        `${v.firstname} ${v.lastname}`,
        v.constituency,
        v.house_no || '',
        v.street || '',
        v.roll_status || 'ACTIVE',
        v.phone,
      ])
    );
  } else {
    res.status(404).send('Unknown report type');
    return;
  }

  logSecurityEvent(
    db,
    blo.id,
    blo.role,
    `BLO exported CSV report: ${filename}`,
    getClientIp(req),
    req.headers['user-agent'] || 'BLO-Portal'
  );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.send(csv);
});

function handleBloLogout(req: Request, res: Response): void {
  const blo = getBloFromSession(req);
  if (blo) {
    logSecurityEvent(
      db,
      blo.id,
      blo.role,
      `BLO Officer signed out: ${blo.username}`,
      getClientIp(req),
      req.headers['user-agent'] || 'BLO-Portal'
    );
  }
  delete req.session.bloId;
  saveSessionAndRedirect(req, res, '/admin');
}

app.get('/blo/logout', handleBloLogout);
app.post('/blo/logout', handleBloLogout);

function handleAdminLogout(req: Request, res: Response): void {
  const admin = getAdminFromSession(req);
  if (admin) {
    logSecurityEvent(
      db,
      admin.id,
      admin.role,
      `Admin signed out: ${admin.username}`,
      getClientIp(req),
      req.headers['user-agent'] || 'Admin-Portal'
    );
  }
  delete req.session.adminId;
  saveSessionAndRedirect(req, res, '/admin');
}

app.get('/admin/logout', handleAdminLogout);
app.post('/admin/logout', handleAdminLogout);

// ============================================================
// ADMIN DASHBOARD & ANALYTICS
// ============================================================
function renderAdminHome(_req: Request, res: Response): void {
  const activeElection = getActiveLiveElection(db);
  const constituencies = getDistinctConstituencies(db);

  const constituencyStats = constituencies.map((cn) => {
    const votersInCn = db.voters.filter((v) => v.constituency === cn);
    const votedCount = votersInCn.filter((v) =>
      activeElection ? hasVoterVotedInElection(db, v.id, activeElection.id) : v.has_voted
    ).length;
    const pct = votersInCn.length > 0 ? Math.round((votedCount / votersInCn.length) * 100) : 0;
    return {
      constituency: cn,
      total: votersInCn.length,
      voted: votedCount,
      pct,
    };
  });

  const pendingApps = db.voterApplications.filter(
    (a) => a.status === 'PENDING_BLO' || a.status === 'BLO_APPROVED'
  ).length;

  res.render('admin/home', {
    activeElection,
    stats: {
      positions: db.positions.length,
      candidates: db.candidates.length,
      voters: db.voters.length,
      votersVoted: db.encryptedBallots.length,
      pendingApps,
    },
    constituencyStats,
    recentLogs: db.auditLogs.slice(0, 6),
  });
}

app.get('/admin/home', requireAdmin, renderAdminHome);
app.get('/admin/home.php', requireAdmin, renderAdminHome);

// ============================================================
// ADMIN PROFILE & ELECTION TITLE CONFIG
// ============================================================
app.post('/admin/profile-update', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const username = asString(req.body.username);
  const firstname = asString(req.body.firstname);
  const lastname = asString(req.body.lastname);
  const newPass = asString(req.body.password);

  if (username) admin.username = username;
  if (firstname) admin.firstname = firstname;
  if (lastname) admin.lastname = lastname;
  if (newPass.length >= 4) {
    admin.passwordHash = bcrypt.hashSync(newPass, 8);
  }

  logSecurityEvent(db, admin.id, admin.role, `Updated admin profile for ${admin.username}`, getClientIp(req));
  req.session.flashSuccess = 'Admin profile updated successfully.';
  res.redirect('/admin/home');
});

app.post('/admin/config-save', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const title = asString(req.body.title);
  if (title) {
    db.electionTitle = title;
    logSecurityEvent(db, admin.id, admin.role, `Updated election title to "${title}"`, getClientIp(req));
    req.session.flashSuccess = 'Election title updated successfully.';
  }
  res.redirect('/admin/home');
});

// ============================================================
// VOTER MANAGEMENT (BLO/ERO KYC, APPROVAL, REGISTRY, TRACKING)
// ============================================================
app.get('/admin/kyc-workflow', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/kyc_workflow', {
    applications: db.voterApplications,
  });
});

app.post('/admin/kyc-workflow-action', requireAdmin, async (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const appId = asInt(req.body.id);
  const stage = asString(req.body.stage) === 'ERO' ? 'ERO' : 'BLO';
  const action = asString(req.body.action) === 'reject' ? 'reject' : 'approve';
  const targetApp = db.voterApplications.find((a) => a.id === appId);

  const result = advanceKycApplication(db, appId, stage, action, admin);
  if (result.ok) {
    if (targetApp) {
      const generatedEpic = result.generatedEpic || targetApp.epic_no || targetApp.voters_id;
      await dispatchLiveEventNotification(db, {
        votersId: generatedEpic || targetApp.ref_no,
        mobile: targetApp.mobile || targetApp.phone,
        email: targetApp.email,
        eventType: stage === 'ERO' && action === 'approve' ? 'KYC_ERO_APPROVED' : `KYC_${stage}_${action.toUpperCase()}`,
        subjectEn:
          stage === 'ERO' && action === 'approve'
            ? `Congratulations! Your Voter EPIC (${generatedEpic}) is Generated`
            : `Form 6 ${stage} Verification Update`,
        subjectBn:
          stage === 'ERO' && action === 'approve'
            ? `অভিনন্দন! আপনার ভোটার EPIC (${generatedEpic}) তৈরি হয়েছে`
            : `ফর্ম ৬ — ${stage} ভেরিফিকেশন আপডেট`,
        messageEn:
          stage === 'ERO' && action === 'approve'
            ? `Dear ${targetApp.firstname}, your Form 6 (${targetApp.ref_no}) has been approved by ERO. Your official Voter EPIC ID is ${generatedEpic}.`
            : action === 'approve'
              ? `Dear ${targetApp.firstname}, your Form 6 (${targetApp.ref_no}) passed ${stage} verification.`
              : `Dear ${targetApp.firstname}, your Form 6 (${targetApp.ref_no}) was not approved at ${stage} stage.`,
        messageBn:
          stage === 'ERO' && action === 'approve'
            ? `প্রিয় ${targetApp.firstname}, আপনার ফর্ম ৬ (${targetApp.ref_no}) ইআরও কর্তৃক চূড়ান্ত অনুমোদিত হয়েছে। আপনার অফিসিয়াল EPIC নম্বর: ${generatedEpic}।`
            : action === 'approve'
              ? `প্রিয় ${targetApp.firstname}, আপনার ফর্ম ৬ (${targetApp.ref_no}) ${stage} যাচাইয়ে অনুমোদিত হয়েছে।`
              : `প্রিয় ${targetApp.firstname}, আপনার ফর্ম ৬ (${targetApp.ref_no}) ${stage} পর্যায়ে অনুমোদিত হয়নি।`,
        refNo: targetApp.ref_no,
        lang: res.locals.lang === 'en' ? 'en' : 'bn',
      });
    }
    saveDatabase();
    req.session.flashSuccess = result.message;
  } else {
    req.session.flashError = result.message;
  }
  res.redirect('/admin/kyc-workflow');
});

app.get('/admin/voter-approval', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/voter_approval', {
    voters: db.voters,
  });
});

app.post('/admin/voter-verify-action', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  const action = asString(req.body.action);
  const idx = db.voters.findIndex((v) => v.id === id);

  if (idx === -1) {
    req.session.flashError = 'Voter record not found.';
    res.redirect('/admin/voter-approval');
    return;
  }

  const voter = db.voters[idx];
  if (action === 'approve') {
    voter.is_verified = true;
    logSecurityEvent(db, admin.id, admin.role, `Approved KYC for voter ${voter.voters_id}`, getClientIp(req));
    req.session.flashSuccess = `Voter ${voter.voters_id} verified successfully.`;
  } else if (action === 'revoke') {
    voter.is_verified = false;
    logSecurityEvent(db, admin.id, admin.role, `Revoked KYC for voter ${voter.voters_id}`, getClientIp(req));
    req.session.flashSuccess = `KYC verification revoked for ${voter.voters_id}.`;
  } else if (action === 'delete') {
    db.voters.splice(idx, 1);
    logSecurityEvent(db, admin.id, admin.role, `Deleted voter ${voter.voters_id}`, getClientIp(req));
    req.session.flashSuccess = `Voter ${voter.voters_id} deleted from registry.`;
  }
  res.redirect('/admin/voter-approval');
});

app.get('/admin/voters', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/voters', {
    voters: db.voters,
    constituencies: getDistinctConstituencies(db),
  });
});

app.post('/admin/voters-add', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const firstname = asString(req.body.firstname);
  const lastname = asString(req.body.lastname);
  const phone = asString(req.body.phone) || '9830000000';
  const constituency = asString(req.body.constituency) || 'Kolkata North (AC-166)';
  const password = asString(req.body.password) || '123456';

  if (!firstname || !lastname) {
    req.session.flashError = 'First name and last name are required.';
    res.redirect('/admin/voters');
    return;
  }

  const epic = `WB/${Math.floor(10 + Math.random() * 89)}/${Math.floor(100 + Math.random() * 899)}/${Math.floor(100000 + Math.random() * 899999)}`;
  db.voters.unshift({
    id: nextIdFor(db, 'voters'),
    voters_id: epic,
    passwordHash: bcrypt.hashSync(password, 8),
    plainDemoPassword: password,
    firstname,
    lastname,
    photo: 'avatar-default.svg',
    phone,
    constituency,
    is_verified: true,
    has_voted: false,
  });

  logSecurityEvent(db, admin.id, admin.role, `Manually added voter ${epic} (${firstname} ${lastname})`, getClientIp(req));
  req.session.flashSuccess = `Voter added successfully with EPIC: ${epic}`;
  res.redirect('/admin/voters');
});

app.post('/admin/voters-delete', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  const idx = db.voters.findIndex((v) => v.id === id);
  if (idx !== -1) {
    const removed = db.voters.splice(idx, 1)[0];
    logSecurityEvent(db, admin.id, admin.role, `Deleted voter ${removed.voters_id}`, getClientIp(req));
    req.session.flashSuccess = `Deleted voter ${removed.voters_id}.`;
  }
  res.redirect('/admin/voters');
});

app.get('/admin/voter-tracking', requireAdmin, (_req: Request, res: Response) => {
  const activeElection = getActiveLiveElection(db);
  const verifiedVoters = db.voters.filter((v) => v.is_verified);
  const totalVerified = verifiedVoters.length;
  const totalVoted = verifiedVoters.filter((v) =>
    activeElection ? hasVoterVotedInElection(db, v.id, activeElection.id) : v.has_voted
  ).length;
  const remainingVoters = Math.max(0, totalVerified - totalVoted);
  const turnoutPercent = totalVerified > 0 ? Math.round((totalVoted / totalVerified) * 100) : 0;

  res.render('admin/voter_tracking', {
    voters: db.voters.map((v) => ({
      ...v,
      has_voted: activeElection ? hasVoterVotedInElection(db, v.id, activeElection.id) : v.has_voted,
    })),
    totalVerified,
    totalVoted,
    remainingVoters,
    turnoutPercent,
  });
});

// ============================================================
// ELECTIONS, POSITIONS, CANDIDATES, BALLOT ORDER
// ============================================================
app.get('/admin/election-schedule', requireAdmin, (_req: Request, res: Response) => {
  const scheduleState = getVotingScheduleState(db);
  const now = new Date();
  const electionRows = db.elections.map((e) => ({
    ...e,
    inWindow: isElectionWithinWindow(e, now),
    isUpcoming: Date.parse(e.start_time) > now.getTime(),
    isExpired: Date.parse(e.end_time) < now.getTime(),
  }));
  res.render('admin/election_schedule', {
    elections: electionRows,
    scheduleState,
  });
});

app.post('/admin/election-action', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const action = asString(req.body.action);

  if (action === 'create') {
    const title = asString(req.body.title);
    const startRaw = asString(req.body.start_time) || new Date().toISOString();
    const endRaw = asString(req.body.end_time) || new Date(Date.now() + 8 * 3600 * 1000).toISOString();
    const rawStatus = asString(req.body.status);
    const status: ElectionStatus = rawStatus === 'live' ? 'live' : 'scheduled';

    const startDate = new Date(startRaw);
    const endDate = new Date(endRaw);
    if (!title || Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime()) || endDate <= startDate) {
      req.session.flashError = 'Valid election title and time schedule (End Time after Start Time) are required.';
      res.redirect('/admin/election-schedule');
      return;
    }

    db.elections.unshift({
      id: nextIdFor(db, 'elections'),
      title,
      start_time: startDate.toISOString(),
      end_time: endDate.toISOString(),
      status,
      is_encrypted: true,
    });
    logSecurityEvent(db, admin.id, admin.role, `Created scheduled election "${title}" (${status})`, getClientIp(req));
    saveDatabase();
    req.session.flashSuccess = `Election "${title}" scheduled and saved to database.`;
  } else if (action === 'update_schedule') {
    const id = asInt(req.body.id);
    const startRaw = asString(req.body.start_time);
    const endRaw = asString(req.body.end_time);
    const rawStatus = asString(req.body.status) as ElectionStatus;
    const allowed: ElectionStatus[] = ['scheduled', 'live', 'paused', 'completed'];
    const election = db.elections.find((e) => e.id === id);

    const startDate = new Date(startRaw);
    const endDate = new Date(endRaw);
    if (!election || Number.isNaN(startDate.getTime()) || Number.isNaN(endDate.getTime()) || endDate <= startDate) {
      req.session.flashError = 'Please provide a valid Start Time and End Time (End must be after Start).';
      res.redirect('/admin/election-schedule');
      return;
    }

    election.start_time = startDate.toISOString();
    election.end_time = endDate.toISOString();
    if (allowed.includes(rawStatus)) {
      election.status = rawStatus;
    }
    logSecurityEvent(
      db,
      admin.id,
      admin.role,
      `Updated schedule for "${election.title}" (${election.start_time} → ${election.end_time}, ${election.status})`,
      getClientIp(req)
    );
    saveDatabase();
    req.session.flashSuccess = `Schedule updated for "${election.title}". Voting opens strictly during the configured time window.`;
  } else if (action === 'activate_now') {
    const id = asInt(req.body.id);
    const election = db.elections.find((e) => e.id === id);
    if (election) {
      election.start_time = new Date(Date.now() - 5 * 60 * 1000).toISOString();
      election.end_time = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString();
      election.status = 'live';
      logSecurityEvent(db, admin.id, admin.role, `Activated 8-hour live polling window for "${election.title}"`, getClientIp(req));
      saveDatabase();
      req.session.flashSuccess = `Polling window for "${election.title}" is now ACTIVE for the next 8 hours.`;
    }
  } else if (action === 'set_status') {
    const id = asInt(req.body.id);
    const status = asString(req.body.status) as ElectionStatus;
    const allowed: ElectionStatus[] = ['scheduled', 'live', 'paused', 'completed'];
    const election = db.elections.find((e) => e.id === id);
    if (election && allowed.includes(status)) {
      election.status = status;
      logSecurityEvent(db, admin.id, admin.role, `Changed election #${id} status to ${status}`, getClientIp(req));
      saveDatabase();
      req.session.flashSuccess = `Election "${election.title}" is now ${status.toUpperCase()}.`;
    }
  } else if (action === 'delete') {
    const id = asInt(req.body.id);
    const idx = db.elections.findIndex((e) => e.id === id);
    if (idx !== -1) {
      const removed = db.elections.splice(idx, 1)[0];
      logSecurityEvent(db, admin.id, admin.role, `Deleted election "${removed.title}"`, getClientIp(req));
      saveDatabase();
      req.session.flashSuccess = `Election "${removed.title}" deleted.`;
    }
  }

  res.redirect('/admin/election-schedule');
});

app.get('/admin/positions', requireAdmin, (_req: Request, res: Response) => {
  const ordered = [...db.positions].sort((a, b) => a.priority - b.priority);
  res.render('admin/positions', { positions: ordered });
});

app.post('/admin/positions-add', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const description = asString(req.body.description);
  const maxVote = Math.max(1, asInt(req.body.max_vote) || 1);
  if (!description) {
    req.session.flashError = 'Position description is required.';
    res.redirect('/admin/positions');
    return;
  }
  const maxPriority = db.positions.reduce((m, p) => Math.max(m, p.priority), 0);
  db.positions.push({
    id: nextIdFor(db, 'positions'),
    description,
    max_vote: maxVote,
    priority: maxPriority + 1,
  });
  logSecurityEvent(db, admin.id, admin.role, `Added position "${description}"`, getClientIp(req));
  req.session.flashSuccess = `Position "${description}" added successfully.`;
  res.redirect('/admin/positions');
});

app.post('/admin/positions-edit', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  const pos = db.positions.find((p) => p.id === id);
  if (pos) {
    pos.description = asString(req.body.description) || pos.description;
    pos.max_vote = Math.max(1, asInt(req.body.max_vote) || pos.max_vote);
    logSecurityEvent(db, admin.id, admin.role, `Updated position #${id}`, getClientIp(req));
    req.session.flashSuccess = 'Position updated successfully.';
  }
  res.redirect('/admin/positions');
});

app.post('/admin/positions-delete', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  const idx = db.positions.findIndex((p) => p.id === id);
  if (idx !== -1) {
    const removed = db.positions.splice(idx, 1)[0];
    logSecurityEvent(db, admin.id, admin.role, `Deleted position "${removed.description}"`, getClientIp(req));
    req.session.flashSuccess = `Position "${removed.description}" deleted.`;
  }
  res.redirect('/admin/positions');
});

app.get('/admin/candidates', requireAdmin, (_req: Request, res: Response) => {
  const positionMap: Record<number, string> = {};
  for (const p of db.positions) {
    positionMap[p.id] = p.description;
  }
  res.render('admin/candidates', {
    candidates: db.candidates,
    positions: db.positions,
    positionMap,
    constituencies: getDistinctConstituencies(db),
  });
});

app.post('/admin/candidates-add', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const firstname = asString(req.body.firstname);
  const lastname = asString(req.body.lastname);
  const positionId = asInt(req.body.position_id) || db.positions[0]?.id || 1;
  const constituency = asString(req.body.constituency) || 'Kolkata North (AC-166)';
  const symbol = asString(req.body.symbol) || 'symbol-star.svg';
  const platform = asString(req.body.platform) || 'Independent Candidate';

  if (!firstname || !lastname) {
    req.session.flashError = 'Candidate name is required.';
    res.redirect('/admin/candidates');
    return;
  }

  db.candidates.push({
    id: nextIdFor(db, 'candidates'),
    position_id: positionId,
    firstname,
    lastname,
    photo: 'avatar-cand1.svg',
    symbol,
    platform,
    constituency,
  });
  logSecurityEvent(db, admin.id, admin.role, `Added candidate ${firstname} ${lastname} (${constituency})`, getClientIp(req));
  req.session.flashSuccess = `Candidate ${firstname} ${lastname} added successfully.`;
  res.redirect('/admin/candidates');
});

app.post('/admin/candidates-edit', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  const cand = db.candidates.find((c) => c.id === id);
  if (cand) {
    cand.firstname = asString(req.body.firstname) || cand.firstname;
    cand.lastname = asString(req.body.lastname) || cand.lastname;
    cand.position_id = asInt(req.body.position_id) || cand.position_id;
    cand.constituency = asString(req.body.constituency) || cand.constituency;
    cand.platform = asString(req.body.platform) || cand.platform;
    logSecurityEvent(db, admin.id, admin.role, `Updated candidate #${id}`, getClientIp(req));
    req.session.flashSuccess = 'Candidate updated successfully.';
  }
  res.redirect('/admin/candidates');
});

app.post('/admin/candidates-delete', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const id = asInt(req.body.id);
  if (id === 999) {
    req.session.flashError = 'NOTA option cannot be deleted.';
    res.redirect('/admin/candidates');
    return;
  }
  const idx = db.candidates.findIndex((c) => c.id === id);
  if (idx !== -1) {
    const removed = db.candidates.splice(idx, 1)[0];
    logSecurityEvent(db, admin.id, admin.role, `Deleted candidate ${removed.firstname} ${removed.lastname}`, getClientIp(req));
    req.session.flashSuccess = 'Candidate deleted successfully.';
  }
  res.redirect('/admin/candidates');
});

app.get('/admin/ballot', requireAdmin, (_req: Request, res: Response) => {
  const positions = [...db.positions].sort((a, b) => a.priority - b.priority);
  const candidatesByPos: Record<number, typeof db.candidates> = {};
  for (const pos of positions) {
    candidatesByPos[pos.id] = db.candidates.filter((c) => c.position_id === pos.id);
  }
  res.render('admin/ballot', { positions, candidatesByPos });
});

app.post('/admin/ballot-up', requireAdmin, (req: Request, res: Response) => {
  const id = asInt(req.body.id);
  const result = movePositionPriority(db, id, 'up');
  if (result.error) {
    req.session.flashError = result.message || 'Cannot move position up.';
  } else {
    req.session.flashSuccess = 'Ballot position moved up.';
  }
  res.redirect('/admin/ballot');
});

app.post('/admin/ballot-down', requireAdmin, (req: Request, res: Response) => {
  const id = asInt(req.body.id);
  const result = movePositionPriority(db, id, 'down');
  if (result.error) {
    req.session.flashError = result.message || 'Cannot move position down.';
  } else {
    req.session.flashSuccess = 'Ballot position moved down.';
  }
  res.redirect('/admin/ballot');
});

// ============================================================
// SECURITY & CONTROL (RBAC, 2FA, KILL SWITCH)
// ============================================================
app.get('/admin/rbac-roles', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/rbac_roles', { admins: db.admins });
});

app.post('/admin/rbac-action', requireAdmin, (req: Request, res: Response) => {
  const currentAdmin = getAdminFromSession(req)!;
  const targetId = asInt(req.body.id);
  const newRole = asString(req.body.role) as AdminRole;
  const allowed: AdminRole[] = ['super_admin', 'election_officer', 'auditor', 'blo'];
  const target = db.admins.find((a) => a.id === targetId);

  if (target && allowed.includes(newRole)) {
    target.role = newRole;
    logSecurityEvent(
      db,
      currentAdmin.id,
      currentAdmin.role,
      `Changed RBAC role of ${target.username} to ${newRole}`,
      getClientIp(req)
    );
    req.session.flashSuccess = `Updated role of ${target.username} to ${newRole.toUpperCase()}.`;
  }
  res.redirect('/admin/rbac-roles');
});

app.get('/admin/two-factor', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/two_factor');
});

app.post('/admin/two-factor-action', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const action = asString(req.body.action);
  if (action === 'enable') {
    admin.two_factor_secret = `ECI-TOTP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    logSecurityEvent(db, admin.id, admin.role, `Enabled 2FA/MFA for ${admin.username}`, getClientIp(req));
    req.session.flashSuccess = '2FA / MFA protection enabled for your administrator account.';
  } else if (action === 'disable') {
    admin.two_factor_secret = null;
    logSecurityEvent(db, admin.id, admin.role, `Disabled 2FA/MFA for ${admin.username}`, getClientIp(req));
    req.session.flashSuccess = '2FA / MFA protection disabled.';
  }
  res.redirect('/admin/two-factor');
});

app.get('/admin/kill-switch', requireAdmin, (_req: Request, res: Response) => {
  const liveCount = db.elections.filter((e) => e.status === 'live').length;
  res.render('admin/kill_switch', {
    liveCount,
    isFrozen: liveCount === 0,
  });
});

app.post('/admin/kill-switch-action', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const action = asString(req.body.action);

  if (action === 'freeze') {
    let affected = 0;
    for (const el of db.elections) {
      if (el.status === 'live') {
        el.status = 'paused';
        affected++;
      }
    }
    logSecurityEvent(
      db,
      admin.id,
      admin.role,
      `ACTIVATED EMERGENCY KILL SWITCH — Paused ${affected} live election(s)`,
      getClientIp(req)
    );
    req.session.flashSuccess = `Emergency Freeze activated! ${affected} live election(s) paused immediately.`;
  } else if (action === 'resume') {
    let affected = 0;
    for (const el of db.elections) {
      if (el.status === 'paused') {
        el.status = 'live';
        affected++;
      }
    }
    logSecurityEvent(
      db,
      admin.id,
      admin.role,
      `DEACTIVATED KILL SWITCH — Resumed ${affected} paused election(s)`,
      getClientIp(req)
    );
    req.session.flashSuccess = `Polling resumed! ${affected} election(s) restored to LIVE status.`;
  }

  res.redirect('/admin/kill-switch');
});

// ============================================================
// AUDIT & BLOCKCHAIN LEDGER
// ============================================================
app.get('/admin/voter-face-logs', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/voter_face_logs', { faceLogs: db.voterLoginLogs });
});

app.get('/admin/audit-logs', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/audit_logs', { auditLogs: db.auditLogs });
});

app.get('/admin/blockchain-ledger', requireAdmin, (_req: Request, res: Response) => {
  const blocks = [...db.encryptedBallots]
    .sort((a, b) => b.id - a.id)
    .map((b) => {
      const expected = computeBlockHash(b.encrypted_vote_payload, b.constituency);
      return {
        ...b,
        verified: expected === b.block_hash,
      };
    });

  const tamperedCount = blocks.filter((b) => !b.verified).length;
  res.render('admin/blockchain_ledger', { blocks, tamperedCount });
});

// ============================================================
// RESULTS & VAULT (TALLY ENCRYPTED VOTES, VOTES, DECRYPT VAULT)
// ============================================================
function renderTallyEncryptedVotes(req: Request, res: Response): void {
  const constituencies = getDistinctConstituencies(db);
  const selectedElectionId = asInt(req.query.election_id) || db.elections[0]?.id || 1;
  const selectedConstituency =
    asString(req.query.constituency) || constituencies[0] || 'Kolkata North (AC-166)';

  const tally = tallyEncryptedVotes(db, selectedElectionId, selectedConstituency);

  res.render('admin/tally_encrypted_votes', {
    elections: db.elections,
    constituencies,
    selectedElectionId,
    selectedConstituency,
    tally,
  });
}

app.get('/admin/tally-encrypted-votes', requireAdmin, renderTallyEncryptedVotes);
app.get('/admin/tally_encrypted_votes.php', requireAdmin, renderTallyEncryptedVotes);

app.get('/admin/votes', requireAdmin, (_req: Request, res: Response) => {
  const posMap = new Map(db.positions.map((p) => [p.id, p.description]));
  const candMap = new Map(db.candidates.map((c) => [c.id, `${c.firstname} ${c.lastname}`]));

  const voteRows = [...db.votes]
    .sort((a, b) => b.id - a.id)
    .map((v) => ({
      id: v.id,
      positionName: posMap.get(v.position_id) || 'General',
      candidateName: candMap.get(v.candidate_id) || `Candidate #${v.candidate_id}`,
      voterEpic: v.voter_epic,
      timestamp: v.timestamp,
    }));

  res.render('admin/votes', { voteRows });
});

app.post('/admin/votes-reset', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  db.votes.length = 0;
  db.encryptedBallots.length = 0;
  db.voterElectionHistory.length = 0;
  for (const v of db.voters) {
    v.has_voted = false;
  }
  logSecurityEvent(db, admin.id, admin.role, 'RESET ALL VOTES & ENCRYPTED BALLOTS', getClientIp(req));
  req.session.flashSuccess = 'All votes and encrypted ballots have been reset.';
  res.redirect('/admin/votes');
});

app.get('/admin/decrypt-vault', requireAdmin, (_req: Request, res: Response) => {
  res.render('admin/decrypt_vault', { elections: db.elections });
});

app.post('/admin/decrypt-action', requireAdmin, (req: Request, res: Response) => {
  const admin = getAdminFromSession(req)!;
  const electionId = asInt(req.body.election_id);
  const masterKey = asString(req.body.master_key);

  const result = unlockBallotVault(db, electionId, masterKey, admin);
  if (result.ok) {
    req.session.flashSuccess = result.message;
  } else {
    req.session.flashError = result.message;
  }
  res.redirect('/admin/decrypt-vault');
});

// Fallback 404
app.use((_req: Request, res: Response) => {
  res.status(404).send('Page not found — return to <a href="/">ECI Digital EVM Portal</a> or <a href="/admin">Admin Portal</a>.');
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`ECI Digital EVM & Voting System listening on http://0.0.0.0:${PORT}`);
});
