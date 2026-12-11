import nodemailer from 'nodemailer';
import { nextIdFor } from './electionLogic';
import type {
  NotificationChannel,
  NotificationDeliveryStatus,
  NotificationLog,
  VotingStore,
} from './types';
import type { AppLang } from './i18n';

export interface NormalizedPhone {
  raw: string;
  e164: string;
  national10: string;
  valid: boolean;
}

export interface ChannelDispatchResult {
  channel: NotificationChannel;
  attempted: boolean;
  recipientMasked: string;
  status: NotificationDeliveryStatus;
  provider: string;
  providerMessageId?: string;
  errorDetail?: string;
}

export interface MultiChannelDispatchSummary {
  sms: ChannelDispatchResult;
  email: ChannelDispatchResult;
  anyLiveDelivered: boolean;
  smsConfigured: boolean;
  emailConfigured: boolean;
}

export function normalizeMobileNumber(input: string | undefined): NormalizedPhone {
  const raw = (input || '').trim();
  const digits = raw.replace(/\D/g, '');
  if (digits.length === 10) {
    return { raw, e164: `+91${digits}`, national10: digits, valid: true };
  }
  if (digits.length === 12 && digits.startsWith('91')) {
    return { raw, e164: `+${digits}`, national10: digits.slice(2), valid: true };
  }
  if (digits.length >= 10 && digits.length <= 15) {
    return {
      raw,
      e164: raw.startsWith('+') ? `+${digits}` : `+${digits}`,
      national10: digits.slice(-10),
      valid: true,
    };
  }
  return { raw, e164: '', national10: '', valid: false };
}

export function maskPhoneNumber(input: string | undefined): string {
  const norm = normalizeMobileNumber(input);
  if (!norm.valid) return 'Not provided';
  const last4 = norm.national10.slice(-4);
  return `+91 ••••••${last4}`;
}

export function maskEmailAddress(input: string | undefined): string {
  const clean = (input || '').trim();
  const at = clean.indexOf('@');
  if (at <= 0 || at === clean.length - 1) return 'Not provided';
  const local = clean.slice(0, at);
  const domain = clean.slice(at + 1);
  const prefix = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${prefix}***@${domain}`;
}

export function isValidEmailAddress(input: string | undefined): boolean {
  const clean = (input || '').trim();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean);
}

export function getGatewayStatus(): {
  smsConfigured: boolean;
  smsProvider: string;
  emailConfigured: boolean;
  emailProvider: string;
} {
  const hasTwilio = Boolean(
    process.env.TWILIO_ACCOUNT_SID &&
      process.env.TWILIO_AUTH_TOKEN &&
      process.env.TWILIO_FROM_NUMBER
  );
  const hasFast2Sms = Boolean(process.env.FAST2SMS_API_KEY);
  const hasSmtp = Boolean(
    process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS
  );
  const hasResend = Boolean(process.env.RESEND_API_KEY);

  return {
    smsConfigured: hasTwilio || hasFast2Sms,
    smsProvider: hasTwilio
      ? 'Twilio Live SMS'
      : hasFast2Sms
        ? 'Fast2SMS Live India'
        : 'Local Dispatch (Set TWILIO_* or FAST2SMS_API_KEY)',
    emailConfigured: hasSmtp || hasResend,
    emailProvider: hasSmtp
      ? 'SMTP Live Email'
      : hasResend
        ? 'Resend Live Email'
        : 'Local Dispatch (Set SMTP_* or RESEND_API_KEY)',
  };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

async function sendLiveSmsRaw(phoneInput: string | undefined, messageBody: string): Promise<ChannelDispatchResult> {
  const norm = normalizeMobileNumber(phoneInput);
  const masked = maskPhoneNumber(phoneInput);
  if (!norm.valid) {
    return {
      channel: 'SMS',
      attempted: false,
      recipientMasked: masked,
      status: 'LOCAL_DISPATCH',
      provider: 'No Valid Mobile Number',
      errorDetail: 'Mobile number missing or invalid format.',
    };
  }

  const twilioSid = process.env.TWILIO_ACCOUNT_SID?.trim();
  const twilioToken = process.env.TWILIO_AUTH_TOKEN?.trim();
  const twilioFrom = process.env.TWILIO_FROM_NUMBER?.trim();

  if (twilioSid && twilioToken && twilioFrom) {
    try {
      const params = new URLSearchParams({
        To: norm.e164,
        From: twilioFrom,
        Body: messageBody,
      });
      const authHeader = Buffer.from(`${twilioSid}:${twilioToken}`).toString('base64');
      const resp = await fetch(
        `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(twilioSid)}/Messages.json`,
        {
          method: 'POST',
          headers: {
            Authorization: `Basic ${authHeader}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: params.toString(),
          signal: AbortSignal.timeout(10000),
        }
      );
      const data = (await resp.json().catch(() => ({}))) as { sid?: string; message?: string };
      if (resp.ok) {
        return {
          channel: 'SMS',
          attempted: true,
          recipientMasked: masked,
          status: 'DELIVERED_LIVE',
          provider: 'Twilio Live SMS',
          providerMessageId: data.sid,
        };
      }
      return {
        channel: 'SMS',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Twilio Live SMS',
        errorDetail: data.message || `HTTP ${resp.status}`,
      };
    } catch (err) {
      return {
        channel: 'SMS',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Twilio Live SMS',
        errorDetail: err instanceof Error ? err.message : 'SMS network error',
      };
    }
  }

  const fast2SmsKey = process.env.FAST2SMS_API_KEY?.trim();
  if (fast2SmsKey) {
    try {
      const resp = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: {
          authorization: fast2SmsKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          route: 'q',
          message: messageBody,
          language: 'english',
          flash: 0,
          numbers: norm.national10,
        }),
        signal: AbortSignal.timeout(10000),
      });
      const data = (await resp.json().catch(() => ({}))) as {
        return?: boolean;
        request_id?: string;
        message?: string | string[];
      };
      if (resp.ok && data.return !== false) {
        return {
          channel: 'SMS',
          attempted: true,
          recipientMasked: masked,
          status: 'DELIVERED_LIVE',
          provider: 'Fast2SMS Live India',
          providerMessageId: data.request_id,
        };
      }
      const errMsg = Array.isArray(data.message) ? data.message.join(', ') : data.message;
      return {
        channel: 'SMS',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Fast2SMS Live India',
        errorDetail: errMsg || `HTTP ${resp.status}`,
      };
    } catch (err) {
      return {
        channel: 'SMS',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Fast2SMS Live India',
        errorDetail: err instanceof Error ? err.message : 'Fast2SMS network error',
      };
    }
  }

  return {
    channel: 'SMS',
    attempted: true,
    recipientMasked: masked,
    status: 'LOCAL_DISPATCH',
    provider: 'ECI SMS Gateway (Outbox)',
  };
}

function buildOfficialEmailHtml(subject: string, textBody: string, refNo?: string): string {
  const safeSubject = escapeHtml(subject);
  const safeBody = escapeHtml(textBody).replace(/\n/g, '<br>');
  const safeRef = refNo ? escapeHtml(refNo) : '';
  return `<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#f1f5f9;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;">
    <div style="height:5px;background:linear-gradient(90deg,#f97316 33%,#ffffff 33%,#ffffff 66%,#16a34a 66%);"></div>
    <div style="background:#1e3a8a;color:#ffffff;padding:18px 22px;">
      <div style="font-size:12px;letter-spacing:0.06em;opacity:0.85;">ELECTION COMMISSION OF INDIA · CITIZEN SERVICE PORTAL</div>
      <h2 style="margin:6px 0 0;font-size:18px;">${safeSubject}</h2>
    </div>
    <div style="padding:22px;font-size:14px;line-height:1.65;color:#1e293b;">
      <p style="margin:0 0 14px;">${safeBody}</p>
      ${safeRef ? `<div style="background:#eff6ff;border:1px solid #bfdbfe;border-radius:7px;padding:10px 14px;font-weight:700;color:#1e3a8a;">Reference ID: ${safeRef}</div>` : ''}
    </div>
    <div style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:12px 22px;font-size:11.5px;color:#64748b;">
      This is an automated security &amp; service notification from Election Commission of India Digital Portal. Do not share your OTP with anyone.
    </div>
  </div>
</body>
</html>`;
}

async function sendLiveEmailRaw(
  emailInput: string | undefined,
  subject: string,
  textBody: string,
  refNo?: string
): Promise<ChannelDispatchResult> {
  const cleanEmail = (emailInput || '').trim();
  const masked = maskEmailAddress(cleanEmail);
  if (!isValidEmailAddress(cleanEmail)) {
    return {
      channel: 'EMAIL',
      attempted: false,
      recipientMasked: masked,
      status: 'LOCAL_DISPATCH',
      provider: 'No Valid Email Address',
      errorDetail: 'Email address missing or invalid format.',
    };
  }

  const smtpHost = process.env.SMTP_HOST?.trim();
  const smtpUser = process.env.SMTP_USER?.trim();
  const smtpPass = process.env.SMTP_PASS?.trim();
  const smtpPort = Number(process.env.SMTP_PORT || 587);
  const smtpSecure = process.env.SMTP_SECURE === 'true' || smtpPort === 465;
  const smtpFrom = process.env.SMTP_FROM?.trim() || smtpUser || 'no-reply@eci-portal.local';

  if (smtpHost && smtpUser && smtpPass) {
    try {
      const transporter = nodemailer.createTransport({
        host: smtpHost,
        port: smtpPort,
        secure: smtpSecure,
        auth: { user: smtpUser, pass: smtpPass },
        connectionTimeout: 10000,
        greetingTimeout: 10000,
      });
      const info = await transporter.sendMail({
        from: smtpFrom,
        to: cleanEmail,
        subject,
        text: textBody,
        html: buildOfficialEmailHtml(subject, textBody, refNo),
      });
      return {
        channel: 'EMAIL',
        attempted: true,
        recipientMasked: masked,
        status: 'DELIVERED_LIVE',
        provider: 'SMTP Live Email',
        providerMessageId: info.messageId,
      };
    } catch (err) {
      return {
        channel: 'EMAIL',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'SMTP Live Email',
        errorDetail: err instanceof Error ? err.message : 'SMTP delivery failed',
      };
    }
  }

  const resendKey = process.env.RESEND_API_KEY?.trim();
  if (resendKey) {
    try {
      const fromAddr = process.env.EMAIL_FROM?.trim() || 'ECI Portal <onboarding@resend.dev>';
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromAddr,
          to: [cleanEmail],
          subject,
          text: textBody,
          html: buildOfficialEmailHtml(subject, textBody, refNo),
        }),
        signal: AbortSignal.timeout(10000),
      });
      const data = (await resp.json().catch(() => ({}))) as { id?: string; message?: string };
      if (resp.ok) {
        return {
          channel: 'EMAIL',
          attempted: true,
          recipientMasked: masked,
          status: 'DELIVERED_LIVE',
          provider: 'Resend Live Email',
          providerMessageId: data.id,
        };
      }
      return {
        channel: 'EMAIL',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Resend Live Email',
        errorDetail: data.message || `HTTP ${resp.status}`,
      };
    } catch (err) {
      return {
        channel: 'EMAIL',
        attempted: true,
        recipientMasked: masked,
        status: 'FAILED',
        provider: 'Resend Live Email',
        errorDetail: err instanceof Error ? err.message : 'Resend network error',
      };
    }
  }

  return {
    channel: 'EMAIL',
    attempted: true,
    recipientMasked: masked,
    status: 'LOCAL_DISPATCH',
    provider: 'ECI Email Gateway (Outbox)',
  };
}

function recordNotificationLog(
  store: VotingStore,
  entry: Omit<NotificationLog, 'id' | 'created_at'>
): NotificationLog {
  const row: NotificationLog = {
    id: nextIdFor(store, 'notificationLogs'),
    ...entry,
    created_at: new Date().toISOString(),
  };
  store.notificationLogs.unshift(row);
  if (store.notificationLogs.length > 300) {
    store.notificationLogs.length = 300;
  }
  return row;
}

export async function dispatchLiveOtp(
  store: VotingStore,
  opts: {
    voterId?: number;
    votersId?: string;
    mobile?: string;
    email?: string;
    otpCode: string;
    purpose: 'OTP_EVM_LOGIN' | 'OTP_PORTAL_LOGIN' | 'OTP_FORM6_VERIFY';
    voterName?: string;
    lang?: AppLang;
  }
): Promise<MultiChannelDispatchSummary> {
  const gw = getGatewayStatus();
  const label =
    opts.purpose === 'OTP_EVM_LOGIN'
      ? 'ECI Digital EVM Login'
      : opts.purpose === 'OTP_PORTAL_LOGIN'
        ? 'ECI Citizen Service Portal Login'
        : 'ECI Form 6 New Voter Registration';

  const smsBody = `${label}: Your 6-digit OTP is ${opts.otpCode}. Valid for 5 minutes. Do not share this OTP with anyone. - ECI`;
  const emailSubject = `${label} — Your 6-Digit Verification OTP`;
  const emailBody = `Dear ${opts.voterName || 'Elector'},\n\nYour 6-digit One-Time Password (OTP) for ${label} is: ${opts.otpCode}\n\nThis code is valid for 5 minutes. Never share this OTP with anyone.`;

  const [sms, email] = await Promise.all([
    sendLiveSmsRaw(opts.mobile, smsBody),
    sendLiveEmailRaw(opts.email, emailSubject, emailBody),
  ]);

  // Redact OTP before writing to persistent notification_logs
  const redactedSms = smsBody.replace(opts.otpCode, '******');
  const redactedEmail = emailBody.replace(opts.otpCode, '******');

  recordNotificationLog(store, {
    voter_id: opts.voterId,
    voters_id: opts.votersId,
    channel: 'SMS',
    recipient_masked: sms.recipientMasked,
    event_type: opts.purpose,
    subject: `${label} OTP SMS`,
    message: redactedSms,
    provider: sms.provider,
    status: sms.status,
    provider_message_id: sms.providerMessageId,
    error_detail: sms.errorDetail,
  });

  if (opts.email) {
    recordNotificationLog(store, {
      voter_id: opts.voterId,
      voters_id: opts.votersId,
      channel: 'EMAIL',
      recipient_masked: email.recipientMasked,
      event_type: opts.purpose,
      subject: emailSubject,
      message: redactedEmail,
      provider: email.provider,
      status: email.status,
      provider_message_id: email.providerMessageId,
      error_detail: email.errorDetail,
    });
  }

  return {
    sms,
    email,
    anyLiveDelivered: sms.status === 'DELIVERED_LIVE' || email.status === 'DELIVERED_LIVE',
    smsConfigured: gw.smsConfigured,
    emailConfigured: gw.emailConfigured,
  };
}

export async function dispatchLiveEventNotification(
  store: VotingStore,
  opts: {
    voterId?: number;
    votersId?: string;
    mobile?: string;
    email?: string;
    eventType: string;
    subjectEn: string;
    subjectBn: string;
    messageEn: string;
    messageBn: string;
    refNo?: string;
    lang?: AppLang;
  }
): Promise<MultiChannelDispatchSummary> {
  const gw = getGatewayStatus();
  const smsBody = opts.refNo
    ? `ECI Alert: ${opts.messageEn} Ref: ${opts.refNo}`
    : `ECI Alert: ${opts.messageEn}`;
  const emailSubject = opts.lang === 'bn' ? `${opts.subjectBn} | ECI` : `${opts.subjectEn} | ECI`;
  const emailBody = `${opts.messageBn}\n\n${opts.messageEn}`;

  const [sms, email] = await Promise.all([
    sendLiveSmsRaw(opts.mobile, smsBody),
    sendLiveEmailRaw(opts.email, emailSubject, emailBody, opts.refNo),
  ]);

  recordNotificationLog(store, {
    voter_id: opts.voterId,
    voters_id: opts.votersId,
    channel: 'SMS',
    recipient_masked: sms.recipientMasked,
    event_type: opts.eventType,
    subject: opts.subjectEn,
    message: smsBody,
    provider: sms.provider,
    status: sms.status,
    provider_message_id: sms.providerMessageId,
    error_detail: sms.errorDetail,
  });

  if (opts.email) {
    recordNotificationLog(store, {
      voter_id: opts.voterId,
      voters_id: opts.votersId,
      channel: 'EMAIL',
      recipient_masked: email.recipientMasked,
      event_type: opts.eventType,
      subject: emailSubject,
      message: opts.messageEn,
      provider: email.provider,
      status: email.status,
      provider_message_id: email.providerMessageId,
      error_detail: email.errorDetail,
    });
  }

  return {
    sms,
    email,
    anyLiveDelivered: sms.status === 'DELIVERED_LIVE' || email.status === 'DELIVERED_LIVE',
    smsConfigured: gw.smsConfigured,
    emailConfigured: gw.emailConfigured,
  };
}
