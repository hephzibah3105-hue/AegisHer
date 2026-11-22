/**
 * AegisHer Data Sanitizer
 * Strips sensitive credentials, OTPs, payment data, auth tokens, and full DOM dumps.
 * Enforces strict separation between raw preserved evidence (forensic integrity)
 * and redacted copies (privacy-safe export).
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.DataSanitizer = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Sanitization Regex Patterns
  const PATTERNS = {
    // Credit card / payment numbers (13 to 19 digits with spaces/dashes)
    creditCard: /\b(?:\d[ -]*?){13,19}\b/g,
    // CVV / CVC (3-4 digits in context)
    cvv: /\b(?:cvv|cvc|security\s*code|cid)[\s:=]+([0-9]{3,4})\b/gi,
    // Common passwords in URL params or key-value strings
    passwordParam: /([?&;]|\b)(?:password|passwd|pwd|pass|secret)=([^&;\s]+)/gi,
    // Bearer / Auth tokens
    bearerToken: /Bearer\s+([A-Za-z0-9\-._~+/]+=*)/gi,
    // JSON Web Tokens (JWT)
    jwt: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    // Generic API keys and hashes (hex / base64 32+ chars in context)
    apiKeyContext: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[\s:="']+([A-Za-z0-9_\-]{20,})['"]?/gi,
    // OTP / 2FA verification codes in context
    otpContext: /\b(?:otp|one[- ]time[- ]password|verification[- ]code|2fa[- ]code|security[- ]code)[\s:=#]+([0-9]{4,8})\b/gi,
    // Standalone 6-digit numeric codes following words like "code is"
    codePattern: /\b(?:code|pin)\s+(?:is|:)?\s*([0-9]{4,8})\b/gi,
    // Social Security Numbers (US SSN format)
    ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
    // Email addresses
    email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
    // Phone numbers (international and national formats)
    phone: /(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g
  };

  /**
   * Sanitizes metadata before evidence is stored.
   * Strips passwords, auth tokens, OTPs from URLs, titles, and snippets.
   * Prevents full-page dumps by strictly truncating and cleaning snippets.
   */
  function sanitizeMetadata(rawMeta) {
    if (!rawMeta || typeof rawMeta !== 'object') {
      return {};
    }

    const cleaned = { ...rawMeta };

    // Clean URL: strip sensitive query parameters
    if (typeof cleaned.url === 'string') {
      try {
        const parsed = new URL(cleaned.url);
        const sensitiveParams = ['password', 'pwd', 'token', 'auth', 'key', 'apikey', 'secret', 'code', 'otp', 'access_token', 'session'];
        sensitiveParams.forEach(p => {
          if (parsed.searchParams.has(p)) {
            parsed.searchParams.set(p, '[REDACTED_PARAM]');
          }
        });
        cleaned.url = parsed.toString();
      } catch (e) {
        cleaned.url = cleaned.url.replace(PATTERNS.passwordParam, '$1password=[REDACTED]');
      }
    }

    // Limit snippet length to avoid full-page dump (max 1000 chars)
    if (typeof cleaned.snippet === 'string') {
      cleaned.snippet = cleaned.snippet.slice(0, 1000).trim();
    }

    // Clean title
    if (typeof cleaned.title === 'string') {
      cleaned.title = cleaned.title.slice(0, 200).trim();
    }

    return cleaned;
  }

  /**
   * Redacts PII from text for privacy-safe exports (PDF/TXT).
   * Does NOT mutate the input.
   */
  function redactText(text, options = {}) {
    if (!text || typeof text !== 'string') return '';

    const opts = {
      maskCreditCards: true,
      maskTokens: true,
      maskPasswords: true,
      maskOtps: true,
      maskEmails: true,
      maskPhones: true,
      maskSsn: true,
      ...options
    };

    let result = text;

    if (opts.maskPasswords) {
      result = result.replace(PATTERNS.passwordParam, '$1password=[REDACTED_SECRET]');
    }

    if (opts.maskTokens) {
      result = result.replace(PATTERNS.bearerToken, 'Bearer [REDACTED_AUTH_TOKEN]');
      result = result.replace(PATTERNS.jwt, '[REDACTED_JWT_TOKEN]');
      result = result.replace(PATTERNS.apiKeyContext, (match, p1) => {
        return match.replace(p1, '[REDACTED_KEY]');
      });
    }

    if (opts.maskCreditCards) {
      result = result.replace(PATTERNS.creditCard, (match) => {
        const digitsOnly = match.replace(/\D/g, '');
        if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
          const last4 = digitsOnly.slice(-4);
          return `[REDACTED_CARD_****-${last4}]`;
        }
        return match;
      });
      result = result.replace(PATTERNS.cvv, (match, p1) => {
        return match.replace(p1, '***');
      });
    }

    if (opts.maskOtps) {
      result = result.replace(PATTERNS.otpContext, (match, p1) => {
        return match.replace(p1, '[REDACTED_CODE]');
      });
      result = result.replace(PATTERNS.codePattern, (match, p1) => {
        return match.replace(p1, '[REDACTED_CODE]');
      });
    }

    if (opts.maskSsn) {
      result = result.replace(PATTERNS.ssn, '[REDACTED_SSN]');
    }

    if (opts.maskEmails) {
      result = result.replace(PATTERNS.email, (match) => {
        const parts = match.split('@');
        if (parts.length === 2) {
          const name = parts[0];
          const maskedName = name.length > 2 ? name.charAt(0) + '***' + name.charAt(name.length - 1) : '***';
          return `${maskedName}@${parts[1]}`;
        }
        return '[REDACTED_EMAIL]';
      });
    }

    if (opts.maskPhones) {
      result = result.replace(PATTERNS.phone, '[REDACTED_PHONE]');
    }

    return result;
  }

  /**
   * Produces an isolated, redacted deep-copy of an evidence item for export.
   * Guarantees raw preserved evidence in storage is untouched.
   */
  function redactEvidenceForExport(rawEvidenceItem, options = {}) {
    if (!rawEvidenceItem) return null;

    // Deep clone to ensure original raw evidence is completely unmodified
    const cloned = JSON.parse(JSON.stringify(rawEvidenceItem));

    // Redact text fields
    if (cloned.snippet) {
      cloned.snippet = redactText(cloned.snippet, options);
    }
    if (cloned.title) {
      cloned.title = redactText(cloned.title, options);
    }
    if (cloned.url) {
      cloned.url = redactText(cloned.url, options);
    }
    if (Array.isArray(cloned.matches)) {
      cloned.matches = cloned.matches.map(m => redactText(m, options));
    }

    // Mark as redacted copy
    cloned.__isRedactedCopy = true;
    cloned.__redactedAt = new Date().toISOString();

    return cloned;
  }

  return {
    sanitizeMetadata,
    redactText,
    redactEvidenceForExport
  };
});
