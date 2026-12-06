'use strict';

const PUBLIC_VALUE_KEY = /^(?:public[_-]?key|cert(?:ificate)?(?:[_-]?(?:pem|chain))?|x509|fingerprint|thumbprint|sha256|serial[_-]?number|not[_-]?(?:before|after)|key[_-]?size|modulus[_-]?length|algorithm|curve)$/i;
const PUBLIC_PEM = /-----BEGIN (?:RSA )?(?:PUBLIC KEY|CERTIFICATE)-----[\s\S]*?-----END (?:RSA )?(?:PUBLIC KEY|CERTIFICATE)-----/g;
const PUBLIC_JWK_VALUE = /(["'](?:x|y|n|e|x5c)["']\s*:\s*["'])[A-Za-z0-9+/=_-]+(["'])/gi;
const PUBLIC_SSH_KEY = /\b(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp\d+|sk-(?:ssh-ed25519|ecdsa-sha2-nistp\d+))(?:@[A-Za-z0-9.-]+)?\s+[A-Za-z0-9+/=]+/g;
const SECRET_KEY = /^(?:authorization|proxy-authorization|x-api-key|api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|secret|client[_-]?secret|client[_-]?assertion|password|passwd|passphrase|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|security[_-]?token|credential(?:s)?|private[_-]?key|ssh[_-]?private[_-]?key|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|connection[_-]?string|cookie|set-cookie|d|p|q|dp|dq|qi|k|oth)$/i;
const SECRET_ASSIGNMENT = /((?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|client[_-]?secret|client[_-]?assertion|password|passwd|passphrase|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|security[_-]?token|credential(?:s)?|private[_-]?key|ssh[_-]?private[_-]?key|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|connection[_-]?string)["']?\s*[:=]\s*)(["'])[^"']*\2/gi;
const BARE_SECRET_ASSIGNMENT = /((?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|client[_-]?secret|client[_-]?assertion|password|passwd|passphrase|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|security[_-]?token|credential(?:s)?|private[_-]?key|ssh[_-]?private[_-]?key|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|connection[_-]?string)["']?\s*[:=]\s*)[^\s"',;&]+/gi;
const LONG_TOKEN = /\b[A-Za-z0-9_=-]{40,}\b/g;
const PRIVATE_KEY = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g;
const JWK_PRIVATE = /(["'](?:d|p|q|dp|dq|qi|k|oth)["']\s*:\s*["'])[^"']*(["'])/gi;
const PROVIDER_TOKEN = /\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9_-]{20,})\b/g;
const OTHER_PRIVATE = /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----|PuTTY-User-Key-File-\d+:[\s\S]*?(?:\r?\n\r?\n|$)/gi;
const BEARER = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const JWT = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;
const URL_CREDENTIALS = /([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi;
const SECRET_QUERY = /([?&](?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|client[_-]?secret|client[_-]?assertion|password|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|security[_-]?token|credential(?:s)?)=)[^&#\s]+/gi;

function redactString(value, preservePublicValue = false) {
  const preserved = [];
  const preserve = match => {
    preserved.push(match);
    return `PQCPUBLIC${preserved.length - 1}TOKEN`;
  };
  let result = String(value)
    .replace(PUBLIC_PEM, preserve)
    .replace(PUBLIC_JWK_VALUE, preserve)
    .replace(PUBLIC_SSH_KEY, preserve);
  result = result
    .replace(PRIVATE_KEY, '[REDACTED_PRIVATE_KEY]')
    .replace(OTHER_PRIVATE, '[REDACTED_PRIVATE_KEY]')
    .replace(BEARER, 'Bearer [REDACTED]')
    .replace(JWT, '[REDACTED_JWT]')
    .replace(SECRET_ASSIGNMENT, '$1$2[REDACTED]$2')
    .replace(BARE_SECRET_ASSIGNMENT, '$1[REDACTED]')
    .replace(JWK_PRIVATE, '$1[REDACTED]$2')
    .replace(PROVIDER_TOKEN, '[REDACTED_PROVIDER_TOKEN]');
  if (!preservePublicValue) result = result.replace(LONG_TOKEN, '[REDACTED]');
  return result
    .replace(URL_CREDENTIALS, '$1[REDACTED]@')
    .replace(SECRET_QUERY, '$1[REDACTED]')
    .replace(/PQCPUBLIC(\d+)TOKEN/g, (_, index) => preserved[Number(index)]);
}

function redactValue(value, preservePublicValue = false) {
  if (typeof value === 'string') return redactString(value, preservePublicValue);
  if (Array.isArray(value)) return value.map(child => redactValue(child, preservePublicValue));
  if (value && typeof value === 'object') {
    const result = Object.fromEntries(Object.entries(value).map(([key, child]) => [key, SECRET_KEY.test(key) ? '[REDACTED]' : redactValue(child, PUBLIC_VALUE_KEY.test(key))]));
    if (typeof result.name === 'string' && SECRET_KEY.test(result.name) && Object.hasOwn(result, 'value')) result.value = '[REDACTED]';
    return result;
  }
  return value;
}

function urlReference(value) {
  const text = redactString(value);
  try {
    const url = new URL(text);
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    return url.toString();
  } catch {
    return text.split(/[?#]/, 1)[0];
  }
}

module.exports = { redactString, redactValue, urlReference };
