'use strict';

function advisoryFlags(input, options = {}) {
  if (options.nss !== true) return [];
  const text = String(input || '');
  const flags = [];
  const add = (code, reason) => {
    if (!flags.some(flag => flag.code === code)) flags.push({ code, reason });
  };

  if (/\b(?:EdDSA|Ed25519|Ed448)\b/i.test(text)) {
    add('nss_policy_eddsa', 'EdDSA requires review under the applicable NSS policy; this is not a generic classical-weakness claim.');
  }
  if (/\b(?:P-(?!384\b|521\b)\d{3}|secp(?!384r1\b|521r1\b)\d+[rk]1|prime(?:160|192|224|256)v1|nistp(?!384\b|521\b)\d+|X25519|X448|Curve25519|brainpoolP\d+[rt]1)\b/i.test(text)) {
    add('nss_policy_curve', 'The explicitly named elliptic curve requires review under the applicable NSS policy; this is not a generic classical-weakness claim.');
  }
  if (/\b(?:modp(?:768|1024|1536)|diffie-hellman-group(?:1|2|5)(?:-sha1)?|dh-group(?:1|2|5)|group(?:1|2|5)-sha1)\b/i.test(text)) {
    add('nss_policy_dh_group', 'The explicitly named Diffie-Hellman group is deprecated under the applicable NSS policy.');
  }
  if (/\bRSA[-_ ]?(?:512|768|1024|1536|2048)\b/i.test(text) || (/\bRSA\b/i.test(text) && /\bmodulusLength\s*[:=]\s*(?:512|768|1024|1536|2048)\b/i.test(text))) {
    add('nss_policy_rsa_key', 'The explicitly configured RSA key is under 3072 bits and requires review under the applicable NSS policy; this is not a generic classical-weakness claim.');
  }
  return flags;
}

module.exports = { advisoryFlags };
