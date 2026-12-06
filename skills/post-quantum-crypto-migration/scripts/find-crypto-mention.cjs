#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { isIP } = require('node:net');
const { normalizeHostname, parseDomainInput, isExactDomainOrSubdomain } = require('./domain-scope.cjs');
const { isKnownTld } = require('./tlds.cjs');
const { redactString } = require('./redaction.cjs');
const { advisoryFlags } = require('./advisory-flags.cjs');

const CONFIG = {
  $comment: 'First-pass patterns for find-crypto-mention.cjs. A match is a place to read, never a finding. Add a pattern with a test in find-crypto-mention.test.cjs.',
  patterns: [
    { id: 'rsa', family: 'RSA', hint: 'RSA keys, signatures or encryption', regex: '(?<![A-Za-z0-9])(RSA|Rsa|rsa)(?![a-z])|(?<![A-Za-z0-9])[RP]S(256|384|512)(?![A-Za-z0-9])|PKCS1|OAEP|RSASSA|rsa-sha2-(256|512)|modulusLength' },
    { id: 'ecdsa', family: 'ECDSA', hint: 'ECDSA signatures or NIST/SECG curves', regex: 'ECDSA|Ecdsa|ecdsa|(?<![A-Za-z0-9])ES(256K?|384|512)(?![A-Za-z0-9])|secp(256|384|521)[rk]1|prime256v1|(?<![A-Za-z0-9])P-(256|384|521)(?![0-9])|nistp(256|384|521)|elliptic\\.P(224|256|384|521)|NIST_P(256|384|521)' },
    { id: 'ecdh', family: 'ECDH', hint: 'Elliptic curve key agreement, including X25519 and X448', regex: 'ECDHE?(?![A-Za-z])|ecdh|createECDH|[Xx]25519|[Cc]urve25519|(?<![A-Za-z0-9])[Xx]448(?![0-9])' },
    { id: 'eddsa', family: 'EdDSA', hint: 'Ed25519 or Ed448 signatures', regex: '[Ee][Dd]25519|EdDSA|eddsa|(?<![A-Za-z0-9])[Ee]d448' },
    { id: 'dh', family: 'DH', hint: 'Finite-field Diffie-Hellman', regex: '[Dd]iffie-?[Hh]ellman|(?<![A-Za-z0-9])DHE(?![A-Za-z])|ffdhe(2048|3072|4096|6144|8192)|dhparam|DH_generate|(?<![A-Za-z0-9])modp\\d+' },
    { id: 'dsa', family: 'DSA', hint: 'DSA signatures', regex: '(?<![A-Za-z0-9-])DSA(?![A-Za-z])|ssh-dss|(?<![A-Za-z0-9])DSS(?![A-Za-z])' },
    { id: 'elgamal', family: 'ElGamal', hint: 'ElGamal encryption or signatures', regex: 'ElGamal|ELGAMAL|elgamal' },
    { id: 'ecc-api', family: 'ECC', hint: 'Generic elliptic-curve API or curve selection; determine the operation and exact curve', regex: '\\bECC\\b|EC_KEY|EC_GROUP|EC_POINT|ECDH_compute_key|ECDSA_do_sign|ECDsaCng|ECDiffieHellmanCng|brainpoolP\\d+[rt]1|prime(?:160|192|224)v1' },
    { id: 'dh-groups', family: 'DH', hint: 'Named finite-field DH/Oakley group or DH API', regex: 'Oakley|dh-group|diffie-hellman-group|DH_get_|DH_new|DH_set0_|modp(?:768|1024|1536|2048|3072|4096|6144|8192)' },
    { id: 'key-generation', family: 'unknown', hint: 'Language-specific asymmetric key generation API; trace algorithm and parameters', regex: 'rsa\\.GenerateKey|ecdsa\\.GenerateKey|ed25519\\.GenerateKey|rsa\\.generate_private_key|ec\\.generate_private_key|Ed25519PrivateKey|RSACng|RSACryptoServiceProvider|EVP_PKEY_CTX_new_id' },
    { id: 'transport-protocols', family: 'unknown', hint: 'DTLS, QUIC, mTLS, STARTTLS or enterprise network authentication configuration', regex: 'DTLS|QUIC|quiche|quic-go|STARTTLS|starttls|EAP-TLS|PEAP|TTLS|RADIUS|802\.1X|WPA-Enterprise|mTLS|MTLS|clientAuth|ClientCAs|RequireAndVerifyClientCert|ssl_client_certificate|ssl_verify_client|smtpd?_tls' },
    { id: 'public-key-formats', family: 'unknown', hint: 'Public key, CSR, JWK or SSH certificate/security-key encoding', regex: 'BEGIN (?:RSA )?PUBLIC KEY|BEGIN CERTIFICATE REQUEST|PKINIT|["\'](?:kty|crv|x5c)["\']\\s*:|sk-ssh-|sk-ecdsa|ssh-(?:rsa|ed25519)-cert|ecdsa-sha2-nistp\\d+-cert|\\.(?:ppk|pub)(?![A-Za-z0-9])' },
    { id: 'document-signing', family: 'unknown', hint: 'CMS/XML/PDF/document signatures and trusted timestamping', regex: 'PKCS#?7|\\bCMS\\b|SignedData|CAdES|PAdES|XAdES|JAdES|Authenticode|RFC ?3161|TimeStamp(?:Req|Resp|Token)|timestamping|trusted timestamp|tsa_url' },
    { id: 'dnssec', family: 'unknown', hint: 'DNSSEC zone/key signing and validation', regex: 'DNSSEC|DNSKEY|RRSIG|dnssec-signzone|dnssec-keygen|NSEC3|trust-anchor' },
    { id: 'firmware-trust', family: 'unknown', hint: 'Firmware signing, secure/verified boot and hardware-rooted update validation', regex: 'firmware.{0,30}sign|sign-file|Secure Boot|secure_boot|verified boot|verified_boot|UEFI|U-Boot|FIT image|mcuboot|MCUboot|Android Verified Boot|\\bAVB\\b|dm-verity|shim|grub.{0,20}verify' },
    { id: 'hardware-trust', family: 'unknown', hint: 'TPM, TEE, attestation and hardware-backed key operations', regex: '\\bTPM2?\\b|tpm2_|\\bTSS2?\\b|TrustZone|trusted execution|remote attestation|SEV-SNP|\\bTDX\\b|RA-TLS' },
    { id: 'service-mesh', family: 'unknown', hint: 'Service-mesh identity, workload certificates and transport configuration', regex: 'SPIFFE|SPIRE|Istio|istio|Envoy|envoy|linkerd|Consul Connect|certificatesSecretName' },
    { id: 'user-authentication', family: 'unknown', hint: 'WebAuthn/FIDO/passkey public-key authentication and attestation', regex: 'WebAuthn|webauthn|FIDO2|CTAP2?|passkey|attestationObject|authenticatorData' },
    { id: 'pki-revocation', family: 'unknown', hint: 'Certificate revocation and path-validation configuration', regex: 'OCSP|\\bCRL\\b|Certificate Revocation|authorityInfoAccess|crlDistributionPoints' },
    { id: 'pake', family: 'unknown', hint: 'Password-authenticated key exchange with public-key/curve dependencies', regex: 'OPAQUE|\\bPAKE\\b|SPAKE2' },
    { id: 'pq-additional', family: 'post-quantum', hint: 'Additional selected, historical or emerging PQ algorithm/format', regex: 'NTRUPrime|\\bNTRU\\b|FN-?DSA|FALCON|Classic McEliece|McEliece|\\bBIKE\\b|FrodoKEM|Frodo|\\bSIKE\\b|Picnic|\\bMAYO\\b|\\bUOV\\b|\\bCROSS\\b|SDitH|\\bLESS\\b' },
    { id: 'symmetric-additional', family: 'symmetric', hint: 'Additional symmetric cipher, mode or hash requiring separate strength review', regex: 'ChaCha20|Poly1305|Salsa20|Twofish|Serpent|Camellia|\\bARIA\\b|\\bSEED\\b|\\bSM4\\b|Whirlpool|Streebog|\\bGOST\\b' },
    { id: 'randomness-additional', family: 'symmetric', hint: 'Additional RNG/password-hashing API; distinguish security and nonsecurity use', regex: 'getRandomValues|randomBytes|RAND_(?:priv_)?bytes|OsRng|SystemRandom|arc4random|yescrypt|PBKDF1' },
    { id: 'messaging-data-plane', family: 'unknown', hint: 'Messaging/database TLS and certificate configuration', regex: 'security\.protocol|ssl\.(?:key|trust)store|sslmode|sslrootcert|tlsCAFile|tlsCertificateKeyFile|require_secure_transport|sasl_ssl|kafka.{0,20}ssl|redis.{0,20}tls' },
    { id: 'tls-config', family: 'unknown', hint: 'TLS version, cipher suite or group configuration', regex: 'ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_conf_command|SSLCipherSuite|SSLProtocol|SSLOpenSSLConfCmd|CipherSuites|CurvePreferences|MinVersion|tls\\.Config|minVersion|ecdhCurve|secureProtocol|SSLContext|ssl_context|set_ciphers|set_ecdh_curve|TLSv1(\\.[0-3])?|TLS_(ECDHE|RSA|DHE|ECDH)_[A-Z0-9_]+|ssl_policy|ssl-policy|ELBSecurityPolicy|minimum_tls_version|min_tls_version|tls_min_version' },
    { id: 'ssh-config', family: 'unknown', hint: 'SSH key exchange, host key or user key configuration', regex: 'KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|(?<![A-Za-z])HostKey\\s|authorized_keys|known_hosts|ssh-keygen|ssh-(rsa|ed25519)|ecdsa-sha2-nistp' },
    { id: 'token-signing', family: 'unknown', hint: 'JWT, JWS or other token signing and verification', regex: '(?<![A-Za-z])(JWT|jwt|JWS|JWE)(?![A-Za-z])|jsonwebtoken|(?<![A-Za-z0-9])jose(?![A-Za-z])|[Jj][Ww][Tt]\\.(sign|verify|encode|decode)|PyJWT|(?<![A-Za-z])JWKS?(?![A-Za-z])|jwks_uri|["\']alg["\']\\s*:|id_token_signing_alg|signing_alg|(?<![A-Za-z0-9])HS(256|384|512)(?![A-Za-z0-9])' },
    { id: 'saml-xmlsig', family: 'unknown', hint: 'SAML or XML signature configuration', regex: '[Ss][Aa][Mm][Ll]|xmldsig|SignatureMethod|(rsa|ecdsa)-sha(1|256|384|512)|xmlsec' },
    { id: 'certificates', family: 'unknown', hint: 'X.509 certificates, key files and certificate automation', regex: '[Xx]509|BEGIN CERTIFICATE|certbot|cert-manager|(?<![A-Za-z])acme(?![A-Za-z])|keyAlgorithm|key_algorithm|tls_private_key|tls_self_signed_cert|aws_acm_certificate|CertificateRequest|\\.(pem|crt|cer|p12|pfx|jks)(?![A-Za-z0-9])' },
    { id: 'kms-hsm', family: 'unknown', hint: 'Cloud KMS, HSM or PKCS#11 key specifications', regex: 'aws_kms_key|customer_master_key_spec|key_spec|KeySpec|RSA_(2048|3072|4096)|ECC_NIST_P(256|384|521)|ECC_SECG_P256K1|google_kms_crypto_key|EC_SIGN_|RSA_SIGN_|RSA_DECRYPT_|azurerm_key_vault_key|CloudHSM|(?<![A-Za-z])HSM(?![A-Za-z])|PKCS#?11|pkcs11' },
    { id: 'code-signing', family: 'unknown', hint: 'Code, artifact, package or commit signing', regex: 'cosign|sigstore|(?<![A-Za-z])(gpg|GPG)(?![a-z])|codesign|signtool|notarytool|minisign|jarsigner|apksigner|SIGNING_KEY|sign-blob|attest-build-provenance' },
    { id: 'vpn', family: 'unknown', hint: 'VPN and tunnel key exchange', regex: '[Ww]ire[Gg]uard|[Ii][Pp][Ss]ec|IKEv[12]|strongswan|[Oo]pen[Vv][Pp][Nn]|tailscale|(?<![A-Za-z])ike\\s*=|(?<![A-Za-z])esp\\s*=' },
    { id: 'release-and-identity', family: 'unknown', hint: 'Release, publishing or workload identity step; find what signs or authenticates the artifact or the caller', regex: 'id-token:\\s*write|attestations:\\s*write|[Tt]rusted [Pp]ublish|gh-action-pypi-publish|twine upload|npm publish|--provenance|cargo publish|docker/login-action|gh release (create|upload)|softprops/action-gh-release|commit\\.gpgsign|gpgsign|signingkey' },
    { id: 'network-client', family: 'unknown', hint: 'Network client; the TLS key exchange is chosen by the runtime or library default and by the peer. Record where the connection goes and what data it carries', regex: '^\\s*(import|from) (requests|httpx|aiohttp|urllib3|websockets|grpc|boto3)(\\s|\\.|$)|require\\([\'"](node:)?(axios|node-fetch|undici|ws|got|https|http2|tls|@grpc/grpc-js)[\'"]\\)|from [\'"](node:)?(axios|node-fetch|undici|ws|got|https|http2|tls|@grpc/grpc-js)[\'"]|"net/http"|reqwest::|(?<![A-Za-z0-9_.])fetch\\(' },
    { id: 'corporate-systems', family: 'unknown', hint: 'Corporate system: email signing or encryption, device encryption and management; find the key, who holds it and what trusts it', regex: '(?<![A-Za-z])(DKIM|dkim)(?![A-Za-z])|_domainkey|S/MIME|(?<![A-Za-z])smime|FileVault|BitLocker|(?<![A-Za-z])LUKS(?![A-Za-z])|(?<![A-Za-z])jamf|[Ii]ntune|(?<![A-Za-z])kandji' },
    { id: 'key-lifecycle', family: 'unknown', hint: 'Asymmetric key generation, import, storage, parsing or lifecycle API; trace the selected algorithm', regex: 'generateKeyPair(Sync)?|generatePrivateKey|generate_public_key|KeyPairGenerator|KeyFactory|KeyStore|load_pem_(private|public)_key|load_der_(private|public)_key|createPrivateKey|createPublicKey|KeyObject|EVP_PKEY|PEM_read|RSA_generate_key|EC_KEY_generate_key|RSA\.Create|ECDsa\.Create|X509Certificate2|SecretKeyFactory' },
    { id: 'signature-verification', family: 'unknown', hint: 'Signing or verification call and algorithm allowlist; trace signer, verifier and key source', regex: 'createSign|createVerify|Signature\.getInstance|signData|verifyData|ECDSA_(sign|verify)|EVP_Digest(Sign|Verify)|JWSSigner|JWSVerifier|Signer|Verifier|signedObject|sign\\(|verify\\(' },
    { id: 'key-wrapping', family: 'unknown', hint: 'Public-key encryption, wrapping, encapsulated keys or ciphertext formats', regex: 'RSA-OAEP|ECDH-ES|ECIES|ElGamal|sealed_?box|openpgp|PGP|age encryption|envelope encryption|wrapKey|unwrapKey|keyWrap|keyUnwrap|JWE|EncryptedKey' },
    { id: 'pki-trust', family: 'unknown', hint: 'Certificate parsing, trust stores, CA bundles or key/certificate pinning', regex: 'trustStore|truststore|CAfile|ca_file|caCert|ca_bundle|certificatePin|publicKeyPins|pin-sha256|X509TrustManager|x509\.Parse|LoadX509KeyPair|TrustedRoot|rootCA|intermediateCA' },
    { id: 'key-agreement-hpke', family: 'unknown', hint: 'Direct key agreement, HPKE or custom channel protocol design', regex: 'KeyAgreement|ECDiffieHellman|computeSecret|deriveBits|deriveKey|HPKE|Noise|SignalProtocol|X3DH|DoubleRatchet' },
    { id: 'blockchain-wallet', family: 'unknown', hint: 'Blockchain, wallet or externally constrained signing ecosystem', regex: 'secp256k1|bitcoin|ethereum|ethers\.|web3|solana|wallet|BIP(32|39|44)|EIP-?712' },
    { id: 'password-randomness', family: 'symmetric', hint: 'Random generation, password hashing or symmetric review; distinguish key material from nonsecurity randomness', regex: 'SecureRandom|Math\.random|RandomNumberGenerator|getrandom|rand_bytes|os\.urandom|secrets\.(token|rand)|bcrypt|scrypt|argon2|PBKDF2|Fernet' },
    { id: 'post-quantum', family: 'post-quantum', hint: 'Post-quantum or hybrid algorithm already in use', regex: 'ML-?KEM|[Mm]lkem|MLKEM|[Kk]yber|ML-?DSA|[Mm]ldsa|MLDSA|[Dd]ilithium|SLH-?DSA|[Ss]lhdsa|SPHINCS|[Ss]phincs|sntrup761|X25519Kyber768|liboqs|(?<![A-Za-z])oqs(?![A-Za-z])|(?<![A-Za-z])LMS(?![A-Za-z])|XMSS|FN-DSA|(?<![A-Za-z])HQC(?![A-Za-z])' },
    { id: 'symmetric-hash-review', family: 'symmetric', hint: 'Symmetric key size or hash strength to review', regex: '(?<![A-Za-z0-9])(MD5|md5|MD2|MD4)(?![A-Za-z0-9])|SHA-?1(?![0-9])|(?<![A-Za-z0-9])sha1(?![0-9])|3DES|(?<![A-Za-z0-9])DES(?![A-Za-z])|des-ede3?|RC[245]|Blowfish|IDEA|ECB|RIPEMD|(?<![A-Za-z0-9])RC4(?![A-Za-z0-9])|(AES|aes)[-_]?128' },
    { id: 'crypto-api', family: 'unknown', hint: 'Cryptographic library or API in use; read the call to find the algorithm', regex: 'require\\([\'"](node:)?crypto[\'"]\\)|from [\'"](node:)?crypto[\'"]|node-forge|crypto-js|tweetnacl|libsodium|@noble/|from cryptography|import cryptography|from Crypto|import nacl|paramiko|["\']crypto/(rsa|ecdsa|ecdh|ed25519|elliptic|tls|x509|dsa)["\']|golang\\.org/x/crypto|(?<![A-Za-z])openssl(?![A-Za-z])|OpenSSL|ring::|rustls|[Bb]ouncy[Cc]astle|java\\.security|javax\\.crypto|System\\.Security\\.Cryptography|crypto\\.subtle|subtle\\.(generateKey|sign|verify|encrypt|decrypt|deriveKey|deriveBits|importKey)|import ssl|import hashlib|import hmac|generateKeyPair|createSign|createVerify|publicEncrypt|privateDecrypt|createHash|createHmac|createCipheriv' }
  ],
  manifests: {
    npm: ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'],
    pypi: ['requirements*.txt', 'pyproject.toml', 'poetry.lock', 'uv.lock', 'Pipfile', 'Pipfile.lock', 'setup.py', 'setup.cfg'],
    go: ['go.mod', 'go.sum'],
    cargo: ['Cargo.toml', 'Cargo.lock'],
    maven: ['pom.xml', 'build.gradle', 'build.gradle.kts'],
    gem: ['Gemfile', 'Gemfile.lock'],
    nuget: ['packages.config', 'packages.lock.json', '*.csproj', '*.fsproj'],
    composer: ['composer.json', 'composer.lock'],
    swift: ['Package.swift', 'Package.resolved'],
    dart: ['pubspec.yaml', 'pubspec.lock']
  },
  libraries: {
    npm: ['jsonwebtoken', 'jose', 'jws', 'jwks-rsa', 'node-forge', 'crypto-js', 'tweetnacl', 'libsodium-wrappers', '@noble/curves', '@noble/ed25519', '@noble/secp256k1', '@noble/post-quantum', 'elliptic', 'node-rsa', 'jsrsasign', 'ssh2', 'sshpk', 'openpgp', 'passport-saml', '@node-saml/node-saml', 'xml-crypto', 'secp256k1', 'mlkem'],
    pypi: ['cryptography', 'pyjwt', 'python-jose', 'authlib', 'pycryptodome', 'pycryptodomex', 'pynacl', 'paramiko', 'pyopenssl', 'ecdsa', 'rsa', 'josepy', 'python3-saml', 'pysaml2', 'liboqs-python', 'pqcrypto'],
    go: ['golang.org/x/crypto', 'github.com/golang-jwt/jwt', 'github.com/go-jose/go-jose', 'github.com/lestrrat-go/jwx', 'github.com/cloudflare/circl', 'filippo.io/age', 'filippo.io/mlkem768', 'github.com/ProtonMail/go-crypto', 'github.com/open-quantum-safe/liboqs-go'],
    cargo: ['ring', 'rustls', 'openssl', 'aws-lc-rs', 'rsa', 'p256', 'p384', 'k256', 'ed25519-dalek', 'x25519-dalek', 'jsonwebtoken', 'ml-kem', 'ml-dsa', 'pqcrypto', 'oqs'],
    maven: ['org.bouncycastle', 'bcprov', 'com.nimbusds', 'io.jsonwebtoken', 'java-jwt', 'org.conscrypt'],
    gem: ['jwt', 'openssl', 'rbnacl', 'ed25519', 'ruby-saml', 'net-ssh'],
    nuget: ['System.Security.Cryptography', 'BouncyCastle', 'Microsoft.IdentityModel.Tokens', 'jose-jwt', 'Portable.BouncyCastle'],
    composer: ['firebase/php-jwt', 'lcobucci/jwt', 'paragonie/sodium_compat', 'phpseclib/phpseclib'],
    swift: ['CryptoKit', 'JOSESwift', 'swift-crypto'],
    dart: ['crypto', 'pointycastle', 'jose']
  },
  ignore_directories: ['.git', 'node_modules', 'dist', 'build', 'out', 'target', '.venv', 'venv', '__pycache__', '.next', '.turbo', 'coverage', '.terraform', '.tox', '.mypy_cache', '.pytest_cache']
};

const PRIVATE_KEY_BEGIN = /-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|PuTTY-User-Key-File-\d+|<RSAKeyValue>[\s\S]*?<D>|<DSAKeyValue>[\s\S]*?<Seed>|"kty"\s*:\s*"(?:RSA|EC|OKP|oct)"[\s\S]{0,1000}?"(?:d|p|q|dp|dq|qi|k)"\s*:/i;
const PRIVATE_KEY_END = /-----END ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----|-----END PGP PRIVATE KEY BLOCK-----/i;
const MAX_BYTES = 1048576;
const UNOPENED_KEY_FILE = /(\.(key|p8|p12|pkcs8|pkcs12|pfx|pvk|snk|ppk|jks|jceks|bks|kdb|kdbx|keytab|keystore)|(^|\/)id_(rsa|dsa|ecdsa|ed25519|xmss)(?:_sk)?)$/i;
const SECRET_FILE = /(^|\/)(\.env(\.[^/]*)?|\.npmrc|\.netrc|\.pypirc|\.htpasswd|\.pgpass|\.s3cfg|\.boto|\.git-credentials|\.aws\/credentials|\.docker\/config\.json|\.config\/gh\/hosts\.yml|\.kube\/config|kubeconfig|[^/]*\.tfvars(\.json)?|[^/]*\.tfstate(\.backup)?|credentials(\.json)?|client[_-]secret[^/]*\.json|service[-_]account[^/]*\.json|firebase-adminsdk[^/]*\.json|secrets?\.(ya?ml|json|env|toml))$/i;
const KEY_FILE = /(\.(pem|key|p8|crt|cert|cer|der|p7b|p7c|p7s|p7m|spc|sst|p12|pkcs8|pkcs12|pfx|pvk|snk|ppk|jks|jceks|bks|kdb|kdbx|keytab|keystore|pub|asc|gpg|pgp|mobileprovision)|(^|\/)id_(rsa|dsa|ecdsa|ed25519|xmss)(?:_sk)?)$/i;
const PATTERNS = CONFIG.patterns.map(pattern => ({ ...pattern, compiled: new RegExp(pattern.regex, 'g') }));

function parseArgs() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node find-crypto-mention.cjs <source-root> --out <mentions.json> [--max-files 50000] [--include-generated] [--tld <suffix>]... [--skip-vendored] [--tracked-only]');
    process.exit(0);
  }
  const root = args.shift();
  let output, maxFiles = 50000, includeGenerated = false, skipVendored = false, trackedOnly = false;
  const tlds = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') output = args[++i];
    else if (args[i] === '--max-files') maxFiles = Number(args[++i]);
    else if (args[i] === '--include-generated') includeGenerated = true;
    else if (args[i] === '--tld') tlds.push(args[++i]);
    else if (args[i] === '--skip-vendored') skipVendored = true;
    else if (args[i] === '--tracked-only') trackedOnly = true;
    else { console.error(`Unknown option: ${args[i]}`); process.exit(2); }
  }
  if (!root || !output || !Number.isInteger(maxFiles) || maxFiles < 1) {
    console.error('Usage: node find-crypto-mention.cjs <source-root> --out <mentions.json> [--max-files 50000] [--include-generated] [--tld <suffix>]... [--skip-vendored] [--tracked-only]');
    process.exit(2);
  }
  const normalizedTlds = tlds.map(value => normalizeTld(value));
  return { root: path.resolve(root), output: path.resolve(output), maxFiles, includeGenerated, tlds: normalizedTlds, skipVendored, trackedOnly };
}

function validDomainName(hostname) {
  return hostname.length <= 253 && !isIP(hostname) && hostname.split('.').every(label => label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)) && !/^\d+$/.test(hostname.split('.').pop()) && isKnownTld(hostname);
}

function normalizeTld(value) {
  const tld = normalizeHostname(String(value || '').replace(/^\.+/, ''));
  if (!tld || /[^a-z0-9.-]/.test(tld) || !validDomainName(tld)) throw new Error('Invalid TLD filter');
  return tld;
}

const EXCERPT_LENGTH = 200;
function redact(value) {
  return redactString(value).slice(0, EXCERPT_LENGTH);
}

function manifestEcosystem(file) {
  for (const [ecosystem, names] of Object.entries(CONFIG.manifests)) {
    for (const name of names) {
      const pattern = '^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\*/g, '.*') + '$';
      if (new RegExp(pattern, 'i').test(file)) return ecosystem;
    }
  }
  return null;
}

function sourceContext(relative) {
  const lower = relative.toLowerCase();
  if (/(?:^|\/)vendor(?:ed)?\//.test(lower)) return 'vendored';
  if (/(?:^|\/)(?:dist|build|out|target|\.next|\.turbo|coverage)\//.test(lower) || /(?:\.generated\.|\.pb\.go$|\.g\.dart$)/.test(lower)) return 'generated';
  if (/(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|docs?|documentation)(?:\/|$)|\.(?:test|spec)\.[^.]+$|_test\.(?:go|py)$/.test(lower)) return 'test_fixture';
  if (/\.(?:md|markdown|rst|txt|adoc)$/.test(lower)) return 'documentation';
  return 'source';
}

const HOSTED_PACKAGE_NAMESPACES = /^(?:(?:com|io|org)\.github|(?:com|org)\.gitlab|(?:net|org)\.codeberg|(?:com|org)\.sourceforge)(?:\.|$)/i;

function addPackageDomain(map, packageName, source, excludedDomains, tlds) {
  const normalized = String(packageName || '').toLowerCase();
  if (HOSTED_PACKAGE_NAMESPACES.test(normalized)) {
    const key = `${normalized}:hosted_package_namespace`;
    if (!excludedDomains.has(key)) excludedDomains.set(key, { hostname: normalized, reason: 'hosted_package_namespace', sources: [] });
    const excluded = excludedDomains.get(key);
    if (!excluded.sources.some(item => item.path === source.path && item.line === source.line)) excluded.sources.push({ ...source, extraction: source.extraction || 'reverse_package' });
    return;
  }
  const parts = normalized.split('.');
  if (parts.length < 2 || !isKnownTld(parts[0]) || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(parts[1])) return;
  addDomain(map, `${parts[1]}.${parts[0]}`, { ...source, extraction: source.extraction || 'reverse_package' }, excludedDomains, tlds);
}

function addDomain(map, input, source, excludedDomains, tlds) {
  try {
    const parsed = parseDomainInput(input);
    let reason = null;
    if (!validDomainName(parsed.root)) reason = 'not_a_domain_name';
    else if (tlds.length && !tlds.some(tld => isExactDomainOrSubdomain(tld, parsed.root))) reason = 'outside_tld_filter';
    if (reason) {
      const key = `${parsed.root}:${reason}`;
      if (!excludedDomains.has(key)) excludedDomains.set(key, { hostname: parsed.root, reason, sources: [] });
      const excluded = excludedDomains.get(key);
      if (!excluded.sources.some(item => item.path === source.path && item.line === source.line)) excluded.sources.push(source);
      return;
    }
    const key = `${parsed.root}:${parsed.port || ''}`;
    if (!map.has(key)) map.set(key, { hostname: parsed.root, port: parsed.port, ownership: 'unknown', status: 'needs_validation', sources: [] });
    const entry = map.get(key);
    if (!entry.sources.some(item => item.path === source.path && item.line === source.line)) entry.sources.push(source);
  } catch { /* URL-like strings that are not domains remain unclassified text. */ }
}

function findCryptoMentions(root, output, maxFiles, includeGenerated, tlds = [], skipVendored = false, trackedOnly = false) {
  const mentions = [], libraries = [], keyFiles = [], skippedFiles = [], limitations = [];
  const domains = new Map(), excludedDomains = new Map(), filesWithMentions = new Set(), patternCounts = {};
  let filesRead = 0, filesScanned = 0;
  const ignoreDirs = new Set(CONFIG.ignore_directories);
  if (skipVendored) for (const name of ['vendor', 'vendored']) ignoreDirs.add(name);
  if (includeGenerated) for (const name of ['dist', 'build', 'out', 'target', '.next', '.turbo', 'coverage']) ignoreDirs.delete(name);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`${root}: not a directory`);
  let trackedFiles = null;
  if (trackedOnly) {
    const result = require('node:child_process').spawnSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--', '.'], { encoding: 'buffer', maxBuffer: 64 * 1024 * 1024 });
    if (result.error || result.status !== 0) throw new Error('--tracked-only requires an available Git checkout with readable tracked-file metadata');
    trackedFiles = new Set(result.stdout.toString('utf8').split('\0').filter(Boolean).map(file => file.split(path.sep).join('/')));
  }
  let visited = 0, truncated = false;
  function walk(dir) {
    if (truncated) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (++visited > maxFiles) {
        truncated = true;
        limitations.push(`Stopped after ${maxFiles} directory entries; additional inputs may exist.`);
        return;
      }
      if (entry.isSymbolicLink()) continue;
      const absolute = path.join(dir, entry.name), relative = path.relative(root, absolute).split(path.sep).join('/');
      if (entry.isDirectory()) {
        if (skipVendored && ['vendor', 'vendored'].includes(entry.name)) {
          skippedFiles.push({ path: relative + '/', reason: 'Vendored directory excluded by --skip-vendored.' });
          continue;
        }
        if (!ignoreDirs.has(entry.name)) walk(absolute);
        continue;
      }
      if (!entry.isFile() || absolute === output) continue;
      if (trackedFiles && !trackedFiles.has(relative)) {
        skippedFiles.push({ path: relative, reason: 'Not tracked by Git (--tracked-only).' });
        continue;
      }
      if (SECRET_FILE.test(relative)) {
        skippedFiles.push({ path: relative, reason: 'Secret-bearing filename; not opened.' });
        continue;
      }
      if (KEY_FILE.test(relative)) {
        keyFiles.push({ path: relative, status: 'not_opened', reason: UNOPENED_KEY_FILE.test(relative) ? 'Potential private key or key container.' : 'Key/certificate material is inventoried by path only.' });
        continue;
      }
      const stat = fs.statSync(absolute);
      if (stat.size > MAX_BYTES) {
        limitations.push(`${relative}: not read because it exceeded ${MAX_BYTES} bytes.`);
        continue;
      }
      if (stat.size === 0) continue;
      const text = fs.readFileSync(absolute, 'utf8');
      filesRead++;
      const sourceSha256 = crypto.createHash('sha256').update(text).digest('hex');
      const context = sourceContext(relative);
      if (text.includes('\0')) continue;
      filesScanned++;
      if (PRIVATE_KEY_BEGIN.test(text) || PRIVATE_KEY_END.test(text)) {
        keyFiles.push({ path: relative, status: 'private_key_marker_not_scanned', reason: 'Private-key marker found; no excerpts or matches emitted.' });
        continue;
      }
      const ecosystem = manifestEcosystem(entry.name);
      if (ecosystem) {
        for (const name of CONFIG.libraries[ecosystem]) {
          if (text.includes(name)) libraries.push({ ecosystem, path: relative, name, context, source_sha256: sourceSha256 });
        }
      }
      if (relative === 'package.json') try {
        const project = JSON.parse(text);
        if (typeof project.name === 'string') addPackageDomain(domains, project.name, { path: relative, line: 1, context, source_sha256: sourceSha256, extraction: 'package_name' }, excludedDomains, tlds);
      } catch { /* Invalid package manifests remain scanner leads, not domains. */ }
      const lines = text.split(/\r?\n/);
      for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
        const line = lines[lineIndex];
        for (const match of line.matchAll(/\b(?:https?|wss):\/\/[^\s"'<>()]+/gi)) addDomain(domains, match[0].replace(/[),.;]+$/, ''), { path: relative, line: lineIndex + 1, context, source_sha256: sourceSha256 }, excludedDomains, tlds);
        for (const match of line.matchAll(/\b(?:hostname|domain|host|issuer|jwks_uri|base_url|baseUrl|endpoint|url)\s*[:=]\s*["']([a-z0-9.-]+\.[a-z]{2,})(?::(\d+))?/gi)) addDomain(domains, match[1] + (match[2] ? `:${match[2]}` : ''), { path: relative, line: lineIndex + 1, context, source_sha256: sourceSha256 }, excludedDomains, tlds);
        if (context === 'source') for (const match of line.matchAll(/\bpackage\s+([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+)/gi)) addPackageDomain(domains, match[1], { path: relative, line: lineIndex + 1, context, source_sha256: sourceSha256 }, excludedDomains, tlds);
        if (context === 'source' && /(?:^|\/)pom\.xml$/.test(relative)) for (const match of line.matchAll(/<groupId>\s*([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+)\s*<\/groupId>/gi)) addPackageDomain(domains, match[1], { path: relative, line: lineIndex + 1, context, source_sha256: sourceSha256 }, excludedDomains, tlds);
        if (context === 'source' && /(?:^|\/)(?:build|settings)\.gradle(?:\.kts)?$/.test(relative)) for (const match of line.matchAll(/\b(?:group|groupId|namespace)\s*[:=]\s*["']([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+)["']/g)) addPackageDomain(domains, match[1], { path: relative, line: lineIndex + 1, context, source_sha256: sourceSha256 }, excludedDomains, tlds);
        for (const pattern of PATTERNS) {
          pattern.compiled.lastIndex = 0;
          const match = pattern.compiled.exec(line);
          if (!match) continue;
          const start = Math.max(0, match.index - 80);
          const end = Math.min(line.length, match.index + match[0].length + 80);
          patternCounts[pattern.id] = (patternCounts[pattern.id] || 0) + 1;
          filesWithMentions.add(relative);
          const mention = {
            mention_id: crypto.createHash('sha256').update(`${relative}:${lineIndex + 1}:${match.index + 1}:${pattern.id}:${sourceSha256}`).digest('hex').slice(0, 16),
            path: relative,
            line: lineIndex + 1,
            column: match.index + 1,
            context,
            source_sha256: sourceSha256,
            pattern_id: pattern.id,
            family: pattern.family,
            hint: pattern.hint,
            excerpt: redact(line.slice(start, end).trim())
          };
          const flags = advisoryFlags(line);
          if (flags.length) mention.advisory_flags = flags;
          mentions.push(mention);
        }
      }
    }
  }
  walk(root);
  mentions.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.column - b.column || a.pattern_id.localeCompare(b.pattern_id));
  libraries.sort((a, b) => a.path.localeCompare(b.path) || a.name.localeCompare(b.name));
  keyFiles.sort((a, b) => a.path.localeCompare(b.path));
  skippedFiles.sort((a, b) => a.path.localeCompare(b.path));
  const domainResults = [...domains.values()].sort((a, b) => a.hostname.localeCompare(b.hostname) || (a.port || 0) - (b.port || 0));
  const excludedDomainResults = [...excludedDomains.values()].sort((a, b) => a.hostname.localeCompare(b.hostname) || a.reason.localeCompare(b.reason));
  return {
    schema_version: '1.0.0',
    captured_at: new Date().toISOString(),
    scope: root,
    summary: `Found ${mentions.length} cryptographic mention locations, ${libraries.length} library mentions and ${domainResults.length} domain candidates; matches are reading leads, not findings.`,
    options: { include_generated: includeGenerated, skip_vendored: skipVendored, tracked_only: trackedOnly, tlds },
    metrics: {
      directory_entries_visited: visited,
      files_read: filesRead,
      files_scanned: filesScanned,
      files_with_mentions: filesWithMentions.size,
      mention_count: mentions.length,
      library_count: libraries.length,
      domain_candidate_count: domainResults.length,
      domain_candidate_evaluated_count: domainResults.length + excludedDomainResults.length,
      domain_candidate_excluded_count: excludedDomainResults.length,
      key_file_count: keyFiles.length,
      skipped_file_count: skippedFiles.length,
      pattern_counts: patternCounts
    },
    limitations,
    mentions,
    libraries,
    domains: domainResults,
    excluded_domains: excludedDomainResults,
    key_files: keyFiles,
    skipped_files: skippedFiles
  };
}

try {
  const { root, output, maxFiles, includeGenerated, tlds, skipVendored, trackedOnly } = parseArgs();
  const result = findCryptoMentions(root, output, maxFiles, includeGenerated, tlds, skipVendored, trackedOnly);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, JSON.stringify(result, null, 2) + '\n');
  console.log(`PASS: wrote ${result.mentions.length} mention locations, ${result.libraries.length} library mentions and ${result.domains.length} domain candidates to ${output}`);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
