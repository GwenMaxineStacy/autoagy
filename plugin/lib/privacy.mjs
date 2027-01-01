const valuePattern = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)|\b(?:sk-[\w-]{16,}|gh[opusr]_[\w-]{16,}|github_pat_[\w-]{16,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|xox[baprs]-[\w-]+|eyJ[\w-]+\.[\w-]+\.[\w-]+)|(?:\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+|\b(?:bearer|basic)\s+|(?:password|passwd|api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|secret|token|\bauthorization)["']?\s*[:=]\s*["']?)[^\s"',;]+|:\/\/[^\s/:@]+:[^\s/@]+@/gi;
export const redact = text => text.replace(valuePattern, '[REDACTED]');
const protectedStore = /(?:^|[_.-])(?:aws[_-]?access[_-]?key[_-]?id|(?:auth|ssh)[_-]?key|rootkey\.csv|cookies\.txt)(?=\.|$)|\.(?:keystore|gpg|asc)(?:\.|$)/i;
const sensitiveStem = /(?:^|[_.-])(?:(?:api|access|secret|openai)[_-]?keys?|(?:jwt|session|github|openai)[_-]?token|token|htpasswd|netrc|pgpass|passphrase|passwd|passwords?|env\.(?:local|development|staging|production|test))(?=$|\.)/i;
const credential = /^(?:(?:.*[_.-])?tokens?\.json$|auth\.json$|oauth.*\.json$|client[_-]?secret|id_(?:rsa|dsa|ecdsa|ed25519)|(?:.*[-_.])?(?:private[-_]?key|secrets?|credentials?|(?:access|auth|refresh|api|id|bearer)[_-]?token|service[-_]?account|application_default_credentials)(?:[-_.]|$)|kubeconfig|authorized_keys|shadow$|.*\.(?:env(?:\..*)?|pem|key|p12|pfx|kdbx|jks|ppk|keychain(?:-db)?|tfstate.*|tfvars.*)$)/i;
// Only a bare token source file gets this exception. Provider prefixes,
// backups, data extensions and credential containers retain their protection.
const tokenSource = /^token\.(?:[cm]?[jt]s|[jt]sx|py|go|rs)$/i;
export const sensitive = name => protectedStore.test(name) || credential.test(name) ||
  (sensitiveStem.test(name) && !tokenSource.test(name));
export const privateStore = name => /^(?:keyrings|\.mozilla|\.pki|\.password-store)$/i.test(name);
export const privatePath = file => file.split('/').some(name => privateStore(name) || sensitive(name)) || /(?:^|\/)(?:Library\/(?:Keychains|Cookies)|\.ssh|\.gnupg|\.aws|\.azure|\.kube|\.gemini|\.codex|\.agents|\.config|\.docker|(?:[^/]*\.)?env(?:\..*)?|\.npmrc|\.netrc|\.pgpass|\.git-credentials|id_(?:rsa|ecdsa|ed25519|dsa)|auth\.json|[^/]*\.(?:pem|key|p12|pfx|kdbx|keychain(?:-db)?))(\/|$)/i.test(file) ||
  /^\/(?:proc|dev|sys|run|boot|root|var\/lib|etc\/(?:shadow-?|gshadow-?|ssl\/private)|private\/(?:etc\/(?:master\.passwd|sudoers|ssl\/private)|var\/(?:db|root|protected)))(?:\/|$)/i.test(file);

// The value of a structured credential may have no recognizable prefix.
export function sanitize(key, value) {
  if (/^(?:authorization|cookie|password|passwd|(?:api|private)[_-]?key|(?:access|refresh|api)[_-]?token|token|secret)$/i.test(key)) {
    return '[REDACTED]';
  }
  return typeof value === 'string' ? redact(value) : value;
}
