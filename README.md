# FormGuard PHP server SDK

Server-side half of [FormGuard protocol v1](https://github.com/formguard-org/formguard/blob/main/open/spec/README.md): email canonicalisation and
hashing, offline verification of the signed verdict token, and the local field checks that
run when no token is available. MIT licence, PHP ≥ 7.4, no required dependencies.

```
composer require formguard/server-sdk
```

| Extension | Needed for |
|---|---|
| `mbstring` | required |
| `sodium` (bundled since PHP 7.2) | verifying tokens; without it every token is rejected with reason `sodium_missing` |
| `intl` (optional) | hashing addresses with a non-ASCII domain (IDNA UTS-46, non-transitional) or a non-ASCII local part (NFC) |

**Without ext-intl** only ASCII addresses can be hashed. A non-ASCII address is then
"unsupported" (`Email::isUnsupported()`), the verifier marks the field `unhashable` and skips
token binding for it, and the local checks decide. Nothing is ever hashed differently from the
spec: an address is either hashed exactly per §2 or not at all.

### Known differences from the Python reference

Checked by a differential run against `open/spec/gen_vectors.py`: all 28 email vectors and
6 value vectors in `open/spec/vectors.json` match, including `user@example.com..` (two
trailing dots), which the reference and this SDK both reject as not hashable. Remaining
edge cases:
- ICU's UTS-46 accepts symbol code points that IDNA2008 disallows (☃, emoji); the SDK
  re-checks the mapped labels for general category S* and rejects them, as the reference
  does. Other IDNA2008 DISALLOWED classes are not re-checked; such domains are vanishingly
  rare in form input, and a mismatch only means token binding falls back to local checks.
- `mb_strtolower()` before PHP 8.3 ignores the Greek final-sigma rule; the SDK lowercases via
  `Email::lower()`, which applies it on every PHP version (needs ext-intl, like all non-ASCII input).

## Hashing (§2–3)

```php
use FormGuard\Sdk\Email;
use FormGuard\Sdk\Hash;

Email::canonicalize('First.Last+shop@googlemail.com');
// ['domain' => 'googlemail.com', 'canonical' => 'firstlast@gmail.com']
Hash::email('First.Last+shop@googlemail.com'); // sha256 hex of the canonical address
Hash::value(' +31 6 12345678 ');               // phone / URL: sha256 of the trimmed value
```

## Verifying a token (§6)

```php
use FormGuard\Sdk\Token\KeySet;
use FormGuard\Sdk\Token\Verifier;

$keys = KeySet::fromJson($cachedKeysJson); // {"v":1,"alg":"Ed25519","keys":{kid: b64url}} from GET {api}/v1/keys.json, cache 24 h
$verifier = new Verifier($keys, 'fg_pub_yoursitekey'); // 60 s clock skew by default

$result = $verifier->verify($_POST['formguard_token'] ?? '', [
    ['name' => 'your-email', 'type' => 'email', 'value' => $_POST['your-email']],
    ['name' => 'phone',      'type' => 'phone', 'value' => $_POST['phone']],
], ['valid', 'unknown']); // statuses you accept; 'unknown' is always accepted (§5)

$result->accepted;      // bool
$result->reason;        // 'ok' or a reason below
$result->tokenValid();  // signature, time window and site key are fine
$result->field('your-email')->binding; // bound | missing | hash_mismatch | unhashable | empty
$result->field('your-email')->status;  // API status for a bound field
$result->field('your-email')->reasons; // API reason codes
```

Token-level reasons (token unusable — follow your `fail_mode`): `malformed`,
`sodium_missing`, `unknown_kid` (refresh keys.json once, then retry), `bad_signature`,
`bad_version`, `not_yet_valid`, `expired`, `site_key_mismatch`.
Field-level reasons (token authentic, a field not covered/accepted): `field_missing`,
`hash_mismatch`, `status_rejected`. Empty fields need no token entry.

## Local checks (§7)

```php
use FormGuard\Sdk\Check\{Lists, EmailCheck, PhoneCheck, UrlCheck};
use FormGuard\Sdk\Policy;

$lists = Lists::fromDirectory('/path/to/formguard/lists'); // open/lists/; missing files = empty
$r = (new EmailCheck($lists))->check('john@gmial.com');
$r->status;     // valid | invalid | risky
$r->reasons;    // ['typo_suspected']
$r->suggestion; // 'gmail.com'

$policy = new Policy(['block_disposable' => true, 'block_role' => false]);
$policy->blocking('email', $r->reasons, null, $r->details); // reasons that block under your rules
```

- **Email**: pragmatic syntax (Unicode letters/numbers in local part and domain allowed;
  quoted local parts allowed; IP literals, dotless domains and comments rejected),
  `disposable` (domain or any parent domain listed), `role_account`, `free_provider`,
  `typo_suspected` with a suggestion — from the typo map, or a top domain at edit distance 1.
  Only typo-map hits block (rule `block_typos`); edit-distance guesses are suggestions.
- **Phone — basic plausibility only, not libphonenumber**: allowed characters, digit count
  (6–15, international 7–15), a known country calling code for international numbers, and a
  coarse allowed-countries rule by calling code (shared codes like +1 cannot be told apart).
  Region validity and line type (mobile/VoIP) come only from the API.
- **URL**: syntax, `unsupported_scheme` (only http/https; a missing scheme is fine),
  `private_address` (localhost, `.local` etc., and IP literals in one explicit range table
  shared with the Node and Python SDKs: 0/8, 10/8, 100.64/10 CGNAT, 127/8, 169.254/16,
  172.16/12, 192.0.0/24, documentation 192.0.2/24, 198.51.100/24, 203.0.113/24, 192.88.99/24,
  192.168/16, benchmarking 198.18/15, multicast 224/4, reserved 240/4; IPv6 ::, ::1, 100::/64,
  2001:db8::/32, ULA fc00::/7, link-local fe80::/10, multicast ff00::/8; an IPv4-mapped IPv6
  address is judged by its IPv4 part). PHP's `FILTER_FLAG_NO_PRIV_RANGE`/`NO_RES_RANGE` are
  not used: their coverage differs between PHP versions (8.3 misses CGNAT, multicast,
  documentation, benchmarking and mapped addresses). `UrlCheck::isPrivateIp()` is public.
- Name heuristics and `gibberish` are browser-only for now.

## Tests

```
composer install && vendor/bin/phpunit
```

Runs every vector in `open/spec/vectors.json` (with and without intl), the token cases
(valid, expired, not yet valid, wrong site key, tampered payload/signature, other key, hash
mismatch, missing field, unknown kid, status rules, malformed) and each local check against
the small fixture lists in `tests/fixtures/lists/`.
