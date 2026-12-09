# formguard/server-sdk: FormGuard verifier for PHP

[![Packagist](https://img.shields.io/packagist/v/formguard/server-sdk)](https://packagist.org/packages/formguard/server-sdk)
[![PHP](https://img.shields.io/packagist/php-v/formguard/server-sdk)](https://packagist.org/packages/formguard/server-sdk)
[![CI](https://github.com/formguard-org/server-sdk-php/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/formguard-org/server-sdk-php/actions/workflows/ci.yml)
[![licence](https://img.shields.io/packagist/l/formguard/server-sdk)](LICENSE)

Enforce [FormGuard](https://formguard.org/)'s form-field checks on your server. The FormGuard
browser script checks the email, phone and URL fields of your forms and adds a signed result to
the form; this package verifies that result offline (Ed25519), checks that it belongs to the
values that were actually submitted, and tells you which fields to reject, with the visitor
message in their language. It takes the submitted form as an array (`$_POST`, Laravel's
`$request->all()`, Symfony's `$request->request->all()`). PHP ≥ 7.4, no required dependencies, MIT.

<!-- install:php -->
```sh
composer require formguard/server-sdk
```
<!-- /install -->

```php
$d = FormGuard\Sdk\FormGuard::verify($_POST, 'example.com', [
    'fields' => ['email' => 'email', 'phone' => 'phone'],   // always list your fields
]);
if ($d->blocked()) { http_response_code(422); echo json_encode($d->errors()); exit; }
// ... handle the submission
```

Guide: [server-side verification](https://formguard.org/docs/server-side-verification/) ·
[protocol](https://formguard.org/docs/protocol/) · [reason codes](https://formguard.org/docs/reason-codes/) ·
[formguard.org](https://formguard.org/)

Source and issues: [formguard-org/formguard](https://github.com/formguard-org/formguard) (this
package is developed in `open/server-sdk/php/` there; pull requests go to that repository).

## How it decides

Two steps for every field you declare (`fields`):

1. **Value syntax, checked here** (spec §2.1, `Syntax`; the same rules as the browser script, the
   WordPress plugin and the API). Every declared email, phone and URL value, in every `fail_mode`,
   with or without a token, also when JavaScript was off or the form was posted directly: junk
   such as `>!@#$%^&*().t t@example.com`, `1-800-FLOWERS` or `javascript:alert(1)` blocks with
   `syntax` (or `unsupported_scheme`) and the type's message. A field without a valid token
   entry bound to its value (no token, a field the token does not list, a changed value: the API
   gave no answer for it) gets the fallback too: a phone number must also have 4–17 digits (6–17
   with a `+`), else `too_short` / `too_long`. An API result for the same value does not undo a syntax failure.
2. **The signed result** (`formguard_token`) the FormGuard browser script adds to your form:
   every other result comes from the FormGuard API, carried in the token and verified locally
   here (Ed25519). A field without a usable result is decided by `fail_mode` (open by default).

An email address that passes step 1 but cannot be hashed (spec §2: its domain fails IDNA, or it
is non-ASCII and ext-intl is missing) has no result (binding `unhashable`): `fail_mode` decides;
it is never a syntax error. The public keys are downloaded once a day; that request carries no
visitor data.

> **Always pass `fields`.** Without it the SDK examines only the fields the token names — and a
> field the browser never sent (JavaScript off, a direct POST, a bot) is then never examined at
> all, not even its syntax.

MIT licence, PHP ≥ 7.4, no required dependencies.

| Extension | Needed for |
|---|---|
| `mbstring` | required (also PCRE with Unicode support, standard in PHP) |
| `sodium` (bundled since PHP 7.2) | verifying tokens; without it every token is `sodium_missing` |
| `intl` (optional) | binding email addresses with a non-ASCII domain or local part, and IDN site domains |
| `posix` (optional) | the key cache directory: checking that it is yours (without it and without APCu, keys are kept for one request only) |
| `apcu` (optional) | sharing the keys between processes in memory, when you turn it on (`'apcu' => true`) |

## What `FormGuard::verify()` does

1. Reads `formguard_token` from the form and verifies it: signature (keys from
   `https://api.formguard.org/v1/keys.json`, cached for 24 h — see [Key cache](#key-cache) —,
   refetched once on an unknown key id, at most one fetch per 10 min), `v` 2, time window (60 s skew), site domain
   (`sd` must equal your configured domain after spec §4.1 normalisation: lowercased, IDNA
   A-label, one leading `www.` stripped when a dot remains; `www.example.com` and `example.com`
   are one site).
2. For each declared field, checks its syntax (spec §2.1, see above). Then it checks that the
   submitted value is the one the API checked (hash binding; for an email also the domain the API checked, the token's `d`) and applies the
   spec's blocking table (`open/spec/README.md` §5) to the API's status: `invalid` blocks,
   `risky` only for reasons whose rule is on, `valid` and `unknown` never.
3. A field without a usable result (no token, expired, value changed): `fail_mode` `open`
   (default) lets it pass; `closed` blocks it with a "please submit again" message.

```php
$d = FormGuard::verify($_POST, 'example.com', [
    'fields'    => ['email' => 'email', 'phone' => 'phone', 'website' => 'url'], // recommended
    'fail_mode' => 'closed',
    'rules'     => ['block_parked' => true],
]);
$d->accepted;                 // bool (also $d->blocked())
$d->errors();                 // ['email' => 'This looks like a temporary inbox. …']
$d->reasons;                  // [['field' => 'email', 'reason' => 'disposable']]
$d->field('email');           // FieldOutcome: accepted, blocking, status, reasons, source (local|api|none|empty), binding, message
$d->message;                  // form-level message (fail_mode closed, no token, nothing to attach it to)
$d->tokenValid; $d->tokenReason;
```

Without `fields`, only the fields named in the authentic token are verified (and syntax-checked).
List your fields so a bot cannot leave one out of the token, and so a field the browser never
sent is still checked. Messages come from `open/spec/messages.json` (the same
words as the browser script) in the visitor's language (`Accept-Language`; force one with
`lang`, override texts by key with `messages`).

| Option | Default | |
|---|---|---|
| `fields` | from the token | `[name => 'email'\|'phone'\|'url']` — pass it: without it, unsent fields are never examined |
| `fail_mode` | `open` | `open` \| `closed` |
| `rules` | `Policy::DEFAULTS` | spec §5, for `risky` results only (`invalid` blocks, a temporary inbox included; `free_provider` is information only — the browser script's "business addresses only" and "accept temporary inboxes" settings are not part of the SDK): `block_typo` (on), `block_premium_rate` (on), `block_parked`, `block_voip`, `block_unreachable`, `block_risky` (off; any risky reason not in the table). The same rules as the browser script; its camelCase names (`blockTypo`) and the older `block_typos` are also accepted |
| `lang`, `messages` | `Accept-Language`, built in | |
| `keys` | shared `KeyStore` | `KeyStore`, `KeySet` or a keys.json document |
| `api_base` | `https://api.formguard.org` | |

`FormGuard::verifyFields($token, [['name'=>…,'type'=>…,'value'=>…]], 'example.com', $options)`
is the same with explicit fields.

### Key cache

A PHP request does not keep memory between requests, so the keys are kept in the first of:

1. the directory you pass as `cache_dir`: `'keys' => new KeyStore(['cache_dir' => '/var/lib/myapp/formguard'])`;
2. APCu, only when you turn it on with `'apcu' => true` and the extension is loaded and enabled
   (`apc.enabled`; on the command line also `apc.enable_cli`);
3. the directory `formguard-<uid>` in `sys_get_temp_dir()`, where `<uid>` is the user id the PHP
   process runs as (e.g. `/tmp/formguard-33`);
4. without any of these: memory, which in PHP lasts one request, so every request fetches the
   keys again.

A cache directory is created with mode 0700 when it is missing, and files in it are written
0600. It is only used when it is a real directory (not a symlink) owned by the PHP process's
user and not writable by group or others, and a file in it is only read when it is a regular
file with the same owner and also not writable by group or others. Anything else is ignored and
nothing is written there: if another user of the machine creates `formguard-<uid>` first, the
store refuses it and keeps the keys in memory. Checking the owner needs ext-posix; without it no
directory is used.

APCu is off unless you turn it on: its memory is shared by all PHP-FPM pools of one PHP-FPM
master, so code of other people in another pool of the same master could read or replace the
cached keys. Turn it on only when the PHP-FPM master is yours alone:
`'keys' => new KeyStore(['apcu' => true])`.
`'cache_dir' => false` turns off the directory.

### Checking other values: `Syntax`

The syntax rules are public, for inputs you validate yourself:

```php
use FormGuard\Sdk\Syntax;

Syntax::check('email', $value);     // null (passes) or 'syntax'
Syntax::check('url', $value);       // null, 'syntax' or 'unsupported_scheme' (mailto:, javascript: …)
Syntax::fallback('phone', $value);  // check() plus the digit bounds: 'too_short' / 'too_long'
```

`check()` needs no network. Use `fallback()` only when you have no API answer for the value.
An empty value is not a value: skip it (required-ness is your form's job).

## Security notes

- **List your fields** (`'fields' => [...]`). Without it the SDK verifies the fields the token names,
  and a token's field names are whatever the browser (or a bot) sent to the API: a bot can get a
  token for a harmless name and submit your real field unchecked — not even its syntax is checked.
  Do not trust token field names.
- **`'fail_mode' => 'open'` (the default) gives no protection against scripted clients.** A bot that
  posts the form without a token, or with a broken one, passes (only the syntax check of your
  declared fields still applies). Use `'closed'` if a token must be
  present. Even then a token only proves that the API checked exactly these values for your site
  domain, not that a human used your form (`sd` comes from a header any non-browser client can
  set; spec §6).

## Low level

```php
use FormGuard\Sdk\Token\{KeySet, KeyStore, Verifier};

$keys = (new KeyStore())->keySet();          // or KeySet::fromJson($keysJson)
$r = (new Verifier($keys, 'example.com'))->verify($token, $fields, ['valid', 'unknown']);
$r->accepted; $r->reason; $r->tokenValid();
$r->field('email')->binding;                 // bound | missing | type_mismatch | hash_mismatch | domain_mismatch | unhashable | empty
```

Token reasons: `malformed`, `sodium_missing`, `unknown_kid`, `bad_signature`, `bad_version`,
`not_yet_valid`, `expired`, `site_mismatch`; field reasons:
`field_missing`, `type_mismatch`, `hash_mismatch`, `domain_mismatch`, `unhashable`, `status_rejected`. Hashing (spec §2–3): `Email::canonicalize()`,
`Hash::email()`, `Hash::value()`; without ext-intl only ASCII addresses can be bound (others are
`unhashable` for the low-level verifier, never hashed differently from the spec; `FormGuard::verify()`
treats them as "no result", fail_mode, not as a syntax error). PHP's `mb_strtolower()` before 8.3 ignores
the Greek final sigma; `Email::lower()` applies it.

**Phone country (`c`, spec §6, since 2026-12-08).** A bound phone field's result exposes the
token's `c` as `$r->field('tel')->country`: the number's country (ISO 3166-1 alpha-2) whenever the API read a
valid number, else `null` (also in tokens from an earlier API). A site that accepts phone
numbers from some countries only can check it itself: a `$r->field('tel')->country` not on its list is not allowed,
and a `valid` / `risky` phone result without one should be treated as not allowed too (spec §6;
the WordPress plugin does exactly this). The one-call helpers do not apply a country list:
their policy takes the API's status and reasons only, so check `country` yourself as above.


## Tests

```
composer install && vendor/bin/phpunit
```

Spec vectors (`open/spec/vectors.json`), the value-syntax vectors (`open/spec/syntax-vectors.json`,
read from the spec directory; skipped outside the monorepo), the token cases shared with the Node and Python SDKs
(`open/server-sdk/testdata/v2.json`, generated by `testdata/gen_v2.py`), `FormGuard::verify()`,
the key cache (directory, ownership and mode checks, APCu when loaded), and a check that `src/messages.json` equals `open/spec/messages.json`
(refresh: `cp open/spec/messages.json open/server-sdk/php/src/messages.json`).
