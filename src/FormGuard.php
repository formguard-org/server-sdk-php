<?php
/**
 * One call per form submission: FormGuard::verify($_POST, 'example.com').
 *
 * First the SDK's own check, value syntax (spec §2.1, Syntax), on every declared field in every
 * fail_mode, with or without a token; then the verdict token (spec §6, token v2, open/spec/README.md
 * §6 and §7): every other verdict comes from the API via the token; site rules (Policy) and
 * fail_mode decide what blocks. Ported from
 * open/server-sdk/python/src/formguard_verify/verify.py (verify(), verify_form(), _decide());
 * same behaviour as the Node SDK (open/server-sdk/node/src/verify.ts).
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

use FormGuard\Sdk\Token\FieldVerdict;
use FormGuard\Sdk\Token\KeySet;
use FormGuard\Sdk\Token\KeyStore;
use FormGuard\Sdk\Token\Verifier;
use FormGuard\Sdk\Token\VerifyResult;

final class FormGuard
{
    public const TOKEN_FIELD = 'formguard_token';
    private const TYPES = ['email', 'phone', 'url'];
    private const ALL = ['valid', 'invalid', 'risky', 'unknown']; // the Policy decides, not the verifier

    /** @var array<string,KeyStore> */
    private static $stores = [];

    /**
     * Verify a submitted form.
     *
     * @param array<string,mixed> $form the submitted form ($_POST); the token is its `formguard_token`
     * @param string $site your site's domain, e.g. 'example.com'
     * @param array<string,mixed> $options
     *   fields: [name => email|phone|url] the fields to check and that must carry a verdict
     *           (default: the fields named in the authentic token — then a field the browser never
     *           sent is never examined, not even its syntax; always list yours so none can be left
     *           out and each is bound to your type, spec §6 type_mismatch)
     *   site_key: only if you use one · fail_mode: 'open' (default) | 'closed'
     *   rules: Policy rules · messages: [key => text] · lang: message language (default: the
     *   visitor's Accept-Language) · keys: KeyStore|KeySet|keys.json · api_base · skew · clock
     */
    public static function verify(array $form, string $site, array $options = []): Decision
    {
        if (Site::normalize($site) === '') {
            throw new \InvalidArgumentException("FormGuard::verify() needs your site's domain, e.g. 'example.com'");
        }
        $token = $options['token'] ?? ($form[self::TOKEN_FIELD] ?? '');
        $token = is_string($token) ? trim($token) : '';
        $types = $options['fields'] ?? null;
        if (!is_array($types)) {
            $types = [];
            if ($token !== '') {
                $r = self::verifyToken($token, [], $site, $options);
                if ($r->tokenValid()) {
                    foreach ($r->payload['f'] as $e) {
                        if (is_array($e) && is_string($e['n'] ?? null) && in_array($e['t'] ?? null, self::TYPES, true)
                            && !isset($types[$e['n']])) {
                            $types[$e['n']] = $e['t'];
                        }
                    }
                }
            }
        }
        $fields = [];
        foreach ($types as $name => $type) {
            if (!in_array($type, self::TYPES, true)) {
                continue;
            }
            $v = $form[$name] ?? '';
            $fields[] = ['name' => (string) $name, 'type' => $type, 'value' => is_string($v) ? $v : ''];
        }
        if (!isset($options['lang'])) {
            $options['lang'] = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? 'en';
        }
        return self::verifyFields($token, $fields, $site, $options);
    }

    /**
     * Lower level: verify explicit fields against a token.
     *
     * @param string|null $token the `formguard_token` value ('' or null when absent)
     * @param array<int,array{name:string,type:string,value:string}> $fields
     * @param array<string,mixed> $options as for verify()
     */
    public static function verifyFields(?string $token, array $fields, string $site, array $options = []): Decision
    {
        $tok = trim((string) $token);
        $result = ($tok !== '' && Site::normalize($site) !== '') ? self::verifyToken($tok, $fields, $site, $options) : null;
        $policy = new Policy(is_array($options['rules'] ?? null) ? $options['rules'] : []);
        $failMode = ($options['fail_mode'] ?? 'open') === 'closed' ? 'closed' : 'open';
        $messages = is_array($options['messages'] ?? null) ? $options['messages'] : [];
        $lang = is_string($options['lang'] ?? null) ? $options['lang'] : 'en';

        $outcomes = [];
        $reasons = [];
        $anyValue = false;
        foreach ($fields as $f) {
            $o = self::decideField((string) $f['name'], (string) $f['type'], (string) ($f['value'] ?? ''),
                $result, $policy, $failMode, $messages, $lang);
            $anyValue = $anyValue || $o->source !== 'empty';
            $outcomes[] = $o;
            foreach ($o->blocking as $b) {
                $reasons[] = ['field' => $o->name, 'reason' => $b];
            }
        }
        $message = null;
        if ($failMode === 'closed' && !($result !== null && $result->tokenValid()) && !$anyValue) {
            // Nothing to show a message on, but the form has no usable token: block it as a whole.
            $reasons[] = ['field' => '', 'reason' => 'unverified'];
            $message = Messages::forReason('email', 'unverified', null, $messages, $lang);
        }
        return new Decision($reasons, $outcomes, $message, $tok !== '', $result);
    }

    /**
     * @param array<int,array{name:string,type:string,value:string}> $fields
     * @param array<string,mixed> $options
     */
    private static function verifyToken(string $token, array $fields, string $site, array $options): VerifyResult
    {
        $store = self::store($options);
        $siteKey = isset($options['site_key']) ? (string) $options['site_key'] : null;
        $skew = (int) ($options['skew'] ?? 60);
        $clock = $options['clock'] ?? null;
        $r = (new Verifier($store->keySet(), $site, $siteKey, $skew, $clock))->verify($token, $fields, self::ALL);
        if ($r->reason === 'unknown_kid') {
            $fresh = $store->refresh();
            if ($fresh !== null) {
                $r = (new Verifier($fresh, $site, $siteKey, $skew, $clock))->verify($token, $fields, self::ALL);
            }
        }
        return $r;
    }

    /** @param array<string,mixed> $options */
    private static function store(array $options): KeyStore
    {
        $k = $options['keys'] ?? null;
        if ($k instanceof KeyStore) {
            return $k;
        }
        if ($k !== null) {
            return KeyStore::fixed($k);
        }
        $base = (string) ($options['api_base'] ?? KeyStore::DEFAULT_API);
        if (!isset(self::$stores[$base])) {
            self::$stores[$base] = new KeyStore(['api_base' => $base]);
        }
        return self::$stores[$base];
    }

    /** @param array<string,string> $messages */
    private static function decideField(string $name, string $type, string $raw, ?VerifyResult $result, Policy $policy,
        string $failMode, array $messages, string $lang): FieldOutcome
    {
        $o = new FieldOutcome($name, $type);
        $value = Email::trim($raw);
        if ($value === '' || ($value === null && $raw === '')) {
            $o->source = 'empty';
            $o->status = 'valid';
            return $o; // required-ness is the form's job
        }
        $fv = $result !== null ? $result->field($name) : null;
        $o->binding = $fv !== null ? $fv->binding : null;
        $blocking = [];
        $tokenValid = $result !== null && $result->tokenValid();
        $bound = $tokenValid && $fv !== null && $fv->binding === FieldVerdict::BOUND;
        // Value syntax (spec §2.1), the SDK's own check: every declared field, in every fail_mode,
        // before the token. Decided per field: only a field with a valid token entry bound to its
        // value has an API answer; every other field (no valid token, not in the token, a changed
        // value) gets the fallback (phone digit bounds) too. Invalid UTF-8 is a syntax error.
        $local = $value === null ? 'syntax' : ($bound ? Syntax::check($type, $value) : Syntax::fallback($type, $value));
        if ($local !== null) {
            // The API's answer for the same value does not undo it; its reasons are kept.
            $o->source = 'local';
            $o->status = 'invalid';
            $o->reasons = array_values(array_unique(array_merge([$local], $bound ? $fv->reasons : [])));
            $blocking = [$local];
        } elseif ($bound) {
            $o->source = 'api';
            $o->status = $fv->status ?? 'unknown';
            $o->reasons = $fv->reasons;
            $blocking = $policy->blocking($type, $fv->reasons, $fv->status);
        } elseif ($failMode === 'closed') {
            // No usable verdict — also an address that passes §2.1 but cannot be hashed (binding
            // `unhashable`: an IDNA failure, or a non-ASCII address without ext-intl); that is
            // never `syntax`. The visitor can resubmit once the browser script has checked it.
            $blocking = ['unverified'];
            $o->reasons = $blocking;
        }
        $o->blocking = Messages::order($blocking, false);
        $o->accepted = $o->blocking === [];
        if (!$o->accepted) {
            $o->message = Messages::forReason($type, $o->blocking[0], null, $messages, $lang);
        }
        return $o;
    }
}
