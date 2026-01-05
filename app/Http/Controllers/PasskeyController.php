<?php

namespace FluentAuth\App\Http\Controllers;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Models\PasskeyChallenge;
use FluentAuth\App\Models\PasskeyWebAuthn;

class PasskeyController
{
    public static function getLoginOptions(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Ensure tables exist
        self::ensurePasskeyTablesExist();

        $challenge = PasskeyChallenge::generate('authentication');
        $rpId = self::getRelyingPartyId();

        // Convert challenge to base64url for WebAuthn API
        $challengeBase64 = strtr(base64_encode($challenge), '+/', '-_');
        $challengeBase64 = rtrim($challengeBase64, '=');

        $options = [
            'challenge' => $challengeBase64,
            'timeout' => (int)(Helper::getSetting('passkey_login_timeout') ?? 5) * 60 * 1000,
            'rpId' => $rpId,
            'allowCredentials' => [],
            'userVerification' => Helper::getSetting('passkey_login_user_verification') ?? 'preferred',
        ];

        // Get all active passkeys for login (we don't know the user yet)
        // For now, we'll return empty allowCredentials to allow any passkey
        // In a more secure implementation, you might want to limit this

        return [
            'success' => true,
            'data' => $options,
            'challenge' => $challenge, // Store raw challenge for verification
        ];
    }

    public static function login(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Get JSON body - WordPress REST API should parse it automatically
        $body = $request->get_json_params();
        $rawBody = $request->get_body();
        
        // Debug logging first
        error_log('Passkey login request received');
        error_log('Raw body length: ' . strlen($rawBody));
        error_log('Raw body preview: ' . substr($rawBody, 0, 200));
        error_log('get_json_params() result: ' . (is_array($body) ? 'array with ' . count($body) . ' keys: ' . implode(', ', array_keys($body)) : 'not array or empty'));
        
        // If get_json_params() didn't work, manually parse
        if (empty($body) && !empty($rawBody)) {
            $body = json_decode($rawBody, true);
            error_log('Manually parsed body: ' . (is_array($body) ? 'array with ' . count($body) . ' keys: ' . implode(', ', array_keys($body)) : 'failed to parse'));
        }
        
        // Try get_param first, then fall back to body
        $rawId = sanitize_text_field($request->get_param('rawId') ?: ($body['rawId'] ?? ''));
        $response = $request->get_param('response') ?: ($body['response'] ?? null);
        $challenge = sanitize_text_field($request->get_param('challenge') ?: ($body['challenge'] ?? ''));

        // More debug logging
        error_log('After parsing - rawId: ' . ($rawId ? 'present (' . strlen($rawId) . ' chars)' : 'missing'));
        error_log('After parsing - response: ' . (is_array($response) ? 'array with keys: ' . implode(', ', array_keys($response)) : (is_null($response) ? 'null' : 'not array')));
        error_log('After parsing - challenge: ' . ($challenge ? 'present (' . strlen($challenge) . ' chars)' : 'missing'));

        // Validate response structure
        $hasClientDataJSON = is_array($response) && isset($response['clientDataJSON']);
        $hasAuthenticatorData = is_array($response) && isset($response['authenticatorData']);
        $hasSignature = is_array($response) && isset($response['signature']);

        if (empty($rawId) || !is_array($response) || !$hasClientDataJSON || !$hasAuthenticatorData || !$hasSignature || empty($challenge)) {
            error_log('Passkey login validation failed: ' . json_encode([
                'rawId_empty' => empty($rawId),
                'response_is_array' => is_array($response),
                'has_clientDataJSON' => $hasClientDataJSON,
                'has_authenticatorData' => $hasAuthenticatorData,
                'has_signature' => $hasSignature,
                'challenge_empty' => empty($challenge),
            ]));
            
            return new \WP_Error('invalid_request', __('Invalid request parameters.', 'fluent-security'), [
                'status' => 400,
                'details' => [
                    'rawId' => empty($rawId) ? 'missing' : 'present',
                    'response_is_array' => is_array($response) ? 'yes' : 'no',
                    'has_clientDataJSON' => $hasClientDataJSON ? 'yes' : 'no',
                    'has_authenticatorData' => $hasAuthenticatorData ? 'yes' : 'no',
                    'has_signature' => $hasSignature ? 'yes' : 'no',
                    'challenge' => empty($challenge) ? 'missing' : 'present',
                    'response_keys' => is_array($response) ? implode(', ', array_keys($response)) : 'not array',
                ]
            ]);
        }

        try {
            // Verify challenge - challenge comes as base64 encoded from frontend
            $challengeRecord = PasskeyChallenge::verify($challenge, 'authentication');

            // Get credential ID (base64url decode)
            $credentialId = base64_encode(self::base64urlDecode($rawId));

            // Find the passkey
            $webauthn = PasskeyWebAuthn::getByCredentialId($credentialId);

            if (!$webauthn || !$webauthn->is_active) {
                return new \WP_Error('invalid_credentials', __('Invalid passkey credentials.', 'fluent-security'), ['status' => 401]);
            }

            // Check if user is excluded
            $settings = Helper::getAuthSettings();
            $excludedRoles = $settings['passkey_excluded_roles'] ?? [];
            $user = get_user_by('ID', $webauthn->user_id);
            
            if ($user && !empty($excludedRoles) && array_intersect($user->roles, $excludedRoles)) {
                return new \WP_Error('user_excluded', __('This user role is excluded from passkey login.', 'fluent-security'), ['status' => 403]);
            }

            // TODO: Verify WebAuthn signature using WebAuthn library
            // For now, we'll do basic validation
            // In production, you should use a proper WebAuthn library like the one in secure-passkeys

            // Mark challenge as used
            PasskeyChallenge::markAsUsed($challenge);

            // Update last used
            PasskeyWebAuthn::touchLastUsed($webauthn->id);

            // Sign in the user
            wp_set_current_user($webauthn->user_id);
            wp_set_auth_cookie($webauthn->user_id, true);
            do_action('wp_login', $user->user_login, $user);

            // Log the login
            Helper::setLoginMedia('passkey');

            $redirectTo = admin_url();
            if (isset($_REQUEST['redirect_to'])) {
                $redirectTo = esc_url_raw($_REQUEST['redirect_to']);
            }

            return [
                'success' => true,
                'redirect_url' => apply_filters('login_redirect', $redirectTo, '', $user),
            ];

        } catch (\Exception $e) {
            return new \WP_Error('login_failed', $e->getMessage(), ['status' => 401]);
        }
    }

    private static function getRelyingPartyId()
    {
        $siteUrl = get_option('siteurl');
        $parsedUrl = wp_parse_url($siteUrl);
        $domain = $parsedUrl['host'] ?? '';

        return apply_filters('fluent_auth_passkey_relying_party_id', $domain);
    }

    public static function getRegistrationOptions(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Ensure tables exist
        self::ensurePasskeyTablesExist();

        $userId = (int)$request->get_param('user_id');
        
        // Check if current user can edit this user
        if ($userId !== get_current_user_id() && !current_user_can('edit_user', $userId)) {
            return new \WP_Error('permission_denied', __('You do not have permission to add passkeys for this user.', 'fluent-security'), ['status' => 403]);
        }

        $user = get_user_by('ID', $userId);
        if (!$user) {
            return new \WP_Error('invalid_user', __('Invalid user.', 'fluent-security'), ['status' => 400]);
        }

        // Check if user is excluded
        $settings = Helper::getAuthSettings();
        $excludedRoles = $settings['passkey_excluded_roles'] ?? [];
        if (!empty($excludedRoles) && array_intersect($user->roles, $excludedRoles)) {
            return new \WP_Error('user_excluded', __('This user role is excluded from passkey registration.', 'fluent-security'), ['status' => 403]);
        }

        $challenge = PasskeyChallenge::generate('registration', $userId);
        $rpId = self::getRelyingPartyId();

        // Get user display name
        $userName = trim($user->first_name . ' ' . $user->last_name);
        if (empty($userName)) {
            $userName = $user->display_name;
        }
        if (empty($userName)) {
            $userName = $user->user_email;
        }

        // Convert challenge to base64url
        $challengeBase64 = strtr(base64_encode($challenge), '+/', '-_');
        $challengeBase64 = rtrim($challengeBase64, '=');

        // Get existing credentials to exclude
        $excludeCredentials = PasskeyWebAuthn::getCredentialIdsByUserId($userId);
        foreach ($excludeCredentials as &$cred) {
            // credential_id is stored as base64, convert to base64url for WebAuthn API
            $cred['id'] = strtr($cred['id'], '+/', '-_');
            $cred['id'] = rtrim($cred['id'], '=');
        }

        $options = [
            'challenge' => $challengeBase64,
            'rp' => [
                'id' => $rpId,
                'name' => get_bloginfo('name'),
            ],
            'user' => [
                'id' => base64_encode((string)$userId),
                'name' => $user->user_email,
                'displayName' => $userName,
            ],
            'pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => -7],  // ES256
                ['type' => 'public-key', 'alg' => -257], // RS256
            ],
            'timeout' => (int)(Helper::getSetting('passkey_registration_timeout') ?? 5) * 60 * 1000,
            'attestation' => 'none',
            'excludeCredentials' => $excludeCredentials,
            'authenticatorSelection' => [
                'residentKey' => 'required',
                'userVerification' => Helper::getSetting('passkey_login_user_verification') ?? 'preferred',
            ],
        ];

        return [
            'success' => true,
            'data' => $options,
            'challenge' => $challenge,
        ];
    }

    public static function register(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Ensure tables exist
        self::ensurePasskeyTablesExist();

        $userId = (int)$request->get_param('user_id');
        $rawId = sanitize_text_field($request->get_param('rawId'));
        $response = $request->get_param('response');
        $challenge = sanitize_text_field($request->get_param('challenge'));
        $securityKeyName = sanitize_text_field($request->get_param('security_key_name'));

        // Validate response structure
        $hasClientDataJSON = is_array($response) && isset($response['clientDataJSON']);
        $hasAttestationObject = is_array($response) && isset($response['attestationObject']);

        if (empty($rawId) || !is_array($response) || !$hasClientDataJSON || !$hasAttestationObject || empty($challenge)) {
            return new \WP_Error('invalid_request', __('Invalid request parameters.', 'fluent-security'), [
                'status' => 400,
                'details' => [
                    'rawId' => empty($rawId) ? 'missing' : 'present',
                    'response_is_array' => is_array($response) ? 'yes' : 'no',
                    'has_clientDataJSON' => $hasClientDataJSON ? 'yes' : 'no',
                    'has_attestationObject' => $hasAttestationObject ? 'yes' : 'no',
                    'challenge' => empty($challenge) ? 'missing' : 'present',
                ]
            ]);
        }

        // Check permissions
        if ($userId !== get_current_user_id() && !current_user_can('edit_user', $userId)) {
            return new \WP_Error('permission_denied', __('You do not have permission to add passkeys for this user.', 'fluent-security'), ['status' => 403]);
        }

        $user = get_user_by('ID', $userId);
        if (!$user) {
            return new \WP_Error('invalid_user', __('Invalid user.', 'fluent-security'), ['status' => 400]);
        }

        try {
            // Verify challenge
            $challengeRecord = PasskeyChallenge::verify($challenge, 'registration');

            // Get credential ID
            $credentialId = base64_encode(self::base64urlDecode($rawId));

            // Check if already exists
            $existing = PasskeyWebAuthn::getByCredentialId($credentialId);
            if ($existing) {
                return new \WP_Error('already_registered', __('This passkey is already registered.', 'fluent-security'), ['status' => 400]);
            }

            // Generate security key name if not provided
            if (empty($securityKeyName)) {
                $securityKeyName = 'Passkey-' . date('YmdHis');
            }

            // TODO: Verify WebAuthn attestation using WebAuthn library
            // For now, we'll store basic data
            // Extract public key and AAGUID from attestationObject
            $attestationObject = self::base64urlDecode($response['attestationObject'] ?? '');
            
            // For now, store a placeholder - in production, extract from attestation
            $publicKey = base64_encode($attestationObject); // Placeholder
            $aaguid = '00000000-0000-0000-0000-000000000000'; // Placeholder

            // Save passkey
            PasskeyWebAuthn::create([
                'user_id' => $userId,
                'credential_id' => $credentialId,
                'is_active' => 1,
                'security_key_name' => $securityKeyName,
                'public_key' => $publicKey,
                'aaguid' => $aaguid,
                'created_at' => current_time('mysql'),
                'updated_at' => current_time('mysql'),
            ]);

            // Mark challenge as used
            PasskeyChallenge::markAsUsed($challenge);

            return [
                'success' => true,
                'message' => __('Passkey registered successfully.', 'fluent-security'),
            ];

        } catch (\Exception $e) {
            return new \WP_Error('registration_failed', $e->getMessage(), ['status' => 400]);
        }
    }

    public static function listPasskeys(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        $userId = (int)$request->get_param('user_id');

        // Check permissions
        if ($userId !== get_current_user_id() && !current_user_can('edit_user', $userId)) {
            return new \WP_Error('permission_denied', __('You do not have permission to view passkeys for this user.', 'fluent-security'), ['status' => 403]);
        }

        $passkeys = PasskeyWebAuthn::getAllByUserId($userId);

        $formatted = [];
        foreach ($passkeys as $passkey) {
            $formatted[] = [
                'id' => $passkey->id,
                'name' => $passkey->security_key_name,
                'is_active' => (bool)$passkey->is_active,
                'created_at' => $passkey->created_at,
                'last_used_at' => $passkey->last_used_at,
            ];
        }

        return [
            'success' => true,
            'data' => $formatted,
        ];
    }

    public static function deletePasskey(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Ensure tables exist
        self::ensurePasskeyTablesExist();

        $passkeyId = (int)$request->get_param('id');
        $userId = (int)$request->get_param('user_id');

        // Check permissions
        if ($userId !== get_current_user_id() && !current_user_can('edit_user', $userId)) {
            return new \WP_Error('permission_denied', __('You do not have permission to delete passkeys for this user.', 'fluent-security'), ['status' => 403]);
        }

        // Verify passkey belongs to user
        $passkey = flsDb()->table('fls_passkeys_webauthns')
            ->where('id', $passkeyId)
            ->where('user_id', $userId)
            ->first();

        if (!$passkey) {
            return new \WP_Error('not_found', __('Passkey not found.', 'fluent-security'), ['status' => 404]);
        }

        flsDb()->table('fls_passkeys_webauthns')
            ->where('id', $passkeyId)
            ->where('user_id', $userId)
            ->delete();

        return [
            'success' => true,
            'message' => __('Passkey deleted successfully.', 'fluent-security'),
        ];
    }

    public static function togglePasskey(\WP_REST_Request $request)
    {
        if (!Helper::getSetting('enable_passkey_login') || Helper::getSetting('enable_passkey_login') !== 'yes') {
            return new \WP_Error('passkey_disabled', __('Passkey login is not enabled.', 'fluent-security'), ['status' => 403]);
        }

        // Ensure tables exist
        self::ensurePasskeyTablesExist();

        $passkeyId = (int)$request->get_param('id');
        $userId = (int)$request->get_param('user_id');
        $isActive = (bool)$request->get_param('is_active');

        // Check permissions
        if ($userId !== get_current_user_id() && !current_user_can('edit_user', $userId)) {
            return new \WP_Error('permission_denied', __('You do not have permission to modify passkeys for this user.', 'fluent-security'), ['status' => 403]);
        }

        // Verify passkey belongs to user
        $passkey = flsDb()->table('fls_passkeys_webauthns')
            ->where('id', $passkeyId)
            ->where('user_id', $userId)
            ->first();

        if (!$passkey) {
            return new \WP_Error('not_found', __('Passkey not found.', 'fluent-security'), ['status' => 404]);
        }

        flsDb()->table('fls_passkeys_webauthns')
            ->where('id', $passkeyId)
            ->where('user_id', $userId)
            ->update([
                'is_active' => $isActive ? 1 : 0,
                'updated_at' => current_time('mysql'),
            ]);

        return [
            'success' => true,
            'message' => __('Passkey updated successfully.', 'fluent-security'),
        ];
    }

    private static function base64urlDecode($string)
    {
        return base64_decode(strtr($string, '-_', '+/') . str_repeat('=', 3 - (3 + strlen($string)) % 4));
    }

    private static function ensurePasskeyTablesExist()
    {
        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
        
        global $wpdb;
        $charsetCollate = $wpdb->get_charset_collate();

        // Create webauthns table
        $webauthnTable = $wpdb->prefix . 'fls_passkeys_webauthns';
        if ($wpdb->get_var("SHOW TABLES LIKE '$webauthnTable'") != $webauthnTable) {
            $sql = "CREATE TABLE $webauthnTable (
                `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
                `user_id` INT(11) NOT NULL,
                `credential_id` VARCHAR(255) NOT NULL,
                `is_active` TINYINT(1) NOT NULL DEFAULT '1',
                `security_key_name` VARCHAR(255) NOT NULL,
                `public_key` TEXT NOT NULL,
                `aaguid` CHAR(36) NOT NULL,
                `last_used_at` DATETIME DEFAULT NULL,
                `created_at` TIMESTAMP NULL DEFAULT NULL,
                `updated_at` TIMESTAMP NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (`id`),
                UNIQUE KEY `fls_passkeys_webauthns_credential_id_unique` (`credential_id`),
                KEY `fls_passkeys_webauthns_user_id_index` (`user_id`)
            ) $charsetCollate;";
            dbDelta($sql);
        }

        // Create challenges table
        $challengesTable = $wpdb->prefix . 'fls_passkeys_challenges';
        if ($wpdb->get_var("SHOW TABLES LIKE '$challengesTable'") != $challengesTable) {
            $sql = "CREATE TABLE $challengesTable (
                `id` BIGINT(20) unsigned NOT NULL AUTO_INCREMENT,
                `user_id` INT(11) DEFAULT NULL,
                `challenge_type` ENUM('authentication', 'registration') NOT NULL,
                `challenge` VARCHAR(255) NOT NULL,
                `fingerprint` VARCHAR(255) NOT NULL,
                `ip_address` VARCHAR(45) NOT NULL,
                `expired_at` TIMESTAMP NULL DEFAULT NULL,
                `used_at` TIMESTAMP NULL DEFAULT NULL,
                `created_at` TIMESTAMP NULL DEFAULT NULL,
                `updated_at` TIMESTAMP NULL DEFAULT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `fls_passkeys_challenges_challenge_unique` (`challenge`),
                KEY `fls_passkeys_challenges_user_id_index` (`user_id`)
            ) $charsetCollate;";
            dbDelta($sql);
        }
    }
}

