<?php

namespace FluentAuth\App\Models;

use FluentAuth\App\Helpers\Helper;

class PasskeyChallenge
{
    public static function generate($challengeType, $userId = null)
    {
        $ipAddress = Helper::getIp();
        $fingerprint = self::generateFingerprint();

        $settings = \FluentAuth\App\Helpers\Helper::getAuthSettings();
        $timeout = $challengeType === 'registration' 
            ? (int)($settings['passkey_registration_timeout'] ?? 5)
            : (int)($settings['passkey_login_timeout'] ?? 5);

        $expiredAt = date('Y-m-d H:i:s', current_time('timestamp') + ($timeout * 60));

        $counter = 0;
        do {
            $challenge = base64_encode(random_bytes(32));
            $counter++;

            $exists = flsDb()->table('fls_passkeys_challenges')
                ->where('challenge', $challenge)
                ->first();

            if (!$exists) {
                flsDb()->table('fls_passkeys_challenges')
                    ->insert([
                        'user_id' => $userId,
                        'challenge_type' => $challengeType,
                        'challenge' => $challenge,
                        'fingerprint' => $fingerprint,
                        'ip_address' => $ipAddress,
                        'expired_at' => $expiredAt,
                        'created_at' => current_time('mysql'),
                        'updated_at' => current_time('mysql')
                    ]);
                break;
            }
        } while ($counter < 10);

        return $challenge;
    }

    public static function verify($challenge, $challengeType)
    {
        $fingerprint = self::generateFingerprint();
        $ipAddress = Helper::getIp();

        // Challenge is stored as base64 string in database (from base64_encode(random_bytes(32)))
        // So we use it as-is without decoding
        // Sanitize the challenge to prevent SQL injection
        $challenge = sanitize_text_field($challenge);

        $record = flsDb()->table('fls_passkeys_challenges')
            ->where('challenge', $challenge)
            ->where('challenge_type', $challengeType)
            ->where('fingerprint', $fingerprint)
            ->where('ip_address', $ipAddress)
            ->whereNull('used_at')
            ->first();

        if (!$record) {
            // Log for debugging
            error_log('Challenge verification failed: ' . json_encode([
                'challenge' => substr($challenge, 0, 20) . '...',
                'challenge_type' => $challengeType,
                'fingerprint_match' => $fingerprint === self::generateFingerprint(),
                'ip_address' => $ipAddress,
                'expected_ip' => Helper::getIp(),
            ]));
            throw new \Exception('Invalid challenge');
        }

        if (strtotime($record->expired_at) < current_time('timestamp')) {
            throw new \Exception('Expired challenge');
        }

        return $record;
    }

    public static function markAsUsed($challenge)
    {
        // Challenge is stored as base64 string in database, use as-is
        $challenge = sanitize_text_field($challenge);

        return flsDb()->table('fls_passkeys_challenges')
            ->where('challenge', $challenge)
            ->update([
                'used_at' => current_time('mysql')
            ]);
    }

    private static function generateFingerprint()
    {
        $userAgent = sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'));
        $ipAddress = Helper::getIp() ?? 'unknown';
        $acceptLanguage = sanitize_text_field(wp_unslash($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? 'unknown'));

        $fingerprintData = $userAgent . '|' . $ipAddress . '|' . $acceptLanguage;
        return hash('sha256', $fingerprintData);
    }
}

