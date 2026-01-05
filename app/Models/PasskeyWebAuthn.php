<?php

namespace FluentAuth\App\Models;

class PasskeyWebAuthn
{
    public static function table()
    {
        global $wpdb;
        return $wpdb->prefix . 'fls_passkeys_webauthns';
    }

    public static function getByCredentialId($credentialId)
    {
        return flsDb()->table('fls_passkeys_webauthns')
            ->where('credential_id', $credentialId)
            ->first();
    }

    public static function getAllByUserId($userId)
    {
        return flsDb()->table('fls_passkeys_webauthns')
            ->where('user_id', $userId)
            ->orderBy('created_at', 'DESC')
            ->get();
    }

    public static function getCredentialIdsByUserId($userId)
    {
        $results = flsDb()->table('fls_passkeys_webauthns')
            ->where('user_id', $userId)
            ->where('is_active', 1)
            ->get();

        return array_map(function ($item) {
            return [
                'type' => 'public-key',
                'id' => $item->credential_id,
            ];
        }, $results);
    }

    public static function touchLastUsed($id)
    {
        return flsDb()->table('fls_passkeys_webauthns')
            ->where('id', $id)
            ->update([
                'last_used_at' => current_time('mysql')
            ]);
    }

    public static function create($data)
    {
        return flsDb()->table('fls_passkeys_webauthns')
            ->insert($data);
    }

    public static function getCountByUserId($userId)
    {
        return flsDb()->table('fls_passkeys_webauthns')
            ->where('user_id', $userId)
            ->count();
    }
}

