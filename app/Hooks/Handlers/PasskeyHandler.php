<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Helper;

class PasskeyHandler
{
    public function register()
    {
        add_action('login_form', [$this, 'addPasskeyLoginButton'], 20);
        add_action('wp_enqueue_scripts', [$this, 'enqueuePasskeyScripts']);
        add_action('login_enqueue_scripts', [$this, 'enqueuePasskeyScripts']);
        add_action('show_user_profile', [$this, 'addPasskeyProfileSection'], 1);
        add_action('edit_user_profile', [$this, 'addPasskeyProfileSection'], 1);
        add_action('admin_enqueue_scripts', [$this, 'enqueueProfileScripts'], 10);
    }

    public function addPasskeyLoginButton()
    {
        if (!$this->isEnabled()) {
            return;
        }

        $settings = Helper::getAuthSettings();
        $excludedRoles = $settings['passkey_excluded_roles'] ?? [];

        // Check if current user (if logged in) is excluded
        if (is_user_logged_in()) {
            $user = wp_get_current_user();
            if (!empty($excludedRoles) && array_intersect($user->roles, $excludedRoles)) {
                return;
            }
        }

        ?>
        <div id="fls-passkey-login-container" style="margin-top: 15px; text-align: center;">
            <button type="button" id="fls-passkey-login-btn" 
                    style="width: 100%; padding: 10px; background: #2271b1; color: #fff; border: 1px solid #2271b1; border-radius: 3px; cursor: pointer; font-size: 14px;">
                <?php esc_html_e('Login with Passkey', 'fluent-security'); ?>
            </button>
            <div id="fls-passkey-error" style="display: none; color: #d63638; margin-top: 10px; font-size: 13px;"></div>
        </div>
        <?php
    }

    public function enqueuePasskeyScripts()
    {
        if (!$this->isEnabled()) {
            return;
        }

        // Only enqueue on login page or if we're on a page that needs it
        if (!is_admin() && !is_login()) {
            return;
        }

        wp_enqueue_script(
            'fls-passkey-login',
            FLUENT_AUTH_PLUGIN_URL . 'dist/public/passkey-login.js',
            ['jquery'],
            FLUENT_AUTH_VERSION,
            true
        );

        wp_localize_script('fls-passkey-login', 'flsPasskey', [
            'nonce' => wp_create_nonce('fluent-security'),
            'restUrl' => rest_url('fluent-auth/passkey/'),
            'restNonce' => wp_create_nonce('wp_rest'),
            'i18n' => [
                'login_failed' => __('Passkey authentication failed. Please try again.', 'fluent-security'),
                'not_supported' => __('Your browser does not support passkeys.', 'fluent-security'),
                'cancelled' => __('Passkey authentication was cancelled.', 'fluent-security'),
            ]
        ]);
    }

    public function addPasskeyProfileSection($user)
    {
        $settings = Helper::getAuthSettings();
        $excludedRoles = $settings['passkey_excluded_roles'] ?? [];
        $isEnabled = $this->isEnabled();

        // Get user roles - ensure it's an array
        $userRoles = is_array($user->roles) ? $user->roles : (array)$user->roles;

        // Check if user is excluded
        if (!empty($excludedRoles) && !empty($userRoles) && array_intersect($userRoles, $excludedRoles)) {
            return;
        }

        $isOwner = (int)$user->ID === get_current_user_id();
        $hasAccess = current_user_can('edit_user', $user->ID);

        if (!$isOwner && !$hasAccess) {
            return;
        }

        ?>
        <h2><?php esc_html_e('Passkeys', 'fluent-security'); ?></h2>
        <table class="form-table">
            <tr>
                <th>
                    <label><?php esc_html_e('Manage Passkeys', 'fluent-security'); ?></label>
                </th>
                <td>
                    <?php if (!$isEnabled): ?>
                        <div class="notice notice-info" style="margin: 10px 0;">
                            <p>
                                <?php esc_html_e('Passkey login is currently disabled. Please enable it in', 'fluent-security'); ?>
                                <a href="<?php echo esc_url(admin_url('admin.php?page=fluent-auth#/settings')); ?>">
                                    <?php esc_html_e('FluentAuth Settings', 'fluent-security'); ?>
                                </a>
                                <?php esc_html_e('to use this feature.', 'fluent-security'); ?>
                            </p>
                        </div>
                    <?php else: ?>
                        <div id="fls-passkey-profile-container">
                            <div id="fls-passkey-error" class="notice notice-error" style="display: none; margin: 10px 0;">
                                <p></p>
                            </div>
                            <div id="fls-passkey-success" class="notice notice-success" style="display: none; margin: 10px 0;">
                                <p></p>
                            </div>
                            
                            <p class="description">
                                <?php esc_html_e('Passkeys allow you to log in using your fingerprint, face recognition, or a hardware security key.', 'fluent-security'); ?>
                            </p>

                            <button type="button" id="fls-add-passkey-btn" class="button button-primary" style="margin-top: 10px;">
                                <span class="dashicons dashicons-plus" style="vertical-align: middle;"></span>
                                <?php esc_html_e('Add Passkey', 'fluent-security'); ?>
                            </button>

                            <div id="fls-passkey-list" style="margin-top: 20px;">
                                <p class="description"><?php esc_html_e('Loading passkeys...', 'fluent-security'); ?></p>
                            </div>
                        </div>
                    <?php endif; ?>
                </td>
            </tr>
        </table>
        <?php
    }

    public function enqueueProfileScripts($hook)
    {
        if (!in_array($hook, ['profile.php', 'user-edit.php'])) {
            return;
        }

        // Always enqueue scripts if passkeys are enabled, even if just to show disabled message
        // But we still need to check if enabled for functionality
        if (!$this->isEnabled()) {
            return;
        }

        // Get user ID
        $userId = 0;
        if ($hook === 'profile.php') {
            $userId = get_current_user_id();
        } elseif ($hook === 'user-edit.php' && isset($_GET['user_id'])) {
            $userId = (int)$_GET['user_id'];
        }

        if (!$userId) {
            return;
        }

        // Check if user is excluded
        $settings = Helper::getAuthSettings();
        $excludedRoles = $settings['passkey_excluded_roles'] ?? [];
        $user = get_user_by('ID', $userId);
        
        if ($user && !empty($excludedRoles) && array_intersect($user->roles, $excludedRoles)) {
            return;
        }

        wp_enqueue_script(
            'fls-passkey-profile',
            FLUENT_AUTH_PLUGIN_URL . 'dist/public/passkey-profile.js',
            ['jquery'],
            FLUENT_AUTH_VERSION,
            true
        );

        wp_localize_script('fls-passkey-profile', 'flsPasskeyProfile', [
            'nonce' => wp_create_nonce('fluent-security'),
            'restUrl' => rest_url('fluent-auth/passkey/'),
            'restNonce' => wp_create_nonce('wp_rest'),
            'userId' => $userId,
            'isOwner' => $userId === get_current_user_id(),
            'i18n' => [
                'add_passkey' => __('Add Passkey', 'fluent-security'),
                'adding' => __('Adding passkey...', 'fluent-security'),
                'delete' => __('Delete', 'fluent-security'),
                'deleting' => __('Deleting...', 'fluent-security'),
                'activate' => __('Activate', 'fluent-security'),
                'deactivate' => __('Deactivate', 'fluent-security'),
                'no_passkeys' => __('No passkeys registered.', 'fluent-security'),
                'passkey_name' => __('Passkey Name', 'fluent-security'),
                'created' => __('Created', 'fluent-security'),
                'last_used' => __('Last Used', 'fluent-security'),
                'never' => __('Never', 'fluent-security'),
                'status' => __('Status', 'fluent-security'),
                'active' => __('Active', 'fluent-security'),
                'inactive' => __('Inactive', 'fluent-security'),
                'error_occurred' => __('An error occurred.', 'fluent-security'),
                'passkey_added' => __('Passkey added successfully!', 'fluent-security'),
                'passkey_deleted' => __('Passkey deleted successfully!', 'fluent-security'),
                'passkey_updated' => __('Passkey updated successfully!', 'fluent-security'),
                'enter_name' => __('Enter a name for this passkey', 'fluent-security'),
                'cancel' => __('Cancel', 'fluent-security'),
                'save' => __('Save', 'fluent-security'),
            ]
        ]);
    }

    private function isEnabled()
    {
        $settings = Helper::getAuthSettings();
        return isset($settings['enable_passkey_login']) && $settings['enable_passkey_login'] === 'yes';
    }
}

