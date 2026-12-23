<?php
/**
 * Plugin Name: WP Shield Hardener — Security, Firewall & Login Protection
 * Plugin URI:  https://github.com/tandlesaikiran/wp-shield-hardener
 * Description: Protects WordPress sites from brute-force attacks, user enumeration, XML-RPC abuse, exposed version tags, and missing security headers—with built-in IP login lockout, security audit checklist, and event log.
 * Version:     1.0.0
 * Author:      Tandle Saikiran
 * Author URI:  https://webzap.in/
 * License:     MIT
 * Requires at least: 6.2
 * Requires PHP: 8.0
 */

if (!defined('ABSPATH')) {
    exit;
}

final class WP_Shield_Hardener {
    private const OPT = 'wsh_settings';
    private const LOG = 'wsh_events';

    public function __construct() {
        add_action('init', [$this, 'apply_hardening']);
        add_action('send_headers', [$this, 'headers']);
        add_action('wp_login_failed', [$this, 'track_failed_login']);
        add_filter('authenticate', [$this, 'block_locked_ip'], 30, 1);
        add_filter('login_errors', [$this, 'mask_login_error']);
        add_filter('rest_endpoints', [$this, 'restrict_user_endpoints']);
        if (is_admin()) {
            add_action('admin_menu', [$this, 'menu']);
        }
    }

    private function opts(): array {
        return wp_parse_args((array) get_option(self::OPT, []), [
            'disable_xmlrpc'    => 1,
            'hide_version'      => 1,
            'block_rest_users'  => 1,
            'mask_login_errors' => 1,
            'enable_lockout'    => 1,
            'max_attempts'      => 5,
            'lockout_minutes'   => 15,
            'enable_headers'    => 1,
            'disable_file_edit' => 1,
        ]);
    }

    private function client_ip(): string {
        return sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0'));
    }

    private function log_event(string $type, string $detail): void {
        $log = (array) get_option(self::LOG, []);
        array_unshift($log, [
            'time'   => current_time('mysql'),
            'ip'     => $this->client_ip(),
            'type'   => $type,
            'detail' => $detail,
        ]);
        update_option(self::LOG, array_slice($log, 0, 50), false);
    }

    public function apply_hardening(): void {
        $o = $this->opts();
        if (!empty($o['disable_xmlrpc'])) {
            add_filter('xmlrpc_enabled', '__return_false');
        }
        if (!empty($o['hide_version'])) {
            remove_action('wp_head', 'wp_generator');
            add_filter('the_generator', '__return_empty_string');
        }
        if (!empty($o['disable_file_edit']) && !defined('DISALLOW_FILE_EDIT')) {
            define('DISALLOW_FILE_EDIT', true);
        }
    }

    public function headers(): void {
        $o = $this->opts();
        if (empty($o['enable_headers']) || headers_sent()) {
            return;
        }
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
        if (is_ssl()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }
    }

    public function restrict_user_endpoints(array $endpoints): array {
        $o = $this->opts();
        if (!empty($o['block_rest_users']) && !is_user_logged_in()) {
            unset($endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)']);
        }
        return $endpoints;
    }

    public function mask_login_error(): string {
        $o = $this->opts();
        return !empty($o['mask_login_errors']) ? 'Invalid login credentials. Please try again.' : 'Login failed.';
    }

    public function track_failed_login(string $username): void {
        $o = $this->opts();
        if (empty($o['enable_lockout'])) {
            return;
        }
        $key      = 'wsh_fail_' . md5($this->client_ip());
        $attempts = (int) get_transient($key) + 1;
        $max      = max(3, (int) $o['max_attempts']);
        $mins     = max(5, (int) $o['lockout_minutes']);
        set_transient($key, $attempts, $mins * MINUTE_IN_SECONDS);
        $this->log_event('FAILED_LOGIN', 'User: ' . sanitize_user($username) . " (attempt {$attempts}/{$max})");
        if ($attempts >= $max) {
            set_transient('wsh_lock_' . md5($this->client_ip()), 1, $mins * MINUTE_IN_SECONDS);
            $this->log_event('IP_LOCKED', "Locked for {$mins} min");
        }
    }

    public function block_locked_ip(mixed $user): mixed {
        $o = $this->opts();
        if (!empty($o['enable_lockout']) && get_transient('wsh_lock_' . md5($this->client_ip()))) {
            return new \WP_Error('wsh_locked', 'Too many failed login attempts. Please try again later.');
        }
        return $user;
    }

    public function menu(): void {
        add_management_page('WP Shield Hardener', 'Shield Security', 'manage_options', 'wsh-security', [$this, 'render_page']);
    }

    public function render_page(): void {
        if (!current_user_can('manage_options')) {
            return;
        }
        if (isset($_POST['wsh_save']) && check_admin_referer('wsh_nonce')) {
            update_option(self::OPT, [
                'disable_xmlrpc'    => isset($_POST['disable_xmlrpc']) ? 1 : 0,
                'hide_version'      => isset($_POST['hide_version']) ? 1 : 0,
                'block_rest_users'  => isset($_POST['block_rest_users']) ? 1 : 0,
                'mask_login_errors' => isset($_POST['mask_login_errors']) ? 1 : 0,
                'enable_lockout'    => isset($_POST['enable_lockout']) ? 1 : 0,
                'max_attempts'      => max(3, (int) ($_POST['max_attempts'] ?? 5)),
                'lockout_minutes'   => max(5, (int) ($_POST['lockout_minutes'] ?? 15)),
                'enable_headers'    => isset($_POST['enable_headers']) ? 1 : 0,
                'disable_file_edit' => isset($_POST['disable_file_edit']) ? 1 : 0,
            ]);
            echo '<div class="notice notice-success"><p>Security settings updated.</p></div>';
        }
        $o = $this->opts();
        global $wpdb;
        $audit = [
            ['HTTPS / SSL Enabled', is_ssl()],
            ['WP_DEBUG Disabled', !defined('WP_DEBUG') || !WP_DEBUG],
            ['Custom DB Prefix (not wp_)', $wpdb->prefix !== 'wp_'],
            ['Default "admin" Username Absent', !username_exists('admin')],
            ['File Editor Disabled', defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT],
        ];
        $events = (array) get_option(self::LOG, []);
        ?>
        <div class="wrap">
            <h1>WP Shield Hardener</h1>
            <table class="widefat striped" style="max-width:600px;margin:14px 0;">
                <thead><tr><th>Security Audit Check</th><th>Status</th></tr></thead>
                <tbody>
                <?php foreach ($audit as [$label, $ok]): ?>
                    <tr><td><?php echo esc_html($label); ?></td><td><strong style="color:<?php echo $ok ? '#15803d' : '#b91c1c'; ?>;"><?php echo $ok ? 'PASS' : 'WARN'; ?></strong></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table>

            <form method="post">
                <?php wp_nonce_field('wsh_nonce'); ?>
                <table class="form-table">
                    <tr><th>Disable XML-RPC</th><td><label><input type="checkbox" name="disable_xmlrpc" value="1" <?php checked(1, $o['disable_xmlrpc']); ?> /> Block brute-force XML-RPC</label></td></tr>
                    <tr><th>Hide WP Version</th><td><label><input type="checkbox" name="hide_version" value="1" <?php checked(1, $o['hide_version']); ?> /> Remove generator meta</label></td></tr>
                    <tr><th>Block REST User Enumeration</th><td><label><input type="checkbox" name="block_rest_users" value="1" <?php checked(1, $o['block_rest_users']); ?> /> Hide <code>/wp-json/wp/v2/users</code> for guests</label></td></tr>
                    <tr><th>Mask Login Errors</th><td><label><input type="checkbox" name="mask_login_errors" value="1" <?php checked(1, $o['mask_login_errors']); ?> /> Generic error prevents username leak</label></td></tr>
                    <tr><th>Disable Theme/Plugin Editor</th><td><label><input type="checkbox" name="disable_file_edit" value="1" <?php checked(1, $o['disable_file_edit']); ?> /> Define <code>DISALLOW_FILE_EDIT</code></label></td></tr>
                    <tr><th>HTTP Security Headers</th><td><label><input type="checkbox" name="enable_headers" value="1" <?php checked(1, $o['enable_headers']); ?> /> HSTS, X-Frame-Options, nosniff, Referrer &amp; Permissions Policy</label></td></tr>
                    <tr><th>Login Brute-Force Lockout</th><td><label><input type="checkbox" name="enable_lockout" value="1" <?php checked(1, $o['enable_lockout']); ?> /> Max <input type="number" name="max_attempts" value="<?php echo esc_attr($o['max_attempts']); ?>" style="width:65px;" /> attempts / lock <input type="number" name="lockout_minutes" value="<?php echo esc_attr($o['lockout_minutes']); ?>" style="width:65px;" /> min</label></td></tr>
                </table>
                <p><button class="button button-primary" name="wsh_save" value="1">Save Security Settings</button></p>
            </form>

            <h3>Recent Security Events</h3>
            <table class="widefat striped" style="max-width:760px;">
                <thead><tr><th>Time</th><th>IP</th><th>Event</th><th>Detail</th></tr></thead>
                <tbody>
                <?php foreach ($events as $e): ?>
                    <tr><td><?php echo esc_html($e['time']); ?></td><td><code><?php echo esc_html($e['ip']); ?></code></td><td><?php echo esc_html($e['type']); ?></td><td><?php echo esc_html($e['detail']); ?></td></tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php
    }
}

new WP_Shield_Hardener();
