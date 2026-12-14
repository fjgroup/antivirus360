<?php
// A clean WordPress theme file: no dynamic execution, no encoded payloads.
function my_theme_setup() {
    add_theme_support('post-thumbnails');
    register_nav_menus([
        'primary' => __('Primary Menu', 'my-theme'),
    ]);
}
add_action('after_setup_theme', 'my_theme_setup');

function my_theme_assets() {
    wp_enqueue_style('my-theme', get_stylesheet_uri(), [], '1.0.0');
}
add_action('wp_enqueue_scripts', 'my_theme_assets');

$options = [
    'color' => '#336699',
    'layout' => 'sidebar-right',
];
echo esc_html($options['layout']);
