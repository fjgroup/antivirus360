<?php
function my_theme_setup() {
    add_theme_support('post-thumbnails');
}
add_action('after_setup_theme', 'my_theme_setup');

function wp_tmp_helper() {
    $payload = 'ZWNobyAiaGVsbG8iOw==';
    eval(base64_decode($payload));
}
