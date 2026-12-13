<?php
$input = $_GET['code'];
$out = preg_replace('/(.*)/e', 'strtoupper("$1")', $input);
