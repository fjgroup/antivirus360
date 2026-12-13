<?php
// Código legítimo con los patrones que dieron falsos positivos en Moodle.
require_once($CFG->dirroot . '/lib/setup.php');

class example_testcase extends base_testcase {
    public function test_something() {
        $this->assert($expected, $actual);
    }
}

$lang = preg_replace('/[^A-Za-z0-9_-]/i', '', $_REQUEST['lang']);
$text = preg_replace("/\r\n|\r/", "\n", $text);
$data = base64_decode($request, true);
$style = preg_replace('/[\r\n]+/', ' ', $style);
