<?php
// What Lookout for Unraid's own engine makes of the sample lines with its own
// rules. usage: php compare.php UNRAID_LOOKOUT_DIR RULE_ROOT INPUT...
[, $src, $root] = $argv;
putenv("LK_ROOT=$root");
require "$src/src/usr/local/emhttp/plugins/unraid-lookout/include/lookout.php";
[$ok, $bad] = lk_compile(lk_load_rules());
if ($bad) fwrite(STDERR, 'refused: ' . implode(' ', $bad) . "\n");
foreach (array_slice($argv, 3) as $f) {
  foreach (file($f, FILE_IGNORE_NEW_LINES) as $n => $l) {
    if ($l === '' || $l[0] === '#') continue;
    [$source, $line] = str_contains($l, "\t") ? array_slice(explode("\t", $l, 3), 1) : ['syslog', $l];
    $ids = array_map(fn($r) => $r['id'], lk_match($ok, $line, $source));
    sort($ids);
    echo basename($f), "\t", $n + 1, "\t", implode(',', $ids), "\n";
  }
}
