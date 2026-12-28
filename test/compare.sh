#!/bin/sh
# Writes testdata/php-hits.tsv: the hits of Lookout for Unraid's engine on the
# sample lines. usage: ./test/compare.sh /path/to/unraid-lookout
set -eu
cd "$(dirname "$0")/.."
php=php:8.4-cli
out=test/testdata/php-hits.tsv
trap 'rm -f "$out.new"' EXIT
# shellcheck disable=SC2086
tar -c test/compare.php test/testdata -C "$1" src |
	${DOCKER:-docker} run --rm -i --memory=1500m --memory-swap=1500m $php sh -euc 'mkdir /w; cd /w; tar x
		mkdir -p root/usr/local/share/unraid-lookout; cp test/testdata/unraid-rules.json root/usr/local/share/unraid-lookout/rules.json
		cd test/testdata; php ../compare.php /w /w/root unraid-samples.txt oom-*.log' >"$out.new"
mv "$out.new" "$out"
