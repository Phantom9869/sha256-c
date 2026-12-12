#!/bin/sh
# Check the CLI's help text and that a directory is refused.
set -e

fail=0
check() {
    name=$1
    shift
    if "$@"; then
        echo "ok    $name"
    else
        echo "FAIL  $name"
        fail=1
    fi
}

out=$(./sha256 --help)
check "help mentions Usage" sh -c "printf '%s\n' \"$out\" | grep -q '^Usage: sha256'"
out=$(./sha256 -h)
check "short help mentions Usage" sh -c "printf '%s\n' \"$out\" | grep -q '^Usage: sha256'"

# A directory must be refused with a clear error, not hashed as empty
# and not reported as a generic read error.
err=$(./sha256 . 2>&1) && { echo "FAIL  directory exit status was 0"; fail=1; } || true
check "directory mentions directory" sh -c "printf '%s\n' \"$err\" | grep -qi directory"
check "directory does not print a digest" sh -c "! printf '%s\n' \"$err\" | grep -q 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'"

# Missing files still fail, and one bad path must not hide a later good one.
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
printf 'abc' > "$tmp"
err=$(./sha256 /no/such/sha256-c-missing "$tmp" 2>&1) && { echo "FAIL  missing file exit status was 0"; fail=1; } || true
check "missing file still errors" sh -c "printf '%s\n' \"$err\" | grep -q 'No such file'"
check "later file is still hashed" sh -c "printf '%s\n' \"$err\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"

# A file whose name looks like an option is hashed only after --.
dir=$(mktemp -d)
trap 'rm -f "$tmp"; rm -rf "$dir"' EXIT
printf 'abc' > "$dir/--help"
out=$(./sha256 -- "$dir/--help")
check "hash a file named --help after --" sh -c "printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"
# Without --, --help must still be help, not a file.
out=$(./sha256 --help "$dir/--help")
check "help still wins before --" sh -c "printf '%s\n' \"$out\" | grep -q '^Usage: sha256'"
check "help before -- does not hash" sh -c "! printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"

# sha256 -- with no files reads stdin.
out=$(printf 'abc' | ./sha256 --)
check "dash-dash alone hashes stdin" sh -c "printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"

# Unknown options are refused instead of being opened as filenames.
err=$(./sha256 -v 2>&1) && { echo "FAIL  unknown option exit status was 0"; fail=1; } || true
check "unknown option mentions the flag" sh -c "printf '%s\n' \"$err\" | grep -q 'unknown option: -v'"
check "unknown option prints usage" sh -c "printf '%s\n' \"$err\" | grep -q '^Usage: sha256'"
err=$(./sha256 --version 2>&1) && { echo "FAIL  --version exit status was 0"; fail=1; } || true
check "long unknown option is refused" sh -c "printf '%s\n' \"$err\" | grep -q 'unknown option: --version'"

# The same dash-prefixed name is hashed when it comes after --.
printf 'abc' > "$dir/-v"
out=$(./sha256 -- "$dir/-v")
check "hash a file named -v after --" sh -c "printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"


# -d / --double hashes the digest again (SHA-256d).
out=$(printf 'abc' | ./sha256 -d)
check "short double hashes stdin" sh -c "printf '%s\n' \"$out\" | grep -q '4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358'"
out=$(printf 'abc' | ./sha256 --double)
check "long double hashes stdin" sh -c "printf '%s\n' \"$out\" | grep -q '4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358'"
printf 'abc' > "$dir/plain"
out=$(./sha256 -d "$dir/plain")
check "double hashes a file" sh -c "printf '%s\n' \"$out\" | grep -q '4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358'"
# Without -d the same input still prints the single SHA-256 digest.
out=$(./sha256 "$dir/plain")
check "without double still single-hashes" sh -c "printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"
# -- still hashes a file named -d, rather than turning on double hashing.
printf 'abc' > "$dir/-d"
out=$(./sha256 -- "$dir/-d")
check "hash a file named -d after --" sh -c "printf '%s\n' \"$out\" | grep -q 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'"
# Help mentions the new flag.
out=$(./sha256 --help)
check "help mentions --double" sh -c "printf '%s\n' \"$out\" | grep -q -- '--double'"

# Filenames with a backslash, newline or CR must use sha256sum's escaped format.
esc_dir=$(mktemp -d)
trap 'rm -f "$tmp"; rm -rf "$dir" "$esc_dir"' EXIT
printf 'abc' > "$esc_dir/foo\\bar"
out=$(./sha256 "$esc_dir/foo\\bar")
expect=$(sha256sum "$esc_dir/foo\\bar")
check "backslash in filename matches sha256sum" sh -c '[ "$1" = "$2" ]' _ "$out" "$expect"

nlpath="$esc_dir/foo$(printf '\n')bar"
printf 'abc' > "$nlpath"
out=$(./sha256 "$nlpath")
expect=$(sha256sum "$nlpath")
check "newline in filename matches sha256sum" sh -c '[ "$1" = "$2" ]' _ "$out" "$expect"

crpath="$esc_dir/foo$(printf '\r')bar"
printf 'abc' > "$crpath"
out=$(./sha256 "$crpath")
expect=$(sha256sum "$crpath")
check "CR in filename matches sha256sum" sh -c '[ "$1" = "$2" ]' _ "$out" "$expect"

# A plain name must still print without a leading backslash.
printf 'abc' > "$esc_dir/plain"
out=$(./sha256 "$esc_dir/plain")
check "plain filename has no leading backslash" sh -c "printf '%s\n' \"$out\" | grep -q '^ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  '"

# -c/--check verifies files listed in a checksum file, like sha256sum -c.
ck_dir=$(mktemp -d)
trap 'rm -f "$tmp"; rm -rf "$dir" "$esc_dir" "$ck_dir"' EXIT
printf 'abc' > "$ck_dir/one"
printf 'def' > "$ck_dir/two"
printf 'abc' > "$ck_dir/back\\slash"
( cd "$ck_dir" && "$OLDPWD/sha256" one two 'back\slash' > sums )
rc=0
out=$(cd "$ck_dir" && "$OLDPWD/sha256" -c sums) || rc=$?
check "--check reports OK for matching files" sh -c '[ "$1" = "$2" ]' _ "$out" "$(printf 'one: OK\ntwo: OK\n\\back\\\\slash: OK')"
check "--check exits 0 when everything matches" sh -c '[ "$1" -eq 0 ]' _ "$rc"
# Compare with sha256sum -c on plain names only; older coreutils releases do
# not read back the escaped-filename lines that newer ones write.
( cd "$ck_dir" && "$OLDPWD/sha256" one two > plain_sums )
out_plain=$(cd "$ck_dir" && "$OLDPWD/sha256" -c plain_sums)
ref=$(cd "$ck_dir" && sha256sum -c plain_sums)
check "--check output matches sha256sum -c" sh -c '[ "$1" = "$2" ] && [ "$1" = "$3" ]' _ "$out_plain" "$ref" "$(printf 'one: OK\ntwo: OK')"

printf 'changed' > "$ck_dir/two"
out=$(cd "$ck_dir" && "$OLDPWD/sha256" -c sums 2>/dev/null) || rc=$?
check "--check reports FAILED for a changed file" sh -c "printf '%s\n' \"\$1\" | grep -q '^two: FAILED$'" _ "$out"
check "--check exits 1 on a mismatch" sh -c '[ "$1" -eq 1 ]' _ "$rc"
rm "$ck_dir/one"
out=$(cd "$ck_dir" && "$OLDPWD/sha256" --check sums 2>/dev/null) || true
check "--check reports a missing listed file" sh -c "printf '%s\n' \"\$1\" | grep -q '^one: FAILED open or read$'" _ "$out"

printf 'abc' > "$ck_dir/one"
( cd "$ck_dir" && "$OLDPWD/sha256" one > sums )
rc=0
out=$(cd "$ck_dir" && "$OLDPWD/sha256" one | "$OLDPWD/sha256" -c -) || rc=$?
check "--check - reads the checksum list from stdin" sh -c '[ "$1" = "one: OK" ] && [ "$2" -eq 0 ]' _ "$out" "$rc"

printf 'not a checksum\n' > "$ck_dir/bad"
out=$(cd "$ck_dir" && "$OLDPWD/sha256" -c bad 2>&1) || rc=$?
check "--check rejects a list with no valid lines" sh -c "printf '%s\n' \"\$1\" | grep -q 'no properly formatted checksum lines found' && [ \"\$2\" -eq 1 ]" _ "$out" "$rc"

# The BSD tagged format (openssl dgst -sha256) is accepted too.
( cd "$ck_dir" && printf 'SHA256 (one) = %s\n' "$(sha256sum one | cut -c1-64)" > bsd )
out=$(cd "$ck_dir" && "$OLDPWD/sha256" -c bsd)
check "--check accepts BSD tagged checksum lines" sh -c '[ "$1" = "one: OK" ]' _ "$out"

# --double checks SHA-256d sums.
( cd "$ck_dir" && "$OLDPWD/sha256" -d one > dsums )
out=$(cd "$ck_dir" && "$OLDPWD/sha256" -c -d dsums)
check "--check --double verifies SHA-256d sums" sh -c '[ "$1" = "one: OK" ]' _ "$out"

# --quiet hides OK lines but still reports failures and keeps the exit status.
q_dir=$(mktemp -d)
trap 'rm -f "$tmp"; rm -rf "$dir" "$ck_dir" "$q_dir"' EXIT
printf 'abc' > "$q_dir/one"
printf 'xyz' > "$q_dir/two"
( cd "$q_dir" && "$OLDPWD/sha256" one two > sums )
rc=0
out=$(cd "$q_dir" && "$OLDPWD/sha256" -c -q sums) || rc=$?
check "--quiet prints nothing when every file matches" sh -c '[ -z "$1" ] && [ "$2" -eq 0 ]' _ "$out" "$rc"
out=$(cd "$q_dir" && "$OLDPWD/sha256" --check --quiet sums | sha256sum -c --quiet sums; echo "sys=$?")
check "--quiet matches sha256sum -c --quiet" sh -c '[ "$1" = "sys=0" ]' _ "$out"
printf 'changed' > "$q_dir/two"
rc=0
out=$(cd "$q_dir" && "$OLDPWD/sha256" -c --quiet sums 2>/dev/null) || rc=$?
check "--quiet still prints FAILED for a changed file" sh -c '[ "$1" = "two: FAILED" ]' _ "$out"
check "--quiet still exits 1 on a mismatch" sh -c '[ "$1" -eq 1 ]' _ "$rc"
rm "$q_dir/two"
rc=0
out=$(cd "$q_dir" && "$OLDPWD/sha256" -c -q sums 2>/dev/null) || rc=$?
check "--quiet still reports a missing listed file" sh -c 'printf "%s\n" "$1" | grep -q "^two: FAILED open or read$" && [ "$2" -eq 1 ]' _ "$out" "$rc"
err=$(./sha256 -q "$q_dir/one" 2>&1) && { echo "FAIL  --quiet without --check exit status was 0"; fail=1; } || true
check "--quiet without --check is refused" sh -c "printf '%s\n' \"\$1\" | grep -q 'quiet only applies with --check'" _ "$err"
out=$(./sha256 --help)
check "help mentions --quiet" sh -c "printf '%s\n' \"\$1\" | grep -q -- '--quiet'" _ "$out"

exit $fail
