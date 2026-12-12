# sha256-c

SHA-256 written from scratch in C99, following FIPS 180-4. No dependencies.

## Build

```
make
./sha256 file.txt
echo -n abc | ./sha256
./sha256 --help
echo -n abc | ./sha256 --double
./sha256 *.iso > SHA256SUMS
./sha256 -c SHA256SUMS
```

Output matches the format of `sha256sum`, including a leading backslash
and escaped backslashes, newlines and carriage returns when a filename
contains those characters. Directories are refused with a clear error
instead of being treated as empty input, checking the opened file itself
rather than only the path. `-h` and `--help` print a short usage message. `-d` or `--double` hashes the digest a
second time (SHA-256d), the same way Bitcoin does for block hashes and
transaction ids. `-c` or `--check` reads a checksum list and verifies each
listed file, printing `OK`, `FAILED` or `FAILED open or read` like
`sha256sum -c`, and exits 1 if any file fails or cannot be read. It reads
the `sha256sum` format (two spaces, or ` *` for binary mode), the older
one-space form, escaped filenames, and the BSD tagged form
`SHA256 (file) = digest`. Combine it with `--double` to verify SHA-256d sums. `-q` or `--quiet` hides the `OK` lines and prints only failures, and using it without `--check` is an error.

## Tests

```
make test
```

This runs the NIST test vectors (empty string, "abc", the 448 and 896 bit
messages, one million 'a') and then compares `./sha256` with the system
`sha256sum` on a few files, including sizes around the 55/56/64 byte padding
edge.

To use the hash in other code, include `sha256.h` and call `sha256()` for a
single buffer, or `sha256_init` / `sha256_update` / `sha256_final` for
streaming input. `sha256d()` hashes the 32-byte digest a second time, the
same way Bitcoin does for block hashes and transaction ids.
