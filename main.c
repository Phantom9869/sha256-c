#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sha256.h"

static void usage(FILE *fp)
{
    fprintf(fp, "Usage: sha256 [-d|--double] [FILE...]\n");
    fprintf(fp, "       sha256 -c|--check [-d|--double] [-q|--quiet] [SUMFILE...]\n");
    fprintf(fp, "Print the SHA-256 digest of each FILE, or of standard input\n");
    fprintf(fp, "if no files are given. A FILE of - means standard input.\n");
    fprintf(fp, "  -d, --double  hash the digest again (SHA-256d, as used in Bitcoin)\n");
    fprintf(fp, "  -c, --check   read SHA-256 sums from each SUMFILE (or standard input)\n");
    fprintf(fp, "                and check that the listed files still match\n");
    fprintf(fp, "  -q, --quiet   with --check, do not print OK for files that match\n");
}

static int hash_stream(FILE *fp, uint8_t digest[SHA256_DIGEST_SIZE], int use_double)
{
    sha256_ctx ctx;
    uint8_t buf[8192];
    size_t n;

    sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0)
        sha256_update(&ctx, buf, n);
    if (ferror(fp))
        return -1;
    sha256_final(&ctx, digest);
    if (use_double)
        sha256(digest, SHA256_DIGEST_SIZE, digest);
    return 0;
}

static int needs_escape(const char *name)
{
    for (; *name; name++) {
        if (*name == '\\' || *name == '\n' || *name == '\r')
            return 1;
    }
    return 0;
}

static void print_digest(const uint8_t digest[SHA256_DIGEST_SIZE], const char *name)
{
    int i;
    /* Match sha256sum: a leading backslash, then \\ \n \r in the name. */
    if (needs_escape(name))
        putchar('\\');
    for (i = 0; i < SHA256_DIGEST_SIZE; i++)
        printf("%02x", digest[i]);
    fputs("  ", stdout);
    for (; *name; name++) {
        if (*name == '\\')
            fputs("\\\\", stdout);
        else if (*name == '\n')
            fputs("\\n", stdout);
        else if (*name == '\r')
            fputs("\\r", stdout);
        else
            putchar(*name);
    }
    putchar('\n');
}

static int is_help(const char *arg)
{
    return strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0;
}

static int is_double(const char *arg)
{
    return strcmp(arg, "-d") == 0 || strcmp(arg, "--double") == 0;
}


static int is_quiet(const char *arg)
{
    return strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0;
}

static int is_check(const char *arg)
{
    return strcmp(arg, "-c") == 0 || strcmp(arg, "--check") == 0;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Undo the escaping print_digest applies: \\ -> \, \n -> newline, \r -> CR. */
static void unescape_name(char *name)
{
    char *out = name;
    for (; *name; name++) {
        if (*name == '\\' && (name[1] == '\\' || name[1] == 'n' || name[1] == 'r')) {
            name++;
            *out++ = *name == '\\' ? '\\' : (*name == 'n' ? '\n' : '\r');
        } else {
            *out++ = *name;
        }
    }
    *out = '\0';
}

/* Print a listed filename the way sha256sum -c does: escaped, with a
   leading backslash when any escaping was needed. */
static void print_listed_name(const char *name)
{
    if (needs_escape(name))
        putchar('\\');
    for (; *name; name++) {
        if (*name == '\\')
            fputs("\\\\", stdout);
        else if (*name == '\n')
            fputs("\\n", stdout);
        else if (*name == '\r')
            fputs("\\r", stdout);
        else
            putchar(*name);
    }
}

struct check_counts {
    unsigned long bad_format;
    unsigned long mismatch;
    unsigned long unreadable;
    unsigned long ok;
};

/* Parse a 64-character hex digest at p. Returns 1 on success. */
static int parse_hex_digest(const char *p, uint8_t expected[SHA256_DIGEST_SIZE])
{
    int i;
    for (i = 0; i < SHA256_DIGEST_SIZE; i++) {
        int hi = hex_value(p[2 * i]);
        int lo = p[2 * i] ? hex_value(p[2 * i + 1]) : -1;
        if (hi < 0 || lo < 0)
            return 0;
        expected[i] = (uint8_t)(hi << 4 | lo);
    }
    return 1;
}

/* BSD-style tagged line: "SHA256 (name) = hexdigest", as written by
   openssl dgst -sha256 and BSD sha256. The digest is the last 64
   characters and the name sits between the first '(' and the last ") = ". */
static int parse_bsd_line(char *line, uint8_t expected[SHA256_DIGEST_SIZE], char **name)
{
    size_t len = strlen(line);
    char *open;

    if (len < 2 * SHA256_DIGEST_SIZE)
        return 0;
    if (!parse_hex_digest(line + len - 2 * SHA256_DIGEST_SIZE, expected))
        return 0;
    line[len - 2 * SHA256_DIGEST_SIZE] = '\0';
    len -= 2 * SHA256_DIGEST_SIZE;
    if (len < 4 || strcmp(line + len - 4, ") = ") != 0)
        return 0;
    line[len - 4] = '\0';
    if (strncmp(line, "SHA256", 6) != 0)
        return 0;
    open = strchr(line + 6, '(');
    if (!open)
        return 0;
    *name = open + 1;
    return 1;
}

/* Parse one checksum line in place. Returns 1 on success, 0 if malformed.
   Accepts the sha256sum formats "<hex>  name", "<hex> *name", "<hex> name"
   and "<hex>\tname", with an optional leading backslash when the name is
   escaped, plus the BSD tagged format "SHA256 (name) = <hex>". */
static int parse_sum_line(char *line, uint8_t expected[SHA256_DIGEST_SIZE], char **name)
{
    int escaped = 0;

    while (*line == ' ' || *line == '\t')
        line++;
    if (*line == '\\') {
        escaped = 1;
        line++;
    }
    if (strncmp(line, "SHA256", 6) == 0)
        return escaped ? 0 : parse_bsd_line(line, expected, name);
    if (!parse_hex_digest(line, expected))
        return 0;
    line += 2 * SHA256_DIGEST_SIZE;
    if (line[0] == ' ' && (line[1] == ' ' || line[1] == '*'))
        line += 2;
    else if (line[0] == ' ' || line[0] == '\t')
        line += 1;
    else
        return 0;
    if (line[0] == '\0')
        return 0;
    *name = line;
    if (escaped)
        unescape_name(*name);
    return 1;
}

static void check_stream(FILE *sums, const char *sums_name, int use_double,
                         int quiet, struct check_counts *total)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    unsigned long lineno = 0;
    unsigned long valid = 0;

    while ((len = getline(&line, &cap, sums)) > 0) {
        uint8_t expected[SHA256_DIGEST_SIZE];
        uint8_t actual[SHA256_DIGEST_SIZE];
        char *name;
        FILE *fp;
        struct stat st;

        lineno++;
        if (line[len - 1] == '\n')
            line[--len] = '\0';
        if (len > 0 && line[len - 1] == '\r')
            line[--len] = '\0';
        if (len == 0)
            continue;
        if (!parse_sum_line(line, expected, &name)) {
            fprintf(stderr, "sha256: %s: %lu: improperly formatted checksum line\n",
                    sums_name, lineno);
            total->bad_format++;
            continue;
        }
        valid++;

        fp = strcmp(name, "-") == 0 ? stdin : fopen(name, "rb");
        if (fp && fstat(fileno(fp), &st) == 0 && S_ISDIR(st.st_mode)) {
            fprintf(stderr, "sha256: %s: Is a directory\n", name);
            if (fp != stdin)
                fclose(fp);
            fp = NULL;
        } else if (!fp) {
            fprintf(stderr, "sha256: %s: %s\n", name, strerror(errno));
        }
        if (!fp || hash_stream(fp, actual, use_double) != 0) {
            if (fp) {
                fprintf(stderr, "sha256: %s: read error\n", name);
                if (fp != stdin)
                    fclose(fp);
            }
            print_listed_name(name);
            puts(": FAILED open or read");
            total->unreadable++;
            continue;
        }
        if (fp != stdin)
            fclose(fp);
        if (memcmp(expected, actual, SHA256_DIGEST_SIZE) == 0) {
            /* --quiet hides the per-file OK lines but still counts them. */
            if (!quiet) {
                print_listed_name(name);
                puts(": OK");
            }
            total->ok++;
        } else {
            print_listed_name(name);
            puts(": FAILED");
            total->mismatch++;
        }
    }
    free(line);
    if (ferror(sums)) {
        fprintf(stderr, "sha256: %s: read error\n", sums_name);
        total->unreadable++;
    } else if (valid == 0) {
        fprintf(stderr, "sha256: %s: no properly formatted checksum lines found\n",
                sums_name);
    }
}

static int check_files(int argc, char **argv, int use_double, int quiet)
{
    struct check_counts total = {0, 0, 0, 0};
    int end_opts = 0;
    int listed = 0;
    int i;

    for (i = 1; i < argc; i++) {
        FILE *fp;
        const char *arg = argv[i];

        if (!end_opts && strcmp(arg, "--") == 0) {
            end_opts = 1;
            continue;
        }
        if (!end_opts && (is_double(arg) || is_check(arg) || is_quiet(arg)))
            continue;
        listed++;
        fp = strcmp(arg, "-") == 0 ? stdin : fopen(arg, "r");
        if (!fp) {
            fprintf(stderr, "sha256: %s: %s\n", arg, strerror(errno));
            total.unreadable++;
            continue;
        }
        check_stream(fp, strcmp(arg, "-") == 0 ? "standard input" : arg,
                     use_double, quiet, &total);
        if (fp != stdin)
            fclose(fp);
    }
    if (listed == 0)
        check_stream(stdin, "standard input", use_double, quiet, &total);

    if (total.bad_format)
        fprintf(stderr, "sha256: WARNING: %lu line%s improperly formatted\n",
                total.bad_format, total.bad_format == 1 ? " is" : "s are");
    if (total.unreadable)
        fprintf(stderr, "sha256: WARNING: %lu listed file%s could not be read\n",
                total.unreadable, total.unreadable == 1 ? "" : "s");
    if (total.mismatch)
        fprintf(stderr, "sha256: WARNING: %lu computed checksum%s did NOT match\n",
                total.mismatch, total.mismatch == 1 ? "" : "s");
    /* Like sha256sum -c, improperly formatted lines are only a warning when
       at least one listed file was checked. */
    return (total.unreadable || total.mismatch || total.ok == 0) ? 1 : 0;
}

int main(int argc, char **argv)
{
    uint8_t digest[SHA256_DIGEST_SIZE];
    int status = 0;
    int use_double = 0;
    int check_mode = 0;
    int quiet = 0;
    int i;

    /* Options stop at --, so a file named --help can be hashed as: sha256 -- --help */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0)
            break;
        if (is_help(argv[i])) {
            usage(stdout);
            return 0;
        }
        if (is_double(argv[i])) {
            use_double = 1;
            continue;
        }
        if (is_check(argv[i])) {
            check_mode = 1;
            continue;
        }
        if (is_quiet(argv[i])) {
            quiet = 1;
            continue;
        }
        /* A lone "-" is stdin, not an option. Anything else starting with
           '-' would otherwise be treated as a filename and fail confusingly. */
        if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "sha256: unknown option: %s\n", argv[i]);
            usage(stderr);
            return 1;
        }
    }

    if (quiet && !check_mode) {
        fprintf(stderr, "sha256: --quiet only applies with --check\n");
        usage(stderr);
        return 1;
    }

    if (check_mode)
        return check_files(argc, argv, use_double, quiet);

    if (argc < 2) {
        if (hash_stream(stdin, digest, use_double) != 0) {
            perror("stdin");
            return 1;
        }
        print_digest(digest, "-");
        return 0;
    }

    {
        int end_opts = 0;
        int hashed = 0;

    for (i = 1; i < argc; i++) {
        FILE *fp;
        struct stat st;

        if (!end_opts && strcmp(argv[i], "--") == 0) {
            end_opts = 1;
            continue;
        }
        if (!end_opts && is_double(argv[i]))
            continue;
        hashed++;

        fp = strcmp(argv[i], "-") == 0 ? stdin : fopen(argv[i], "rb");
        if (!fp) {
            fprintf(stderr, "sha256: %s: %s\n", argv[i], strerror(errno));
            status = 1;
            continue;
        }
        /* fstat the opened handle so a directory is refused even if it
           appeared as a regular file at path lookup time. */
        if (fstat(fileno(fp), &st) == 0 && S_ISDIR(st.st_mode)) {
            fprintf(stderr, "sha256: %s: Is a directory\n", argv[i]);
            if (fp != stdin)
                fclose(fp);
            status = 1;
            continue;
        }
        if (hash_stream(fp, digest, use_double) != 0) {
            fprintf(stderr, "sha256: %s: read error\n", argv[i]);
            status = 1;
        } else {
            print_digest(digest, argv[i]);
        }
        if (fp != stdin)
            fclose(fp);
    }

        /* sha256 -- with no files after it reads standard input, like sha256sum. */
        if (hashed == 0) {
            if (hash_stream(stdin, digest, use_double) != 0) {
                perror("stdin");
                return 1;
            }
            print_digest(digest, "-");
        }
    }
    return status;
}
