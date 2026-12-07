#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sha256.h"

static void usage(FILE *fp)
{
    fprintf(fp, "Usage: sha256 [-d|--double] [FILE...]\n");
    fprintf(fp, "Print the SHA-256 digest of each FILE, or of standard input\n");
    fprintf(fp, "if no files are given. A FILE of - means standard input.\n");
    fprintf(fp, "  -d, --double  hash the digest again (SHA-256d, as used in Bitcoin)\n");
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

int main(int argc, char **argv)
{
    uint8_t digest[SHA256_DIGEST_SIZE];
    int status = 0;
    int use_double = 0;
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
        /* A lone "-" is stdin, not an option. Anything else starting with
           '-' would otherwise be treated as a filename and fail confusingly. */
        if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "sha256: unknown option: %s\n", argv[i]);
            usage(stderr);
            return 1;
        }
    }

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
