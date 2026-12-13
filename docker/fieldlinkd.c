/*
 * fieldlinkd -- Ironveil Systems "FieldLink" proprietary field-radio
 * link daemon, v1.0. In-house "encryption" (single-byte repeating
 * XOR) instead of a vetted cipher -- this is the whole point of the
 * audit. Flags 1-5 live here; flags 6-10 are the OS-level foothold
 * chain, same shape as every other box on this platform.
 *
 * CTF_SECRET and CTF_BOX_ID are read once at startup and used to
 * derive flags via the same HMAC-SHA256 scheme as flags/generate_flags.py
 * (reimplemented here in C so the running daemon never has to shell
 * out to Python for every connection).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7421
#define XOR_KEY 0x5A /* the whole bug: one byte, reused for every frame */

/* Left in from a field-test build -- never referenced by any real
 * logic, but still linked into .rodata, so `strings` on the binary
 * finds it with zero reversing required. This placeholder is exactly
 * 15 bytes (same length as a real HLC{..} flag) so entrypoint.sh can
 * binary-patch it in place with the real flag 2 value at container
 * start, once CTF_SECRET is actually known -- same idea as this
 * platform's other boxes sed-substituting FLAGN_PLACEHOLDER in text
 * files, just done byte-for-byte on a compiled binary instead. */
static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-noob-fieldlink";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void xor_buf(char *buf, size_t n, unsigned char key) {
    for (size_t i = 0; i < n; i++) buf[i] ^= key;
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

static void handle_client(int fd) {
    char f1[64], f2[64], f3[64], f4[64], f5[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(2, f2, sizeof(f2));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    char banner[512];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL FIELDLINK v1.0 ===\n"
        "Proprietary field-radio link protocol. Authorized units only.\n"
        "Recon flag: %s\n"
        "Send a FieldLink frame to continue (plaintext HELP for usage).\n",
        f1);
    send_line(fd, banner);

    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        /* strip trailing CR/LF */
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        if (strcmp(buf, "HELP") == 0) {
            send_line(fd, "Frames are XOR'd with the unit's field key before sending.\n"
                          "Known commands: VERSION, STATUS, CONFIG.\n");
            continue;
        }

        char plain[1024];
        size_t plen = (size_t)n;
        if (plen >= sizeof(plain)) plen = sizeof(plain) - 1;
        memcpy(plain, buf, plen);
        plain[plen] = '\0';
        xor_buf(plain, plen, XOR_KEY);

        char reply[512];
        if (strcmp(plain, "VERSION") == 0) {
            snprintf(reply, sizeof(reply), "FieldLink daemon build 1.0.4-field\nFlag: %s\n", f3);
        } else if (strcmp(plain, "STATUS") == 0) {
            snprintf(reply, sizeof(reply), "Status: NOMINAL. Uptime stable.\nFlag: %s\n", f4);
        } else if (strcmp(plain, "CONFIG") == 0) {
            snprintf(reply, sizeof(reply),
                "cfg: unit=FL-1 svc_user=svc_fieldlink svc_pass=Fathom-Veil-9!\nFlag: %s\n", f5);
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN FRAME\n");
        }

        size_t rlen = strlen(reply);
        xor_buf(reply, rlen, XOR_KEY);
        write(fd, reply, rlen);
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "fieldlinkd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
