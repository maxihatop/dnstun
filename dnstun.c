/*
 * dnstun - Cloudflare DynDNS updater.
 *
 * The external IPv4 address is obtained by voting of randomly chosen
 * STUN servers (RFC 5389 Binding requests). The address is accepted
 * when at least 3 distinct servers answered and the leader holds
 * at least 3/4 of the votes. When the address or the config file
 * changed since the last successful run, curl is spawned to update
 * A records of all configured domains.
 *
 * Usage: dnstun [-v] [-n] [-s sec] config
 *   -v  verbose: print STUN exchange and votes to stderr
 *   -n  dry run: print voted IP and exit, Cloudflare is not touched
 *   -s  sleep random 0..sec-1 seconds before start, to spread load
 *       of many cron jobs started at the same second
 *
 * Config (key = value, '#' starts comment, lines without '=' ignored):
 *   token  = Cloudflare API token
 *   state  = path to state file
 *   curl   = path to curl binary (optional, default "curl" via PATH)
 *   domain = zone_id record_name    (repeat for each domain)
 */

#define _POSIX_C_SOURCE 200809L

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "gen-stun-list.racss"

/*---------------------------------------------------------------------*/
#define MAX_SLOTS       12      /* max STUN servers asked per run */
#define TXID_LEN        12      /* random part of STUN transaction ID */
#define STUN_TIMEOUT_MS 3000
#define STUN_MAGIC      0x2112A442u
#define CONF_MAX        (16 * 1024)
#define RESP_MAX        (16 * 1024)    /* Cloudflare reply; tail is cut */
#define CF_API          "https://api.cloudflare.com/client/v4/zones/"

/* Random buffer: transaction IDs for all slots, then traversal pos/step */
static struct rndbuf {
    uint8_t  txid[MAX_SLOTS][TXID_LEN];
    uint32_t delay;     /* random start delay, taken modulo -s value */
    uint16_t pos, step;
} *rnd;
#define TXID(i)  (rnd->txid[i])

enum { S_FREE, S_SKIP, S_WAIT, S_DONE, S_DEAD };

static struct slot {
    int64_t  deadline;  /* ms, monotonic */
    uint32_t ip;        /* server address, network order */
    uint32_t mapped;    /* our address reported by server, host order */
    uint16_t port;      /* server port, network order */
    char     name[RACSS_LINEBUF_LEN];
    uint8_t  state;
} slots[MAX_SLOTS];

static struct { uint32_t ip; int n; } votes[MAX_SLOTS];
static int nvotes;

struct domain { char *zone, *name; };
static struct domain *domains;
static int ndomains;
static char *token, *state_path, *curl_path = "curl";
static uint32_t conf_hash;
static int verbose;

/*---------------------------------------------------------------------*/
static void fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("dnstun: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(1);
}

static void vlog(const char *fmt, ...) {
    if(!verbose)
        return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*---------------------------------------------------------------------*/
/* Read file into malloc'ed NUL-terminated buffer: exactly len bytes,
 * or whole regular file (at most CONF_MAX) if len is 0.
 * The terminating NUL goes to an extra byte beyond len, so a struct
 * of size len may be laid over the buffer.
 * File status is returned in *st. */
static char *load_file(const char *path, size_t len, struct stat *st) {
    int fd = open(path, O_RDONLY);
    if(fd < 0 || fstat(fd, st) < 0)
        fail("%s: %s", path, strerror(errno));
    if(len == 0) {
        if(!S_ISREG(st->st_mode))
            fail("%s: not a regular file", path);
        if(st->st_size > CONF_MAX)
            fail("%s: too large", path);
        len = st->st_size;
    }
    char *buf = malloc(len + 1);
    if(!buf)
        fail("out of memory");
    size_t got = 0;
    while(got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if(n < 0 && errno == EINTR)
            continue;
        if(n <= 0)
            fail("%s: short read", path);
        got += n;
    }
    close(fd);
    buf[len] = 0;
    return buf;
}

/*---------------------------------------------------------------------*/
/* RACSS random access unpacker */

static uint32_t log2phy(uint32_t tok_no) {
    return (tok_no * RACSS_MUL) % (RACSS_NUM_LINES + RACSS_NUM_REFS);
}

static int32_t getDataOffset(uint32_t line_no) {
    const uint8_t *p_diff = RACSS_diff_table + (line_no * RACSS_IDX_DIFF_LEN);
    const uint8_t *p_diff_end = p_diff + RACSS_IDX_DIFF_LEN;
    int32_t diff = 0;
    while(p_diff < p_diff_end)
        diff = (diff << 8) | *p_diff++;
    return diff + line_no * RACSS_AVG_ENTRY_LEN - RACSS_IMBALANCE;
}

static void recursor(int32_t line_no, char **p_out) {
    line_no = log2phy(line_no);
    const uint8_t *line_beg, *line_end;
    if(RACSS_IDX_DIFF_LEN == 0) {
        line_beg = RACSS_data + line_no * RACSS_AVG_ENTRY_LEN;
        line_end = line_beg + RACSS_AVG_ENTRY_LEN;
    } else {
        line_end = RACSS_data + getDataOffset(line_no);
        line_beg = RACSS_data;
        if(line_no)
            line_beg += getDataOffset(line_no - 1);
    }
    while(line_beg < line_end) {
        uint8_t c = *line_beg++;
        if(c >= 0200) {
            /* Reference to dictionary */
            uint32_t ref = c & 077;
            for(int i = RACSS_REFLEN; --i > 0; )
                ref = (ref << 8) | *line_beg++;
            recursor(ref + RACSS_NUM_LINES, p_out);
            continue;
        }
        **p_out = c;
        (*p_out)++;
    }
}

/*---------------------------------------------------------------------*/
/* Double random traversal: odd step over power-of-2 ring gives full cycle.
 * Position and step live in the random buffer tail. */
/* Fill buf with "host:port" of next server; cut at ':', return port */
static char *trav_next(char *buf) {
    do
        rnd->pos = (rnd->pos + rnd->step) & RACSS_NUM_LINES_MASK;
    while(rnd->pos >= RACSS_NUM_LINES);
    char *p = buf;
    recursor(rnd->pos, &p);
    *p = 0;
    p = strchr(buf, ':');
    *p = 0;
    return p + 1;
}

/*---------------------------------------------------------------------*/
/* Private, shared, loopback, link-local, multicast and reserved ranges */
static int is_bogon(uint32_t a) {
    return (a >> 24) == 0
        || (a >> 24) == 10
        || (a >> 24) == 127
        || (a & 0xffc00000) == 0x64400000   /* 100.64/10  */
        || (a & 0xffff0000) == 0xa9fe0000   /* 169.254/16 */
        || (a & 0xfff00000) == 0xac100000   /* 172.16/12  */
        || (a & 0xffff0000) == 0xc0a80000   /* 192.168/16 */
        || a >= 0xe0000000;                 /* 224/4 and above */
}

static const char *ip2str(uint32_t ip_host, char *buf) {
    struct in_addr a;
    a.s_addr = htonl(ip_host);
    return inet_ntop(AF_INET, &a, buf, INET_ADDRSTRLEN);
}

/*---------------------------------------------------------------------*/
/* Take next server from list into slot i and send Binding request.
 * Return 1 if request is in flight, 0 if slot was skipped. */
static int stun_launch(int sock, int i) {
    struct slot *s = &slots[i];
    const char *port = trav_next(s->name);
    s->state = S_SKIP;

    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if(getaddrinfo(s->name, port, &hints, &res) != 0) {
        vlog("[%2d] %s: unresolved", i, s->name);
        return 0;
    }
    struct sockaddr_in sa;
    memcpy(&sa, res->ai_addr, sizeof(sa));
    freeaddrinfo(res);

    char ipbuf[INET_ADDRSTRLEN];
    ip2str(ntohl(sa.sin_addr.s_addr), ipbuf);
    if(is_bogon(ntohl(sa.sin_addr.s_addr))) {
        vlog("[%2d] %s: bogon address %s", i, s->name, ipbuf);
        return 0;
    }
    for(int j = 0; j < i; j++)
        if(slots[j].ip == sa.sin_addr.s_addr) {
            vlog("[%2d] %s: %s already asked", i, s->name, ipbuf);
            return 0;
        }

    uint8_t req[20] = { 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42 };
    memcpy(req + 8, TXID(i), TXID_LEN);
    if(sendto(sock, req, sizeof(req), 0, (struct sockaddr *)&sa, sizeof(sa)) != sizeof(req)) {
        vlog("[%2d] %s: sendto: %s", i, s->name, strerror(errno));
        return 0;
    }
    s->ip = sa.sin_addr.s_addr;
    s->port = sa.sin_port;
    s->state = S_WAIT;
    s->deadline = now_ms() + STUN_TIMEOUT_MS;
    vlog("[%2d] %s (%s:%u): sent", i, s->name, ipbuf, ntohs(sa.sin_port));
    return 1;
}

/* Read one datagram. Return slot index it completed, or -1 if foreign. */
static int stun_receive(int sock) {
    uint8_t buf[1500];
    struct sockaddr_in src;
    socklen_t srclen = sizeof(src);
    ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
    if(n < 20 || srclen < sizeof(src) || src.sin_family != AF_INET)
        return -1;

    int i;
    for(i = 0; i < MAX_SLOTS; i++)
        if(slots[i].state == S_WAIT
                && slots[i].ip == src.sin_addr.s_addr
                && slots[i].port == src.sin_port
                && memcmp(buf + 8, TXID(i), TXID_LEN) == 0)
            break;
    if(i == MAX_SLOTS)
        return -1;
    struct slot *s = &slots[i];
    s->state = S_DEAD;

    size_t msglen = (size_t)buf[2] << 8 | buf[3];
    if(buf[0] != 0x01 || buf[1] != 0x01
            || memcmp(buf + 4, "\x21\x12\xA4\x42", 4) != 0
            || 20 + msglen > (size_t)n) {
        vlog("[%2d] %s: malformed reply", i, s->name);
        return i;
    }

    /* Walk attributes; prefer XOR-MAPPED over legacy MAPPED-ADDRESS */
    const uint8_t *p = buf + 20, *end = buf + 20 + msglen;
    int best = 0;
    uint32_t mapped = 0;
    while(p + 4 <= end) {
        unsigned type = p[0] << 8 | p[1];
        size_t alen = (size_t)p[2] << 8 | p[3];
        const uint8_t *v = p + 4;
        if(v + alen > end)
            break;
        int prio = type == 0x0020 ? 3 : type == 0x8020 ? 2 : type == 0x0001 ? 1 : 0;
        if(prio > best && alen == 8 && v[1] == 0x01) {
            mapped = (uint32_t)v[4] << 24 | v[5] << 16 | v[6] << 8 | v[7];
            if(prio > 1)
                mapped ^= STUN_MAGIC;
            best = prio;
        }
        p = v + ((alen + 3) & ~(size_t)3);
    }

    char ipbuf[INET_ADDRSTRLEN];
    if(!best) {
        vlog("[%2d] %s: no mapped address", i, s->name);
    } else if(is_bogon(mapped)) {
        vlog("[%2d] %s: says bogon %s", i, s->name, ip2str(mapped, ipbuf));
    } else {
        s->mapped = mapped;
        s->state = S_DONE;
        vlog("[%2d] %s: says %s", i, s->name, ip2str(mapped, ipbuf));
    }
    return i;
}

static void add_vote(uint32_t ip) {
    int i;
    for(i = 0; i < nvotes; i++)
        if(votes[i].ip == ip)
            break;
    if(i == nvotes) {
        votes[nvotes].ip = ip;
        votes[nvotes++].n = 0;
    }
    votes[i].n++;
}

/* Return voted external IP (host order) or exit on failure */
static uint32_t stun_vote(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if(sock < 0)
        fail("socket: %s", strerror(errno));

    int used = 0, pending = 0, total = 0;
    for(;;) {
        int lead = 0;
        uint32_t lead_ip = 0;
        for(int i = 0; i < nvotes; i++)
            if(votes[i].n > lead) {
                lead = votes[i].n;
                lead_ip = votes[i].ip;
            }
        if(total >= 3 && 4 * lead >= 3 * total) {
            close(sock);
            vlog("accepted: %d of %d votes", lead, total);
            return lead_ip;
        }

        /* Agreeing replies still required in the best case */
        int need = 3 - total;
        if(3 * total - 4 * lead > need)
            need = 3 * total - 4 * lead;
        if(need > pending + MAX_SLOTS - used)
            fail("no STUN quorum: leader %d of %d votes, %d servers asked",
                 lead, total, used);
        while(pending < need && used < MAX_SLOTS)
            pending += stun_launch(sock, used++);
        if(pending == 0)
            continue;       /* all launches skipped: re-check quorum */

        int64_t now = now_ms(), first = INT64_MAX;
        for(int i = 0; i < used; i++)
            if(slots[i].state == S_WAIT && slots[i].deadline < first)
                first = slots[i].deadline;
        struct pollfd pfd = { sock, POLLIN, 0 };
        int r = poll(&pfd, 1, first > now ? (int)(first - now) : 0);
        if(r < 0 && errno != EINTR)
            fail("poll: %s", strerror(errno));
        if(r > 0) {
            int i = stun_receive(sock);
            if(i >= 0) {
                pending--;
                if(slots[i].state == S_DONE) {
                    total++;
                    add_vote(slots[i].mapped);
                }
            }
        }
        now = now_ms();
        for(int i = 0; i < used; i++)
            if(slots[i].state == S_WAIT && slots[i].deadline <= now) {
                slots[i].state = S_DEAD;
                pending--;
                vlog("[%2d] %s: timeout", i, slots[i].name);
            }
    }
}

/*---------------------------------------------------------------------*/
/* Config */

static char *trim(char *s) {
    while(isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while(e > s && isspace((unsigned char)e[-1]))
        *--e = 0;
    return s;
}

static int all_chars(const char *s, const char *extra) {
    if(!*s)
        return 0;
    for(; *s; s++)
        if(!isalnum((unsigned char)*s) && !strchr(extra, *s))
            return 0;
    return 1;
}

static void read_config(const char *path) {
    struct stat st;
    char *buf = load_file(path, 0, &st);
    if(st.st_mode & (S_IRWXG | S_IRWXO))
        fail("%s: accessible by group/others, chmod 600 it", path);
    size_t got = st.st_size;

    for(size_t i = 0; i < got; i++)
        conf_hash = (conf_hash << 5 | conf_hash >> 27) + (uint8_t)buf[i];

    /* Parse in place; buf stays allocated, values point into it */
    int lineno = 0;
    for(char *line = buf, *next; line; line = next) {
        lineno++;
        next = strchr(line, '\n');
        if(next)
            *next++ = 0;
        char *c = strchr(line, '#');
        if(c)
            *c = 0;
        char *eq = strchr(line, '=');
        if(!eq)
            continue;
        *eq = 0;
        char *key = trim(line), *val = trim(eq + 1);
        if(!*val)
            fail("%s:%d: empty value", path, lineno);

        if(strcmp(key, "token") == 0) {
            if(!all_chars(val, "-_.~+/="))
                fail("%s:%d: bad token", path, lineno);
            token = val;
        } else if(strcmp(key, "state") == 0) {
            state_path = val;
        } else if(strcmp(key, "curl") == 0) {
            curl_path = val;
        } else if(strcmp(key, "domain") == 0) {
            char *name = val;
            while(*name && !isspace((unsigned char)*name))
                name++;
            if(*name)
                *name++ = 0;
            name = trim(name);
            if(!all_chars(val, ""))
                fail("%s:%d: bad zone id", path, lineno);
            if(!all_chars(name, "-._*"))
                fail("%s:%d: expected 'domain = zone_id name'", path, lineno);
            domains = realloc(domains, (ndomains + 1) * sizeof(*domains));
            if(!domains)
                fail("out of memory");
            domains[ndomains].zone = val;
            domains[ndomains++].name = name;
        } else {
            fail("%s:%d: unknown key '%s'", path, lineno, key);
        }
    }

    if(!token)
        fail("%s: no token", path);
    if(!state_path)
        fail("%s: no state", path);
    if(!ndomains)
        fail("%s: no domain", path);
}

/*---------------------------------------------------------------------*/
/* State file: one line "a.b.c.d hash" */

static int state_matches(const char *ipstr) {
    FILE *f = fopen(state_path, "r");
    if(!f)
        return 0;
    char ip[INET_ADDRSTRLEN];
    unsigned hash;
    int ok = fscanf(f, "%15s %x", ip, &hash) == 2;
    fclose(f);
    return ok && strcmp(ip, ipstr) == 0 && hash == conf_hash;
}

static void state_write(const char *ipstr) {
    size_t len = strlen(state_path) + 5;
    char *tmp = malloc(len);
    if(!tmp)
        fail("out of memory");
    snprintf(tmp, len, "%s.tmp", state_path);
    FILE *f = fopen(tmp, "w");
    if(!f)
        fail("%s: %s", tmp, strerror(errno));
    fprintf(f, "%s %08x\n", ipstr, (unsigned)conf_hash);
    if(fclose(f) != 0 || rename(tmp, state_path) != 0)
        fail("%s: %s", state_path, strerror(errno));
    free(tmp);
}

/*---------------------------------------------------------------------*/
/* Run curl with token passed by "-K -" through stdin; collect stdout.
 * Return 0 if curl exited with status 0. */
static int run_curl(const char *argv[], char *out, size_t outsz) {
    int in[2], outp[2];
    if(pipe(in) < 0 || pipe(outp) < 0)
        fail("pipe: %s", strerror(errno));
    fflush(NULL);
    pid_t pid = fork();
    if(pid < 0)
        fail("fork: %s", strerror(errno));
    if(pid == 0) {
        dup2(in[0], 0);
        dup2(outp[1], 1);
        close(in[0]); close(in[1]);
        close(outp[0]); close(outp[1]);
        signal(SIGPIPE, SIG_DFL);
        execvp(argv[0], (char *const *)argv);
        fprintf(stderr, "dnstun: exec %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    close(in[0]);
    close(outp[1]);

    char cfg[1024];
    int len = snprintf(cfg, sizeof(cfg), "header = \"Authorization: Bearer %s\"\n", token);
    if(len > 0 && (size_t)len < sizeof(cfg))
        for(int off = 0; off < len; ) {
            ssize_t n = write(in[1], cfg + off, len - off);
            if(n < 0 && errno == EINTR)
                continue;
            if(n <= 0)
                break;
            off += n;
        }
    memset(cfg, 0, sizeof(cfg));
    close(in[1]);

    size_t got = 0;
    for(;;) {
        char drain[4096];
        char *dst = got < outsz - 1 ? out + got : drain;
        size_t room = got < outsz - 1 ? outsz - 1 - got : sizeof(drain);
        ssize_t n = read(outp[0], dst, room);
        if(n < 0 && errno == EINTR)
            continue;
        if(n <= 0)
            break;
        if(dst != drain)
            got += n;
    }
    out[got] = 0;
    close(outp[0]);

    int status;
    while(waitpid(pid, &status, 0) < 0)
        if(errno != EINTR)
            fail("waitpid: %s", strerror(errno));
    if(WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return 0;
    if(WIFEXITED(status))
        fprintf(stderr, "dnstun: curl exited with %d\n", WEXITSTATUS(status));
    else
        fprintf(stderr, "dnstun: curl killed by signal %d\n", WTERMSIG(status));
    return -1;
}

static int update_domain(const struct domain *d, const char *ipstr, char *resp) {
    char url[512];
    snprintf(url, sizeof(url), CF_API "%s/dns_records?type=A&name=%s", d->zone, d->name);
    const char *get_argv[] = {
        curl_path, "-sS", "-f", "--max-time", "30", "-K", "-", url, NULL
    };
    if(run_curl(get_argv, resp, RESP_MAX) != 0) {
        fprintf(stderr, "dnstun: %s: record lookup failed\n", d->name);
        return -1;
    }

    char *p = strstr(resp, "\"result\":[");
    if(p && p[10] != ']')
        p = strstr(p, "\"id\":\"");
    else
        p = NULL;
    char id[65];
    size_t n = 0;
    if(p)
        for(p += 6; n < sizeof(id) - 1 && isalnum((unsigned char)p[n]); n++)
            id[n] = p[n];
    if(!p || n == 0 || p[n] != '"') {
        fprintf(stderr, "dnstun: %s: A record not found\n", d->name);
        return -1;
    }
    id[n] = 0;

    snprintf(url, sizeof(url), CF_API "%s/dns_records/%s", d->zone, id);
    char data[64];
    snprintf(data, sizeof(data), "{\"content\":\"%s\"}", ipstr);
    const char *patch_argv[] = {
        curl_path, "-sS", "-f", "--max-time", "30", "-K", "-",
        "-X", "PATCH", "-H", "Content-Type: application/json",
        "--data", data, url, NULL
    };
    if(run_curl(patch_argv, resp, RESP_MAX) != 0 || !strstr(resp, "\"success\":true")) {
        fprintf(stderr, "dnstun: %s: update failed\n", d->name);
        return -1;
    }

    char ts[32];
    time_t t = time(NULL);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&t));
    printf("%s updated %s -> %s\n", ts, d->name, ipstr);
    return 0;
}

/*---------------------------------------------------------------------*/
static void wakeup(int sig) {
    (void)sig;
}

int main(int argc, char **argv) {
    int opt, dry = 0;
    unsigned long max_sleep = 0;
    char *end;
    while((opt = getopt(argc, argv, "vns:")) != -1)
        switch(opt) {
            case 'v': verbose = 1; break;
            case 'n': dry = 1; break;
            case 's':
                max_sleep = strtoul(optarg, &end, 10);
                if(*end || end == optarg || max_sleep > 3600)
                    fail("-s: expected seconds 0..3600");
                break;
            default: goto usage;
        }
    if(optind + 1 < argc || (optind == argc && !dry))
        goto usage;
    if(optind < argc)
        read_config(argv[optind]);

    signal(SIGPIPE, SIG_IGN);
    struct stat st;
    rnd = (struct rndbuf *)load_file("/dev/urandom", sizeof(*rnd), &st);
    rnd->step |= 1;

    if(max_sleep) {
        unsigned delay = rnd->delay % max_sleep;
        vlog("sleeping %u s", delay);
        signal(SIGHUP, wakeup);     /* HUP cuts the sleep short */
        sleep(delay);
    }

    char ipstr[INET_ADDRSTRLEN];
    ip2str(stun_vote(), ipstr);
    if(dry) {
        puts(ipstr);
        return 0;
    }
    if(state_matches(ipstr)) {
        vlog("%s unchanged", ipstr);
        return 0;
    }

    static char resp[RESP_MAX];
    int failed = 0;
    for(int i = 0; i < ndomains; i++)
        failed |= update_domain(&domains[i], ipstr, resp) != 0;
    if(failed)
        return 1;
    state_write(ipstr);
    return 0;

usage:
    fprintf(stderr, "usage: dnstun [-v] [-n] [-s sec] config\n");
    return 2;
}
