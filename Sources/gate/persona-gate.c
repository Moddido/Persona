// persona-gate — крошечный шлюз защиты Persona.
// Устанавливается root-ом в /Library/Application Support/Persona/persona-gate как root:personanet, mode 2755.
// Процесс, запущенный через него, получает группу personanet, а правило pf запрещает этой группе
// любые исходящие TCP/UDP, кроме loopback (127.0.0.1 — локальный прокси профиля).
//   persona-gate probe <порт>       — проверить правило: udp=… tcp=… lo=… gid=… (порт — слушатель Persona на 127.0.0.1)
//   persona-gate exec <путь> [арг…] — запустить приложение с группой personanet (подписанный бандл не меняется)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int wait_fd(int fd, short events, int timeout_ms) {
    struct pollfd p = {fd, events, 0};
    for (;;) {
        int rc = poll(&p, 1, timeout_ms);
        if (rc < 0 && errno == EINTR) continue;
        return rc == 1 ? 1 : 0;
    }
}

static int connect_nonblock(int t, const struct sockaddr *sa, socklen_t slen, int timeout_ms) {
    int flags = fcntl(t, F_GETFL, 0);
    if (flags < 0 || fcntl(t, F_SETFL, flags | O_NONBLOCK) != 0) return 0;
    if (connect(t, sa, slen) == 0) return 1;
    if (errno != EINPROGRESS) return 0;
    if (!wait_fd(t, POLLOUT, timeout_ms)) return 0;
    int err = 0; socklen_t l = sizeof err;
    getsockopt(t, SOL_SOCKET, SO_ERROR, &err, &l);
    return err == 0;
}

static int tcp_connect_ok(int family, const struct sockaddr *sa, socklen_t slen) {
    int t = socket(family, SOCK_STREAM, 0);
    if (t < 0) return 0;
    int ok = connect_nonblock(t, sa, slen, 2000);
    close(t);
    return ok;
}

static int tcp_http_ok(int family, const struct sockaddr *sa, socklen_t slen) {
    int t = socket(family, SOCK_STREAM, 0);
    if (t < 0) return 0;
    int ok = 0;
    if (connect_nonblock(t, sa, slen, 2500)) {
        const char *req = "HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n";
        size_t len = strlen(req);
        if (wait_fd(t, POLLOUT, 2500) && send(t, req, len, 0) > 0) {
            unsigned char buf[256];
            if (wait_fd(t, POLLIN, 2500) && recv(t, buf, sizeof buf, 0) > 0) ok = 1;
        }
    }
    close(t);
    return ok;
}

static int tcp6_http_ok(const char *ip6, unsigned short port) {
    struct sockaddr_in6 a6 = {0};
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons(port);
    if (inet_pton(AF_INET6, ip6, &a6.sin6_addr) != 1) return 0;
    return tcp_http_ok(AF_INET6, (const struct sockaddr *)&a6, sizeof a6);
}

static int probe(int lo_port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    inet_pton(AF_INET, "1.1.1.1", &a.sin_addr);

    // UDP: DNS-запрос example.com A
    unsigned char q[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = {2, 0};
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    unsigned char buf[512];
    ssize_t got = -1;
    if (sendto(u, q, sizeof q, 0, (struct sockaddr *)&a, sizeof a) > 0) got = recv(u, buf, sizeof buf, 0);
    close(u);

    // TCP: «открыто» только если сервер реально ответил (VPN-туннель может «подтвердить» соединение,
    // которое pf на самом деле не пропускает) — HTTP-запрос и ожидание байтов ответа.
    a.sin_port = htons(80);
    int tcp = tcp_http_ok(AF_INET, (const struct sockaddr *)&a, sizeof a);
    int tcp6 = tcp6_http_ok("2606:4700:4700::1111", 80);

    // loopback: подключение к слушателю в другом процессе (Persona), как к локальному прокси профиля
    struct sockaddr_in l = {0};
    l.sin_family = AF_INET;
    l.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    l.sin_port = htons((unsigned short)lo_port);
    int lo = lo_port > 0 && tcp_connect_ok(AF_INET, (const struct sockaddr *)&l, sizeof l);

    printf("udp=%s tcp=%s tcp6=%s lo=%s gid=%d\n", got > 0 ? "open" : "blocked", tcp ? "open" : "blocked",
           tcp6 ? "open" : "blocked", lo ? "open" : "blocked", (int)getegid());
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "probe") == 0) return probe(argc >= 3 ? atoi(argv[2]) : 0);
    if (argc >= 3 && strcmp(argv[1], "exec") == 0) {
        gid_t g = getegid();
        struct group *gr = getgrnam("personanet");
        if (!gr || g != gr->gr_gid) {
            fprintf(stderr, "persona-gate: setgid personanet missing\n");
            return 126;
        }
        if (setregid(g, g) != 0) {
            if (setgid(g) != 0) { perror("persona-gate: setgid"); return 126; }
        }
        if (getgid() != g || getegid() != g) {
            fprintf(stderr, "persona-gate: real/effective gid mismatch (%d != %d)\n", (int)getgid(), (int)g);
            return 126;
        }
        (void)setpgid(0, 0);   // своя группа процессов для корректной уборки дочерних процессов и MCP
        execv(argv[2], &argv[2]);
        perror("persona-gate: exec");
        return 127;
    }
    fprintf(stderr, "usage: persona-gate probe | exec <path> [args...]\n");
    return 2;
}
