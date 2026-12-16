/*
 * Glidecast: the AirPlay 2 event port.
 *
 * An Apple TV answers SETUP with an "eventPort" the sender connects to (a channel for the receiver
 * to send events on). iOS doesn't need it, but senders such as pyatv (Home Assistant) do and give
 * up when it is 0. The receiver sends no events on it, so this only holds the connections open
 * and drops whatever arrives, until the sender closes them.
 *
 * Included from raop.c before the handlers.
 */
#ifndef GC_EVENT_H
#define GC_EVENT_H

#include <pthread.h>
#include <poll.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#define GC_EVENT_MAX_CONNS 4

static pthread_mutex_t gc_event_lock = PTHREAD_MUTEX_INITIALIZER;
static int gc_event_fd = -1;
static unsigned short gc_event_port_num = 0;

static void *
gc_event_thread(void *arg)
{
    (void) arg;
    struct pollfd p[1 + GC_EVENT_MAX_CONNS];
    int n = 1;
    p[0].fd = gc_event_fd; p[0].events = POLLIN;
    char buf[2048];
    for (;;) {
        if (poll(p, n, -1) < 0) continue;
        for (int i = n - 1; i >= 1; i--) {
            if (!p[i].revents) continue;
            if (read(p[i].fd, buf, sizeof buf) <= 0) {     /* closed: drop it */
                close(p[i].fd);
                p[i] = p[--n];
            }
        }
        if (p[0].revents & POLLIN) {
            int c = accept(gc_event_fd, NULL, NULL);
            if (c >= 0) {
                if (n < 1 + GC_EVENT_MAX_CONNS) { p[n].fd = c; p[n].events = POLLIN; p[n].revents = 0; n++; }
                else close(c);
            }
        }
    }
    return NULL;
}

/* The port to put in SETUP's eventPort: a listener started the first time, or 0 if it can't be */
static unsigned short
gc_event_port(void)
{
    pthread_mutex_lock(&gc_event_lock);
    if (gc_event_fd < 0) {
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd >= 0) {
            int off = 0, on = 1;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);   /* IPv4 senders too */
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
            struct sockaddr_in6 a = { 0 };
            a.sin6_family = AF_INET6; a.sin6_addr = in6addr_any; a.sin6_port = 0;
            socklen_t len = sizeof a;
            pthread_t t;
            if (bind(fd, (struct sockaddr *) &a, sizeof a) == 0 && listen(fd, 4) == 0 &&
                getsockname(fd, (struct sockaddr *) &a, &len) == 0) {
                gc_event_fd = fd;
                gc_event_port_num = ntohs(a.sin6_port);
                if (pthread_create(&t, NULL, gc_event_thread, NULL) == 0) pthread_detach(t);
                else { close(fd); gc_event_fd = -1; gc_event_port_num = 0; }
            } else {
                close(fd);
            }
        }
    }
    unsigned short port = gc_event_port_num;
    pthread_mutex_unlock(&gc_event_lock);
    return port;
}

#endif
