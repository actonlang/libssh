/*
This file is part of the SSH Library

You are free to copy this file, modify it in any way, consider it being public
domain. This does not apply to the rest of the library though, but it is
allowed to cut-and-paste working code from this file to any license of
program.
The goal is to show the API in action. It's not a reference on how terminal
clients must be made or how a client should react.
*/

/*
 * Non-blocking sftp client: a walk through sftp_set_blocking().
 *
 * The program connects and authenticates in blocking mode, then switches the
 * ssh session to non-blocking mode and does everything else from a poll()
 * loop: it opens the sftp channel, initializes sftp, and runs a sequence of
 * operations in a new directory on the server, checking every result:
 *
 *   mkdir (twice: the second must fail with SSH_FX_FILE_ALREADY_EXISTS),
 *   upload with sftp_write(), append with O_APPEND, stat, download with
 *   sftp_read(), pipelined upload and download with the sftp_aio API,
 *   readdir, rename, unlink, rmdir.
 *
 * At the end it prints how often the calls returned SSH_AGAIN, and how long
 * the longest single call took: in non-blocking mode that should stay in the
 * order of milliseconds, whatever the size of the transfer.
 *
 * Usage: sftp_nonblocking [-v] [-p port] [-l user] [-s size_kib] host [dir]
 *
 * dir is the directory on the server where the test directory is created,
 * the home directory of the user by default.
 */

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include "examples_common.h"

/* Give up on a single operation after this many seconds */
#define NB_TIMEOUT_S 60

/* Requests in flight in the aio part */
#define NB_AIO_IN_FLIGHT 16

struct nb_stats {
    unsigned long calls;
    unsigned long again;
    unsigned long polls;
    double longest_ms;
};

static struct nb_stats stats;
static ssh_session session;
static sftp_session sftp;
static sftp_limits_t limits;

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

/* Called before and after every libssh call that may return SSH_AGAIN */
static double call_start(void)
{
    stats.calls++;
    return now_ms();
}

static void call_end(double start, bool again)
{
    double took = now_ms() - start;

    if (took > stats.longest_ms) {
        stats.longest_ms = took;
    }
    if (again) {
        stats.again++;
    }
}

/*
 * Wait for the socket, as the event loop of an application would. A real
 * application would poll its other file descriptors here as well.
 *
 * Returns 0, or -1 once the operation has taken too long.
 */
static int wait_socket(double started)
{
    struct pollfd pfd;
    int flags;

    if (now_ms() - started > NB_TIMEOUT_S * 1000.0) {
        fprintf(stderr, "Timeout\n");
        return -1;
    }

    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = ssh_get_fd(session);
    pfd.events = POLLIN;
    flags = ssh_get_poll_flags(session);
    if (flags & SSH_WRITE_PENDING) {
        pfd.events |= POLLOUT;
    }

    stats.polls++;
    if (poll(&pfd, 1, 1000) < 0 && errno != EINTR) {
        fprintf(stderr, "poll: %s\n", strerror(errno));
        return -1;
    }

    return 0;
}

static void report_error(const char *what)
{
    fprintf(stderr,
            "%s failed: %s (sftp error %d)\n",
            what,
            ssh_get_error(session),
            sftp_get_error(sftp));
}

/*
 * One wrapper per operation: call it again after SSH_AGAIN (or after NULL
 * with sftp_is_pending()) until it has finished.
 */

static int nb_init(void)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_init(sftp);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static int nb_mkdir(const char *path)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_mkdir(sftp, path, 0755);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static int nb_rmdir(const char *path)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_rmdir(sftp, path);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static int nb_unlink(const char *path)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_unlink(sftp, path);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static int nb_rename(const char *from, const char *to)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_rename(sftp, from, to);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static sftp_attributes nb_stat(const char *path)
{
    double started = now_ms();
    sftp_attributes attr = NULL;
    double t;

    for (;;) {
        t = call_start();
        attr = sftp_stat(sftp, path);
        call_end(t, attr == NULL && sftp_is_pending(sftp));
        if (attr != NULL || !sftp_is_pending(sftp)) {
            return attr;
        }
        if (wait_socket(started) < 0) {
            return NULL;
        }
    }
}

static char *nb_canonicalize(const char *path)
{
    double started = now_ms();
    char *result = NULL;
    double t;

    for (;;) {
        t = call_start();
        result = sftp_canonicalize_path(sftp, path);
        call_end(t, result == NULL && sftp_is_pending(sftp));
        if (result != NULL || !sftp_is_pending(sftp)) {
            return result;
        }
        if (wait_socket(started) < 0) {
            return NULL;
        }
    }
}

static sftp_file nb_open(const char *path, int flags)
{
    double started = now_ms();
    sftp_file file = NULL;
    double t;

    for (;;) {
        t = call_start();
        file = sftp_open(sftp, path, flags, 0644);
        call_end(t, file == NULL && sftp_is_pending(sftp));
        if (file != NULL || !sftp_is_pending(sftp)) {
            return file;
        }
        if (wait_socket(started) < 0) {
            return NULL;
        }
    }
}

static int nb_close(sftp_file file)
{
    double started = now_ms();
    double t;
    int rc;

    for (;;) {
        t = call_start();
        rc = sftp_close(file);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
}

static int nb_write_all(sftp_file file, const uint8_t *data, size_t len)
{
    double started = now_ms();
    size_t done = 0;
    ssize_t n;
    double t;

    while (done < len) {
        t = call_start();
        n = sftp_write(file, data + done, len - done);
        call_end(t, n == SSH_AGAIN);
        if (n == SSH_AGAIN) {
            if (wait_socket(started) < 0) {
                return -1;
            }
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        done += (size_t)n;
        /* Each write is a new operation: reset the timeout */
        started = now_ms();
    }

    return 0;
}

/* Returns the number of bytes read until EOF, or -1 */
static ssize_t nb_read_all(sftp_file file, uint8_t *data, size_t len)
{
    double started = now_ms();
    size_t done = 0;
    ssize_t n;
    double t;

    for (;;) {
        t = call_start();
        n = sftp_read(file, data + done, len - done);
        call_end(t, n == SSH_AGAIN);
        if (n == SSH_AGAIN) {
            if (wait_socket(started) < 0) {
                return -1;
            }
            continue;
        }
        if (n < 0) {
            return -1;
        }
        if (n == 0 || done + (size_t)n == len) {
            return (ssize_t)(done + (size_t)n);
        }
        done += (size_t)n;
        started = now_ms();
    }
}

/* Upload with up to NB_AIO_IN_FLIGHT write requests in flight */
static int nb_aio_upload(sftp_file file, const uint8_t *data, size_t len)
{
    sftp_aio aio[NB_AIO_IN_FLIGHT] = {NULL};
    size_t chunk;
    size_t sent = 0;
    size_t acked = 0;
    unsigned int head = 0;
    unsigned int tail = 0;
    double started = now_ms();
    ssize_t n;
    double t;

    chunk = (size_t)limits->max_write_length;

    while (acked < len) {
        /* Keep the pipeline full */
        while (sent < len && head - tail < NB_AIO_IN_FLIGHT) {
            size_t this_len = len - sent < chunk ? len - sent : chunk;

            t = call_start();
            n = sftp_aio_begin_write(file,
                                     data + sent,
                                     this_len,
                                     &aio[head % NB_AIO_IN_FLIGHT]);
            call_end(t, false);
            if (n < 0) {
                report_error("sftp_aio_begin_write");
                return -1;
            }
            sent += (size_t)n;
            head++;
        }

        t = call_start();
        n = sftp_aio_wait_write(&aio[tail % NB_AIO_IN_FLIGHT]);
        call_end(t, n == SSH_AGAIN);
        if (n == SSH_AGAIN) {
            if (wait_socket(started) < 0) {
                return -1;
            }
            continue;
        }
        if (n < 0) {
            report_error("sftp_aio_wait_write");
            return -1;
        }
        acked += (size_t)n;
        tail++;
        started = now_ms();
    }

    return 0;
}

/* Download with up to NB_AIO_IN_FLIGHT read requests in flight */
static int nb_aio_download(sftp_file file, uint8_t *data, size_t len)
{
    sftp_aio aio[NB_AIO_IN_FLIGHT] = {NULL};
    size_t lens[NB_AIO_IN_FLIGHT] = {0};
    size_t offs[NB_AIO_IN_FLIGHT] = {0};
    size_t chunk;
    size_t requested = 0;
    size_t received = 0;
    unsigned int head = 0;
    unsigned int tail = 0;
    double started = now_ms();
    ssize_t n;
    double t;

    chunk = (size_t)limits->max_read_length;

    while (received < len) {
        while (requested < len && head - tail < NB_AIO_IN_FLIGHT) {
            unsigned int slot = head % NB_AIO_IN_FLIGHT;
            size_t this_len = len - requested < chunk ? len - requested
                                                      : chunk;

            t = call_start();
            n = sftp_aio_begin_read(file, this_len, &aio[slot]);
            call_end(t, false);
            if (n < 0) {
                report_error("sftp_aio_begin_read");
                return -1;
            }
            offs[slot] = requested;
            lens[slot] = (size_t)n;
            requested += (size_t)n;
            head++;
        }

        t = call_start();
        n = sftp_aio_wait_read(&aio[tail % NB_AIO_IN_FLIGHT],
                               data + offs[tail % NB_AIO_IN_FLIGHT],
                               lens[tail % NB_AIO_IN_FLIGHT]);
        call_end(t, n == SSH_AGAIN);
        if (n == SSH_AGAIN) {
            if (wait_socket(started) < 0) {
                return -1;
            }
            continue;
        }
        if (n < 0 || (size_t)n != lens[tail % NB_AIO_IN_FLIGHT]) {
            /* A regular file returns every byte that was asked for */
            report_error("sftp_aio_wait_read");
            return -1;
        }
        received += (size_t)n;
        tail++;
        started = now_ms();
    }

    return 0;
}

/* Count the entries of a directory */
static int nb_count_entries(const char *path)
{
    double started = now_ms();
    sftp_attributes attr = NULL;
    sftp_dir dir = NULL;
    int count = 0;
    double t;
    int rc;

    for (;;) {
        t = call_start();
        dir = sftp_opendir(sftp, path);
        call_end(t, dir == NULL && sftp_is_pending(sftp));
        if (dir != NULL || !sftp_is_pending(sftp)) {
            break;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
    if (dir == NULL) {
        report_error("sftp_opendir");
        return -1;
    }

    for (;;) {
        t = call_start();
        attr = sftp_readdir(sftp, dir);
        call_end(t, attr == NULL && sftp_is_pending(sftp));
        if (attr != NULL) {
            printf("    %s\n", attr->name);
            count++;
            sftp_attributes_free(attr);
            continue;
        }
        if (!sftp_is_pending(sftp)) {
            break;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }
    if (!sftp_dir_eof(dir)) {
        report_error("sftp_readdir");
        count = -1;
    }

    for (;;) {
        t = call_start();
        rc = sftp_closedir(dir);
        call_end(t, rc == SSH_AGAIN);
        if (rc != SSH_AGAIN) {
            break;
        }
        if (wait_socket(started) < 0) {
            return -1;
        }
    }

    return count;
}

static int open_sftp_channel(void)
{
    ssh_channel channel = NULL;
    double started = now_ms();
    int rc;

    channel = ssh_channel_new(session);
    if (channel == NULL) {
        return -1;
    }

    do {
        rc = ssh_channel_open_session(channel);
        if (rc == SSH_AGAIN && wait_socket(started) < 0) {
            rc = SSH_ERROR;
        }
    } while (rc == SSH_AGAIN);
    if (rc != SSH_OK) {
        ssh_channel_free(channel);
        return -1;
    }

    do {
        rc = ssh_channel_request_sftp(channel);
        if (rc == SSH_AGAIN && wait_socket(started) < 0) {
            rc = SSH_ERROR;
        }
    } while (rc == SSH_AGAIN);
    if (rc != SSH_OK) {
        ssh_channel_free(channel);
        return -1;
    }

    /* sftp_new() refuses a non-blocking ssh session */
    sftp = sftp_new_channel(session, channel);
    if (sftp == NULL) {
        ssh_channel_free(channel);
        return -1;
    }

    rc = sftp_set_blocking(sftp, 0);
    if (rc != SSH_OK) {
        return -1;
    }

    return nb_init();
}

static void fill_pattern(uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        data[i] = (uint8_t)((i * 131) ^ (i >> 8));
    }
}

/* Report one check, returns 1 if it failed */
static int check(bool ok, const char *what)
{
    if (!ok) {
        report_error(what);
        return 1;
    }

    printf("  ok  %s\n", what);
    return 0;
}

static int run(const char *base, size_t size)
{
    char dir[1024];
    char file[1024];
    char moved[1024];
    sftp_attributes attr = NULL;
    sftp_file handle = NULL;
    uint8_t *data = NULL;
    uint8_t *readback = NULL;
    char *real = NULL;
    ssize_t n;
    bool ok;
    int failures = 0;
    int rc;

    data = malloc(size + 3);
    readback = malloc(size + 3);
    if (data == NULL || readback == NULL) {
        free(data);
        free(readback);
        return 1;
    }
    fill_pattern(data, size);
    memcpy(data + size, "end", 3);

    real = nb_canonicalize(base);
    if (real == NULL) {
        report_error("sftp_canonicalize_path");
        free(data);
        free(readback);
        return 1;
    }
    /*
     * A truncated path would create, rename and delete the wrong files on
     * the server, so stop instead.
     */
    rc = snprintf(dir, sizeof(dir), "%s/libssh-nb-%ld", real, (long)getpid());
    ssh_string_free_char(real);
    ok = rc > 0 && (size_t)rc < sizeof(dir);
    if (ok) {
        rc = snprintf(file, sizeof(file), "%s/data", dir);
        ok = rc > 0 && (size_t)rc < sizeof(file);
    }
    if (ok) {
        rc = snprintf(moved, sizeof(moved), "%s/data.moved", dir);
        ok = rc > 0 && (size_t)rc < sizeof(moved);
    }
    if (!ok) {
        fprintf(stderr, "The path of the test directory is too long\n");
        free(data);
        free(readback);
        return 1;
    }
    printf("Working in %s\n", dir);

    rc = nb_mkdir(dir);
    failures += check(rc == SSH_OK, "mkdir");
    if (rc != SSH_OK) {
        free(data);
        free(readback);
        return 1;
    }

    rc = nb_mkdir(dir);
    ok = rc == SSH_ERROR && sftp_get_error(sftp) == SSH_FX_FILE_ALREADY_EXISTS;
    failures += check(ok, "mkdir of an existing directory fails with EEXIST");

    /* Upload with sftp_write() */
    handle = nb_open(file, O_WRONLY | O_CREAT | O_TRUNC);
    failures += check(handle != NULL, "open for writing");
    if (handle != NULL) {
        rc = nb_write_all(handle, data, size);
        failures += check(rc == 0, "upload with sftp_write()");
        rc = nb_close(handle);
        failures += check(rc == SSH_OK, "close");
    }

    /* Append: sftp_open() takes a second request for the file size */
    handle = nb_open(file, O_WRONLY | O_APPEND);
    ok = handle != NULL && sftp_tell64(handle) == size;
    failures += check(ok, "open with O_APPEND starts at the end");
    if (handle != NULL) {
        rc = nb_write_all(handle, data + size, 3);
        failures += check(rc == 0, "append");
        rc = nb_close(handle);
        failures += check(rc == SSH_OK, "close");
    }

    attr = nb_stat(file);
    ok = attr != NULL && attr->size == size + 3;
    failures += check(ok, "stat size");
    sftp_attributes_free(attr);

    /* Download with sftp_read() */
    handle = nb_open(file, O_RDONLY);
    failures += check(handle != NULL, "open for reading");
    if (handle != NULL) {
        memset(readback, 0, size + 3);
        n = nb_read_all(handle, readback, size + 3);
        ok = n == (ssize_t)(size + 3) &&
             memcmp(data, readback, size + 3) == 0;
        failures += check(ok, "download with sftp_read(), content matches");
        rc = nb_close(handle);
        failures += check(rc == SSH_OK, "close");
    }

    /* Pipelined transfers with the sftp_aio API */
    handle = nb_open(file, O_RDWR | O_TRUNC);
    failures += check(handle != NULL, "open for aio");
    if (handle != NULL) {
        rc = nb_aio_upload(handle, data, size);
        failures += check(rc == 0, "upload with sftp_aio");
        sftp_seek64(handle, 0);
        memset(readback, 0, size);
        rc = nb_aio_download(handle, readback, size);
        ok = rc == 0 && memcmp(data, readback, size) == 0;
        failures += check(ok, "download with sftp_aio, content matches");
        rc = nb_close(handle);
        failures += check(rc == SSH_OK, "close");
    }

    printf("  Entries of %s:\n", dir);
    rc = nb_count_entries(dir);
    failures += check(rc >= 1, "readdir");

    rc = nb_rename(file, moved);
    failures += check(rc == SSH_OK, "rename");

    attr = nb_stat(file);
    ok = attr == NULL && sftp_get_error(sftp) == SSH_FX_NO_SUCH_FILE;
    failures += check(ok, "stat of the old name fails with no such file");
    sftp_attributes_free(attr);

    rc = nb_unlink(moved);
    failures += check(rc == SSH_OK, "unlink");

    rc = nb_rmdir(dir);
    failures += check(rc == SSH_OK, "rmdir");

    free(data);
    free(readback);

    return failures;
}

static void usage(const char *name)
{
    fprintf(stderr,
            "Usage: %s [-v] [-p port] [-l user] [-s size_kib] host [dir]\n",
            name);
}

int main(int argc, char **argv)
{
    const char *port = NULL;
    const char *user = NULL;
    const char *host = NULL;
    const char *base = ".";
    size_t size = 8 * 1024 * 1024;
    int verbosity = 0;
    int failures;
    int opt;
    int rc;

    while ((opt = getopt(argc, argv, "vp:l:s:")) != -1) {
        switch (opt) {
        case 'v':
            verbosity++;
            break;
        case 'p':
            port = optarg;
            break;
        case 'l':
            user = optarg;
            break;
        case 's':
            size = (size_t)strtoul(optarg, NULL, 10) * 1024;
            break;
        default:
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (optind >= argc || size == 0) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }
    host = argv[optind];
    if (optind + 1 < argc) {
        base = argv[optind + 1];
    }

    ssh_init();

    /* Connecting and authenticating are blocking in this example */
    session = connect_ssh(host, port, user, verbosity);
    if (session == NULL) {
        ssh_finalize();
        return EXIT_FAILURE;
    }

    /* Everything from here on is non-blocking */
    ssh_set_blocking(session, 0);

    rc = open_sftp_channel();
    if (rc != 0) {
        fprintf(stderr, "Could not start sftp: %s\n", ssh_get_error(session));
        if (sftp != NULL) {
            sftp_free(sftp);
        }
        ssh_disconnect(session);
        ssh_free(session);
        ssh_finalize();
        return EXIT_FAILURE;
    }
    limits = sftp_limits(sftp);
    if (limits == NULL) {
        fprintf(stderr, "Could not get the sftp limits\n");
        sftp_free(sftp);
        ssh_disconnect(session);
        ssh_free(session);
        ssh_finalize();
        return EXIT_FAILURE;
    }
    printf("sftp version %d, max read %" PRIu64 ", max write %" PRIu64 "\n",
           sftp_server_version(sftp),
           limits->max_read_length,
           limits->max_write_length);

    failures = run(base, size);

    printf("\n%lu calls, %lu returned SSH_AGAIN, %lu polls\n",
           stats.calls,
           stats.again,
           stats.polls);
    printf("Longest single call: %.1f ms\n", stats.longest_ms);
    printf("%s: %d failure(s)\n", failures == 0 ? "PASS" : "FAIL", failures);

    sftp_limits_free(limits);
    sftp_free(sftp);
    ssh_disconnect(session);
    ssh_free(session);
    ssh_finalize();

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
