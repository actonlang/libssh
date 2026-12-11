/*
 * This file is part of the SSH Library
 *
 * The SSH Library is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at your
 * option) any later version.
 *
 * The SSH Library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with the SSH Library; see the file COPYING.  If not, write to
 * the Free Software Foundation, Inc., 59 Temple Place - Suite 330, Boston,
 * MA 02111-1307, USA.
 */

/*
 * Tests for the non-blocking mode of the sftp client, see
 * sftp_set_blocking().
 *
 * Most tests run on a non-blocking ssh session with a non-blocking sftp
 * session, and call each operation again after SSH_AGAIN (or after NULL with
 * sftp_is_pending() set) until it has finished, waiting for the socket in
 * between, as an application with an event loop would.
 */

#include "config.h"

#define LIBSSH_STATIC

#include "torture.h"
#include <libssh/libssh.h>
#include <libssh/sftp.h>
#include <libssh/sftp_priv.h>
#include "libssh/buffer.h"
#include "libssh/channels.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

/*
 * Give up after one minute. The limit is on time, not on the number of
 * waits: poll() returns at once while data is flowing, so a large transfer
 * legitimately waits many times.
 */
#define TORTURE_NB_POLL_MS 100
#define TORTURE_NB_TIMEOUT_S 60

static int sshd_setup(void **state)
{
    torture_setup_sshd_server(state, false);

    return 0;
}

static int sshd_teardown(void **state)
{
    torture_teardown_sshd_server(state);

    return 0;
}

/*
 * Wait until the socket of the session is readable (or writable, if libssh
 * has data to send), as an event loop would before calling an sftp function
 * again after SSH_AGAIN.
 *
 * started is set on the first wait; the test fails once more than
 * TORTURE_NB_TIMEOUT_S seconds have passed since then.
 */
static void torture_nb_wait(ssh_session session, time_t *started)
{
    struct pollfd pfd;
    time_t now;
    int flags;
    int rc;

    now = time(NULL);
    if (*started == 0) {
        *started = now;
    }
    assert_true(now - *started < TORTURE_NB_TIMEOUT_S);

    ZERO_STRUCT(pfd);
    pfd.fd = ssh_get_fd(session);
    pfd.events = POLLIN;

    flags = ssh_get_poll_flags(session);
    if (flags & SSH_WRITE_PENDING) {
        pfd.events |= POLLOUT;
    }

    rc = poll(&pfd, 1, TORTURE_NB_POLL_MS);
    assert_return_code(rc, errno);
}

/* Blocking ssh and sftp sessions, created as every other sftp test does */
static int session_setup_blocking(void **state)
{
    struct torture_state *s = *state;
    struct passwd *pwd = NULL;
    int rc;

    pwd = getpwnam("bob");
    assert_non_null(pwd);

    rc = setuid(pwd->pw_uid);
    assert_return_code(rc, errno);

    s->ssh.session = torture_ssh_session(s,
                                         TORTURE_SSH_SERVER,
                                         NULL,
                                         TORTURE_SSH_USER_ALICE,
                                         NULL);
    assert_non_null(s->ssh.session);

    s->ssh.tsftp = torture_sftp_session(s->ssh.session);
    assert_non_null(s->ssh.tsftp);

    return 0;
}

/*
 * A non-blocking ssh session with a non-blocking sftp session.
 *
 * sftp_new() refuses a non-blocking ssh session, so the channel is opened by
 * hand and passed to sftp_new_channel(), as the documentation of
 * sftp_set_blocking() describes.
 */
static int session_setup_nonblocking(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = NULL;
    struct passwd *pwd = NULL;
    ssh_session session = NULL;
    ssh_channel channel = NULL;
    char template[] = "/tmp/ssh_torture_XXXXXX";
    char *p = NULL;
    time_t started = 0;
    int rc;

    pwd = getpwnam("bob");
    assert_non_null(pwd);

    rc = setuid(pwd->pw_uid);
    assert_return_code(rc, errno);

    session = torture_ssh_session(s,
                                  TORTURE_SSH_SERVER,
                                  NULL,
                                  TORTURE_SSH_USER_ALICE,
                                  NULL);
    assert_non_null(session);
    s->ssh.session = session;

    ssh_set_blocking(session, 0);

    channel = ssh_channel_new(session);
    assert_non_null(channel);

    do {
        rc = ssh_channel_open_session(channel);
        if (rc == SSH_AGAIN) {
            torture_nb_wait(session, &started);
        }
    } while (rc == SSH_AGAIN);
    assert_int_equal(rc, SSH_OK);

    do {
        rc = ssh_channel_request_sftp(channel);
        if (rc == SSH_AGAIN) {
            torture_nb_wait(session, &started);
        }
    } while (rc == SSH_AGAIN);
    assert_int_equal(rc, SSH_OK);

    t = calloc(1, sizeof(struct torture_sftp));
    assert_non_null(t);
    t->ssh = session;

    t->sftp = sftp_new_channel(session, channel);
    assert_non_null(t->sftp);

    rc = sftp_set_blocking(t->sftp, 0);
    assert_int_equal(rc, SSH_OK);

    do {
        rc = sftp_init(t->sftp);
        if (rc == SSH_AGAIN) {
            torture_nb_wait(session, &started);
        }
    } while (rc == SSH_AGAIN);
    assert_int_equal(rc, 0);

    p = mkdtemp(template);
    assert_non_null(p);
    /* useful if TESTUSER is not the local user */
    chmod(template, 0777);
    t->testdir = strdup(p);
    assert_non_null(t->testdir);

    s->ssh.tsftp = t;

    return 0;
}

static int session_teardown(void **state)
{
    struct torture_state *s = *state;

    torture_rmdirs(s->ssh.tsftp->testdir);
    torture_sftp_close(s->ssh.tsftp);
    ssh_disconnect(s->ssh.session);
    ssh_free(s->ssh.session);

    return 0;
}

/*
 * Wrappers that call one sftp function until it has finished.
 */

static sftp_file
torture_nb_open(struct torture_sftp *t, const char *path, int flags, int mode)
{
    sftp_file file = NULL;
    time_t started = 0;

    for (;;) {
        file = sftp_open(t->sftp, path, flags, mode);
        if (file != NULL || sftp_is_pending(t->sftp) == 0) {
            return file;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

static int torture_nb_close(struct torture_sftp *t, sftp_file file)
{
    time_t started = 0;
    int rc;

    for (;;) {
        rc = sftp_close(file);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

/* Write all of buf, in as many sftp_write() calls as needed */
static void torture_nb_write_all(struct torture_sftp *t,
                                 sftp_file file,
                                 const void *buf,
                                 size_t len)
{
    const uint8_t *data = buf;
    size_t done = 0;
    ssize_t nwritten;
    time_t started = 0;

    while (done < len) {
        nwritten = sftp_write(file, data + done, len - done);
        if (nwritten == SSH_AGAIN) {
            torture_nb_wait(t->ssh, &started);
            continue;
        }
        assert_true(nwritten > 0);
        done += (size_t)nwritten;
    }
}

/*
 * Read until EOF, returns the number of bytes read.
 *
 * buf must be larger than the file. A read of 0 bytes at the end of the file
 * can be answered with empty data instead of EOF (the sftp-server of the test
 * sshd does that), and then the EOF flag of the file is never set.
 */
static size_t torture_nb_read_all(struct torture_sftp *t,
                                  sftp_file file,
                                  void *buf,
                                  size_t len)
{
    uint8_t *data = buf;
    size_t done = 0;
    ssize_t nread;
    time_t started = 0;

    for (;;) {
        assert_true(done < len);
        nread = sftp_read(file, data + done, len - done);
        if (nread == SSH_AGAIN) {
            torture_nb_wait(t->ssh, &started);
            continue;
        }
        assert_true(nread >= 0);
        if (nread == 0) {
            return done;
        }
        done += (size_t)nread;
        assert_true(done <= len);
    }
}

static sftp_attributes torture_nb_stat(struct torture_sftp *t, const char *path)
{
    sftp_attributes attr = NULL;
    time_t started = 0;

    for (;;) {
        attr = sftp_stat(t->sftp, path);
        if (attr != NULL || sftp_is_pending(t->sftp) == 0) {
            return attr;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

static sftp_attributes torture_nb_lstat(struct torture_sftp *t,
                                        const char *path)
{
    sftp_attributes attr = NULL;
    time_t started = 0;

    for (;;) {
        attr = sftp_lstat(t->sftp, path);
        if (attr != NULL || sftp_is_pending(t->sftp) == 0) {
            return attr;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

static int torture_nb_mkdir(struct torture_sftp *t, const char *path, int mode)
{
    time_t started = 0;
    int rc;

    for (;;) {
        rc = sftp_mkdir(t->sftp, path, mode);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

static int torture_nb_rmdir(struct torture_sftp *t, const char *path)
{
    time_t started = 0;
    int rc;

    for (;;) {
        rc = sftp_rmdir(t->sftp, path);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

static int torture_nb_unlink(struct torture_sftp *t, const char *path)
{
    time_t started = 0;
    int rc;

    for (;;) {
        rc = sftp_unlink(t->sftp, path);
        if (rc != SSH_AGAIN) {
            return rc;
        }
        torture_nb_wait(t->ssh, &started);
    }
}

/* Create path with the given content */
static void torture_nb_create_file(struct torture_sftp *t,
                                   const char *path,
                                   const char *content)
{
    sftp_file file = NULL;
    int rc;

    file = torture_nb_open(t, path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert_non_null(file);

    torture_nb_write_all(t, file, content, strlen(content));

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);
}

/*
 * Tests
 */

/* Without sftp_set_blocking(), nothing changes */
static void torture_sftp_nonblocking_default(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    sftp_attributes attr = NULL;
    int rc;

    assert_null(t->sftp->nonblocking);
    assert_int_equal(sftp_is_blocking(t->sftp), 1);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    /* Asking for the default mode does not switch to the new code paths */
    rc = sftp_set_blocking(t->sftp, 1);
    assert_int_equal(rc, SSH_OK);
    assert_null(t->sftp->nonblocking);

    attr = sftp_stat(t->sftp, t->testdir);
    assert_non_null(attr);
    sftp_attributes_free(attr);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    /* Invalid arguments */
    rc = sftp_set_blocking(NULL, 0);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(sftp_is_blocking(NULL), 1);
    assert_int_equal(sftp_is_pending(NULL), 0);
}

/* The setup above: sftp_new() still refuses a non-blocking ssh session */
static void torture_sftp_nonblocking_init(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    sftp_session sftp = NULL;

    assert_non_null(t->sftp->nonblocking);
    assert_int_equal(sftp_is_blocking(t->sftp), 0);
    assert_int_equal(sftp_is_pending(t->sftp), 0);
    assert_int_equal(sftp_server_version(t->sftp), LIBSFTP_VERSION);
    assert_non_null(t->sftp->limits);
    assert_true(t->sftp->limits->max_read_length > 0);
    assert_true(t->sftp->limits->max_write_length > 0);

    sftp = sftp_new(t->ssh);
    assert_null(sftp);
}

/* Write a file, read it back, look at its size, remove it */
static void torture_sftp_nonblocking_file(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    sftp_attributes attr = NULL;
    sftp_file file = NULL;
    uint8_t *data = NULL;
    uint8_t *readback = NULL;
    size_t len;
    size_t nread;
    ssize_t n;
    size_t i;
    int rc;

    /* Several times the maximum write length, so that it takes many writes */
    len = (size_t)t->sftp->limits->max_write_length * 3 + 1234;
    data = malloc(len);
    assert_non_null(data);
    /* One spare byte: the last read asks for more than is left and gets EOF */
    readback = malloc(len + 1);
    assert_non_null(readback);
    for (i = 0; i < len; i++) {
        data[i] = (uint8_t)(i * 7);
    }

    snprintf(path, sizeof(path), "%s/file", t->testdir);

    file = torture_nb_open(t, path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert_non_null(file);
    torture_nb_write_all(t, file, data, len);
    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    file = torture_nb_open(t, path, O_RDONLY, 0);
    assert_non_null(file);
    nread = torture_nb_read_all(t, file, readback, len + 1);
    assert_int_equal(nread, len);
    assert_memory_equal(data, readback, len);

    /* At EOF, sftp_read() returns 0 again without a request */
    assert_true(file->eof);
    n = sftp_read(file, readback, len);
    assert_int_equal(n, 0);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    attr = torture_nb_stat(t, path);
    assert_non_null(attr);
    assert_int_equal(attr->size, len);
    sftp_attributes_free(attr);

    rc = torture_nb_unlink(t, path);
    assert_int_equal(rc, SSH_OK);

    /* Negative: the reply is an error status */
    attr = torture_nb_stat(t, path);
    assert_null(attr);
    assert_int_equal(sftp_get_error(t->sftp), SSH_FX_NO_SUCH_FILE);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    file = torture_nb_open(t, path, O_RDONLY, 0);
    assert_null(file);
    assert_int_equal(sftp_get_error(t->sftp), SSH_FX_NO_SUCH_FILE);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    free(data);
    free(readback);
}

/* sftp_fstat() and sftp_file_set_nonblocking() reads */
static void torture_sftp_nonblocking_fstat(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    const char *content = "0123456789";
    char path[1024] = {0};
    char buf[64] = {0};
    sftp_attributes attr = NULL;
    sftp_file file = NULL;
    size_t nread;
    time_t started = 0;
    int rc;

    snprintf(path, sizeof(path), "%s/fstat", t->testdir);
    torture_nb_create_file(t, path, content);

    file = torture_nb_open(t, path, O_RDONLY, 0);
    assert_non_null(file);

    for (;;) {
        attr = sftp_fstat(file);
        if (attr != NULL || sftp_is_pending(t->sftp) == 0) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_non_null(attr);
    assert_int_equal(attr->size, strlen(content));
    sftp_attributes_free(attr);

    /*
     * The legacy per-file flag: in non-blocking mode a read that has to wait
     * returns SSH_AGAIN, and never 0 before EOF.
     */
    sftp_file_set_nonblocking(file);
    nread = torture_nb_read_all(t, file, buf, sizeof(buf));
    assert_int_equal(nread, strlen(content));
    assert_memory_equal(buf, content, nread);

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);
}

/* O_APPEND takes a second request (stat) after the open */
static void torture_sftp_nonblocking_append(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    char buf[64] = {0};
    sftp_file file = NULL;
    size_t nread;
    int rc;

    snprintf(path, sizeof(path), "%s/append", t->testdir);
    torture_nb_create_file(t, path, "abc");

    file = torture_nb_open(t, path, O_WRONLY | O_APPEND, 0);
    assert_non_null(file);
    assert_int_equal(sftp_is_pending(t->sftp), 0);
    assert_int_equal(sftp_tell64(file), 3);

    torture_nb_write_all(t, file, "def", 3);
    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    file = torture_nb_open(t, path, O_RDONLY, 0);
    assert_non_null(file);
    nread = torture_nb_read_all(t, file, buf, sizeof(buf));
    assert_int_equal(nread, 6);
    assert_memory_equal(buf, "abcdef", 6);
    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    /* Negative: the open fails, so no stat follows */
    snprintf(path, sizeof(path), "%s/missing/append", t->testdir);
    file = torture_nb_open(t, path, O_WRONLY | O_APPEND, 0);
    assert_null(file);
    assert_int_equal(sftp_is_pending(t->sftp), 0);
}

/* A failed mkdir takes a second request (lstat) to detect EEXIST */
static void torture_sftp_nonblocking_mkdir(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    sftp_attributes attr = NULL;
    int rc;

    snprintf(path, sizeof(path), "%s/dir", t->testdir);

    rc = torture_nb_mkdir(t, path, 0755);
    assert_int_equal(rc, SSH_OK);

    attr = torture_nb_lstat(t, path);
    assert_non_null(attr);
    assert_int_equal(attr->type, SSH_FILEXFER_TYPE_DIRECTORY);
    sftp_attributes_free(attr);

    /* Negative: the directory exists */
    rc = torture_nb_mkdir(t, path, 0755);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(sftp_get_error(t->sftp), SSH_FX_FILE_ALREADY_EXISTS);
    assert_int_equal(sftp_is_pending(t->sftp), 0);

    rc = torture_nb_rmdir(t, path);
    assert_int_equal(rc, SSH_OK);

    /* Negative: the parent does not exist */
    snprintf(path, sizeof(path), "%s/missing/dir", t->testdir);
    rc = torture_nb_mkdir(t, path, 0755);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_not_equal(sftp_get_error(t->sftp), SSH_FX_FILE_ALREADY_EXISTS);
    assert_int_equal(sftp_is_pending(t->sftp), 0);
}

/* opendir(), readdir() until EOF, closedir() */
static void torture_sftp_nonblocking_dir(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    sftp_attributes attr = NULL;
    sftp_dir dir = NULL;
    bool found_a = false;
    bool found_b = false;
    time_t started = 0;
    int rc;

    snprintf(path, sizeof(path), "%s/a", t->testdir);
    torture_nb_create_file(t, path, "a");
    snprintf(path, sizeof(path), "%s/b", t->testdir);
    torture_nb_create_file(t, path, "b");

    for (;;) {
        dir = sftp_opendir(t->sftp, t->testdir);
        if (dir != NULL || sftp_is_pending(t->sftp) == 0) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_non_null(dir);

    for (;;) {
        attr = sftp_readdir(t->sftp, dir);
        if (attr == NULL) {
            if (sftp_is_pending(t->sftp)) {
                torture_nb_wait(t->ssh, &started);
                continue;
            }
            break;
        }
        if (strcmp(attr->name, "a") == 0) {
            found_a = true;
        } else if (strcmp(attr->name, "b") == 0) {
            found_b = true;
        }
        sftp_attributes_free(attr);
    }
    assert_true(sftp_dir_eof(dir));
    assert_true(found_a);
    assert_true(found_b);

    for (;;) {
        rc = sftp_closedir(dir);
        if (rc != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(rc, SSH_OK);

    /* Negative: no such directory */
    snprintf(path, sizeof(path), "%s/missing", t->testdir);
    for (;;) {
        dir = sftp_opendir(t->sftp, path);
        if (dir != NULL || sftp_is_pending(t->sftp) == 0) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_null(dir);
    assert_int_equal(sftp_get_error(t->sftp), SSH_FX_NO_SUCH_FILE);
}

/* The other single-request operations */
static void torture_sftp_nonblocking_metadata(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    char link[1024] = {0};
    char moved[1024] = {0};
    char hard[1024] = {0};
    struct sftp_attributes_struct set_attr;
    sftp_attributes attr = NULL;
    sftp_statvfs_t vfs = NULL;
    sftp_file file = NULL;
    char *str = NULL;
    time_t started = 0;
    int rc;

    snprintf(path, sizeof(path), "%s/meta", t->testdir);
    snprintf(link, sizeof(link), "%s/meta_link", t->testdir);
    snprintf(moved, sizeof(moved), "%s/meta_moved", t->testdir);
    snprintf(hard, sizeof(hard), "%s/meta_hard", t->testdir);
    torture_nb_create_file(t, path, "meta");

    /* sftp_chmod() goes through sftp_setstat() */
    for (;;) {
        rc = sftp_chmod(t->sftp, path, 0600);
        if (rc != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(rc, SSH_OK);

    attr = torture_nb_stat(t, path);
    assert_non_null(attr);
    assert_int_equal(attr->permissions & 0777, 0600);
    sftp_attributes_free(attr);

    ZERO_STRUCT(set_attr);
    set_attr.flags = SSH_FILEXFER_ATTR_PERMISSIONS;
    set_attr.permissions = 0640;
    for (;;) {
        rc = sftp_setstat(t->sftp, path, &set_attr);
        if (rc != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(rc, SSH_OK);

    /* sftp_symlink() and sftp_readlink() */
    for (;;) {
        rc = sftp_symlink(t->sftp, path, link);
        if (rc != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(rc, SSH_OK);

    for (;;) {
        str = sftp_readlink(t->sftp, link);
        if (str != NULL || sftp_is_pending(t->sftp) == 0) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_non_null(str);
    assert_string_equal(str, path);
    SSH_STRING_FREE_CHAR(str);

    attr = torture_nb_lstat(t, link);
    assert_non_null(attr);
    assert_int_equal(attr->type, SSH_FILEXFER_TYPE_SYMLINK);
    sftp_attributes_free(attr);

    /* sftp_rename() */
    for (;;) {
        rc = sftp_rename(t->sftp, path, moved);
        if (rc != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(rc, SSH_OK);

    attr = torture_nb_stat(t, moved);
    assert_non_null(attr);
    sftp_attributes_free(attr);

    /* sftp_canonicalize_path() */
    for (;;) {
        str = sftp_canonicalize_path(t->sftp, t->testdir);
        if (str != NULL || sftp_is_pending(t->sftp) == 0) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_non_null(str);
    SSH_STRING_FREE_CHAR(str);

    /* The extensions, if the server has them */
    rc = sftp_extension_supported(t->sftp, "hardlink@openssh.com", "1");
    if (rc == 1) {
        for (;;) {
            rc = sftp_hardlink(t->sftp, moved, hard);
            if (rc != SSH_AGAIN) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_int_equal(rc, SSH_OK);
    }

    rc = sftp_extension_supported(t->sftp, "statvfs@openssh.com", "2");
    if (rc == 1) {
        for (;;) {
            vfs = sftp_statvfs(t->sftp, t->testdir);
            if (vfs != NULL || sftp_is_pending(t->sftp) == 0) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_non_null(vfs);
        sftp_statvfs_free(vfs);
    }

    rc = sftp_extension_supported(t->sftp, "expand-path@openssh.com", "1");
    if (rc == 1) {
        for (;;) {
            str = sftp_expand_path(t->sftp, "~/.");
            if (str != NULL || sftp_is_pending(t->sftp) == 0) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_non_null(str);
        SSH_STRING_FREE_CHAR(str);
    }

    rc = sftp_extension_supported(t->sftp, "home-directory", "1");
    if (rc == 1) {
        for (;;) {
            str = sftp_home_directory(t->sftp, NULL);
            if (str != NULL || sftp_is_pending(t->sftp) == 0) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_non_null(str);
        SSH_STRING_FREE_CHAR(str);
    }

    file = torture_nb_open(t, moved, O_RDWR, 0);
    assert_non_null(file);

    rc = sftp_extension_supported(t->sftp, "fsync@openssh.com", "1");
    if (rc == 1) {
        for (;;) {
            rc = sftp_fsync(file);
            if (rc != SSH_AGAIN) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_int_equal(rc, SSH_OK);
    }

    rc = sftp_extension_supported(t->sftp, "fstatvfs@openssh.com", "2");
    if (rc == 1) {
        for (;;) {
            vfs = sftp_fstatvfs(file);
            if (vfs != NULL || sftp_is_pending(t->sftp) == 0) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_non_null(vfs);
        sftp_statvfs_free(vfs);
    }

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    rc = torture_nb_unlink(t, link);
    assert_int_equal(rc, SSH_OK);
}

/*
 * Only one operation can be in progress: another one fails at once with
 * SSH_REQUEST_DENIED, and the first one is not disturbed.
 */
static void torture_sftp_nonblocking_pending(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    ssh_channel channel = t->sftp->channel;
    char path[1024] = {0};
    sftp_attributes attr = NULL;
    uint32_t window;
    int rc;

    snprintf(path, sizeof(path), "%s/dir", t->testdir);

    /*
     * Pretend that the channel window of the server is full, so that the stat
     * request stays queued and cannot finish before the mkdir below.
     */
    window = channel->remote_window;
    channel->remote_window = 0;

    attr = sftp_stat(t->sftp, t->testdir);
    assert_null(attr);
    assert_int_equal(sftp_is_pending(t->sftp), 1);
    assert_true(ssh_buffer_get_len(t->sftp->nonblocking->out_buffer) > 0);

    /* Negative: another operation */
    rc = sftp_mkdir(t->sftp, path, 0755);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(ssh_get_error_code(t->ssh), SSH_REQUEST_DENIED);
    assert_int_equal(sftp_is_pending(t->sftp), 1);

    /* Calling the pending operation again does not send it again */
    attr = sftp_stat(t->sftp, t->testdir);
    assert_null(attr);
    assert_int_equal(sftp_is_pending(t->sftp), 1);

    /* Add back the window, plus anything the server may have added */
    channel->remote_window += window;

    attr = torture_nb_stat(t, t->testdir);
    assert_non_null(attr);
    assert_int_equal(attr->type, SSH_FILEXFER_TYPE_DIRECTORY);
    sftp_attributes_free(attr);
    assert_int_equal(sftp_is_pending(t->sftp), 0);
    assert_int_equal(ssh_buffer_get_len(t->sftp->nonblocking->out_buffer), 0);

    /* Now the other operation works */
    rc = torture_nb_mkdir(t, path, 0755);
    assert_int_equal(rc, SSH_OK);
}

/*
 * A request larger than the channel window is sent in parts, the rest is kept
 * in out_buffer instead of being dropped.
 */
static void torture_sftp_nonblocking_window(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    ssh_channel channel = t->sftp->channel;
    char path[1024] = {0};
    uint8_t data[1000];
    uint8_t readback[sizeof(data) + 1];
    sftp_file file = NULL;
    uint32_t window;
    uint32_t expected;
    ssize_t nwritten;
    size_t nread;
    time_t started = 0;
    int rc;

    memset(data, 'x', sizeof(data));
    snprintf(path, sizeof(path), "%s/window", t->testdir);

    file = torture_nb_open(t, path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    assert_non_null(file);

    window = channel->remote_window;
    assert_true(window > 10);
    channel->remote_window = 10;

    nwritten = sftp_write(file, data, sizeof(data));
    assert_int_equal(nwritten, SSH_AGAIN);
    assert_int_equal(sftp_is_pending(t->sftp), 1);

    /* length, type, id, handle, offset, data length, data */
    expected = 4 + 1 + 4 + 4 + (uint32_t)ssh_string_len(file->handle) + 8 + 4 +
               (uint32_t)sizeof(data);
    assert_int_equal(ssh_buffer_get_len(t->sftp->nonblocking->out_buffer),
                     expected - 10);

    channel->remote_window += window - 10;

    for (;;) {
        nwritten = sftp_write(file, data, sizeof(data));
        if (nwritten != SSH_AGAIN) {
            break;
        }
        torture_nb_wait(t->ssh, &started);
    }
    assert_int_equal(nwritten, sizeof(data));
    assert_int_equal(ssh_buffer_get_len(t->sftp->nonblocking->out_buffer), 0);

    rc = sftp_seek64(file, 0);
    assert_int_equal(rc, 0);
    nread = torture_nb_read_all(t, file, readback, sizeof(readback));
    assert_int_equal(nread, sizeof(data));
    assert_memory_equal(data, readback, sizeof(data));

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);
}

/* Append raw bytes to what the channel has received */
static void torture_nb_feed(sftp_session sftp, const void *data, uint32_t len)
{
    int rc;

    rc = ssh_buffer_add_data(sftp->channel->stdout_buffer, data, len);
    assert_int_equal(rc, 0);
}

/* A reply that arrives in parts is kept until it is complete */
static void torture_sftp_nonblocking_partial_reply(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    sftp_session sftp = t->sftp;
    sftp_message msg = NULL;
    ssh_buffer packet = NULL;
    const uint8_t *data = NULL;
    uint32_t len;
    uint32_t id;
    int rc;

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);

    /* SSH_FXP_STATUS: id, status, error message, language tag */
    packet = ssh_buffer_new();
    assert_non_null(packet);
    rc = ssh_buffer_pack(packet,
                         "dbdddd",
                         1 + 4 + 4 + 4 + 4,
                         SSH_FXP_STATUS,
                         id,
                         SSH_FX_OK,
                         0,
                         0);
    assert_int_equal(rc, SSH_OK);
    data = ssh_buffer_get(packet);
    len = ssh_buffer_get_len(packet);

    /* Not even the length */
    torture_nb_feed(sftp, data, 3);
    rc = sftp_recv_response_msg(sftp, id, false, &msg);
    assert_int_equal(rc, SSH_AGAIN);
    assert_int_equal(ssh_buffer_get_len(sftp->nonblocking->in_buffer), 3);

    /* The length and part of the payload */
    torture_nb_feed(sftp, data + 3, 7);
    rc = sftp_recv_response_msg(sftp, id, false, &msg);
    assert_int_equal(rc, SSH_AGAIN);
    assert_int_equal(ssh_buffer_get_len(sftp->nonblocking->in_buffer), 10);

    /* The rest */
    torture_nb_feed(sftp, data + 10, len - 10);
    rc = sftp_recv_response_msg(sftp, id, false, &msg);
    assert_int_equal(rc, SSH_OK);
    assert_non_null(msg);
    assert_int_equal(msg->packet_type, SSH_FXP_STATUS);
    assert_int_equal(msg->id, id);
    assert_int_equal(ssh_buffer_get_len(sftp->nonblocking->in_buffer), 0);

    sftp_message_free(msg);
    SSH_BUFFER_FREE(packet);
}

/* Negative: a reply with an invalid length is an error, not a wait */
static void torture_sftp_nonblocking_invalid_reply(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    sftp_session sftp = t->sftp;
    sftp_message msg = NULL;
    uint8_t zero[4] = {0, 0, 0, 0};
    uint32_t id;
    int rc;

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);

    torture_nb_feed(sftp, zero, sizeof(zero));
    rc = sftp_recv_response_msg(sftp, id, false, &msg);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(ssh_get_error_code(t->ssh), SSH_FATAL);
}

/* Negative: a reply larger than the maximum packet size */
static void torture_sftp_nonblocking_huge_reply(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    sftp_session sftp = t->sftp;
    sftp_message msg = NULL;
    uint8_t huge[4] = {0x10, 0x00, 0x00, 0x01};
    uint32_t id;
    int rc;

    rc = sftp_get_new_id(sftp, &id);
    assert_int_equal(rc, SSH_OK);

    torture_nb_feed(sftp, huge, sizeof(huge));
    rc = sftp_recv_response_msg(sftp, id, false, &msg);
    assert_int_equal(rc, SSH_ERROR);
}

/*
 * The sftp aio API on a non-blocking sftp session: many requests in flight,
 * more than the channel window can take at once.
 */
static void torture_sftp_nonblocking_aio(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    ssh_channel channel = t->sftp->channel;
    char path[1024] = {0};
    sftp_aio aio[64] = {NULL};
    sftp_file file = NULL;
    uint8_t *data = NULL;
    uint8_t *readback = NULL;
    uint32_t window;
    size_t chunk;
    size_t total;
    size_t i;
    ssize_t n;
    time_t started = 0;
    int rc;

    chunk = (size_t)MIN(t->sftp->limits->max_write_length, 65536);
    chunk = MIN(chunk, (size_t)t->sftp->limits->max_read_length);
    total = chunk * 64;

    data = malloc(total);
    assert_non_null(data);
    readback = malloc(total);
    assert_non_null(readback);
    for (i = 0; i < total; i++) {
        data[i] = (uint8_t)(i % 251);
    }

    snprintf(path, sizeof(path), "%s/aio", t->testdir);
    file = torture_nb_open(t, path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    assert_non_null(file);

    window = channel->remote_window;
    for (i = 0; i < 64; i++) {
        n = sftp_aio_begin_write(file, data + i * chunk, chunk, &aio[i]);
        assert_int_equal(n, chunk);
    }
    if (total > window) {
        /* Nothing was dropped: what did not fit is queued */
        assert_true(ssh_buffer_get_len(t->sftp->nonblocking->out_buffer) > 0);
    }

    for (i = 0; i < 64; i++) {
        for (;;) {
            n = sftp_aio_wait_write(&aio[i]);
            if (n != SSH_AGAIN) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_int_equal(n, chunk);
    }

    rc = sftp_seek64(file, 0);
    assert_int_equal(rc, 0);

    for (i = 0; i < 64; i++) {
        n = sftp_aio_begin_read(file, chunk, &aio[i]);
        assert_int_equal(n, chunk);
    }

    for (i = 0; i < 64; i++) {
        for (;;) {
            n = sftp_aio_wait_read(&aio[i], readback + i * chunk, chunk);
            if (n != SSH_AGAIN) {
                break;
            }
            torture_nb_wait(t->ssh, &started);
        }
        assert_int_equal(n, chunk);
    }
    assert_memory_equal(data, readback, total);

    rc = torture_nb_close(t, file);
    assert_int_equal(rc, SSH_OK);

    free(data);
    free(readback);
}

/* Back to blocking mode: the functions wait again */
static void torture_sftp_nonblocking_switch_back(void **state)
{
    struct torture_state *s = *state;
    struct torture_sftp *t = s->ssh.tsftp;
    char path[1024] = {0};
    char buf[16] = {0};
    sftp_attributes attr = NULL;
    sftp_file file = NULL;
    ssize_t n;
    int rc;

    ssh_set_blocking(t->ssh, 1);
    rc = sftp_set_blocking(t->sftp, 1);
    assert_int_equal(rc, SSH_OK);
    assert_int_equal(sftp_is_blocking(t->sftp), 1);
    /* Still on the new code paths */
    assert_non_null(t->sftp->nonblocking);

    snprintf(path, sizeof(path), "%s/dir", t->testdir);
    rc = sftp_mkdir(t->sftp, path, 0755);
    assert_int_equal(rc, SSH_OK);
    rc = sftp_mkdir(t->sftp, path, 0755);
    assert_int_equal(rc, SSH_ERROR);
    assert_int_equal(sftp_get_error(t->sftp), SSH_FX_FILE_ALREADY_EXISTS);

    attr = sftp_stat(t->sftp, path);
    assert_non_null(attr);
    sftp_attributes_free(attr);

    snprintf(path, sizeof(path), "%s/file", t->testdir);
    file = sftp_open(t->sftp, path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    assert_non_null(file);
    n = sftp_write(file, "hello", 5);
    assert_int_equal(n, 5);
    rc = sftp_seek64(file, 0);
    assert_int_equal(rc, 0);
    n = sftp_read(file, buf, sizeof(buf));
    assert_int_equal(n, 5);
    assert_memory_equal(buf, "hello", 5);
    rc = sftp_close(file);
    assert_int_equal(rc, SSH_OK);

    assert_int_equal(sftp_is_pending(t->sftp), 0);
}

int torture_run_tests(void)
{
    int rc;
    struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_default,
                                        session_setup_blocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_init,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_file,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_fstat,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_append,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_mkdir,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_dir,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_metadata,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_pending,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_window,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_partial_reply,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_invalid_reply,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_huge_reply,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_aio,
                                        session_setup_nonblocking,
                                        session_teardown),
        cmocka_unit_test_setup_teardown(torture_sftp_nonblocking_switch_back,
                                        session_setup_nonblocking,
                                        session_teardown),
    };

    ssh_init();

    torture_filter_tests(tests);
    rc = cmocka_run_group_tests(tests, sshd_setup, sshd_teardown);
    ssh_finalize();

    return rc;
}
