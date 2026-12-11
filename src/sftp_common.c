/*
 * sftp_common.c - Secure FTP functions which are private and are used
 *                 internally by other sftp api functions spread across
 *                 various source files.
 *
 * This file is part of the SSH Library
 *
 * Copyright (c) 2005-2008 by Aris Adamantiadis
 * Copyright (c) 2008-2018 by Andreas Schneider <asn@cryptomilk.org>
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

#include "config.h"

#include <ctype.h>

#include "libssh/sftp.h"
#include "libssh/sftp_priv.h"
#include "libssh/buffer.h"
#include "libssh/channels.h"
#include "libssh/session.h"
#include "libssh/bytearray.h"

#ifdef WITH_SFTP

/* Buffer size maximum is 256M */
#define SFTP_PACKET_SIZE_MAX 0x10000000

static int sftp_nonblocking_packet_write(sftp_session sftp, ssh_buffer packet);

sftp_packet sftp_packet_read(sftp_session sftp)
{
    uint8_t tmpbuf[4];
    uint8_t *buffer = NULL;
    sftp_packet packet = sftp->read_packet;
    uint32_t size;
    int nread;
    bool is_eof;
    int rc;

    packet->sftp = sftp;

    /*
     * If the packet has a payload, then just reinit the buffer, otherwise
     * allocate a new one.
     */
    if (packet->payload != NULL) {
        rc = ssh_buffer_reinit(packet->payload);
        if (rc != 0) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return NULL;
        }
    } else {
        packet->payload = ssh_buffer_new();
        if (packet->payload == NULL) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return NULL;
        }
    }

    nread = 0;
    do {
        int s;

        /* read from channel until 4 bytes have been read or an error occurs */
        s = ssh_channel_read(sftp->channel, tmpbuf + nread, 4 - nread, 0);
        if (s < 0) {
            goto error;
        } else if (s == 0) {
            is_eof = ssh_channel_is_eof(sftp->channel);
            if (is_eof) {
                ssh_set_error(sftp->session,
                              SSH_FATAL,
                              "Received EOF while reading sftp packet size");
                sftp_set_error(sftp, SSH_FX_EOF);
                goto error;
            } else {
                ssh_set_error(sftp->session,
                              SSH_FATAL,
                              "Timeout while reading sftp packet size");
                sftp_set_error(sftp, SSH_FX_FAILURE);
                goto error;
            }
        } else {
            nread += s;
        }
    } while (nread < 4);

    size = PULL_BE_U32(tmpbuf, 0);
    if (size == 0 || size > SFTP_PACKET_SIZE_MAX) {
        ssh_set_error(sftp->session, SSH_FATAL, "Invalid sftp packet size!");
        sftp_set_error(sftp, SSH_FX_FAILURE);
        goto error;
    }

    do {
        nread = ssh_channel_read(sftp->channel, tmpbuf, 1, 0);
        if (nread < 0) {
            goto error;
        } else if (nread == 0) {
            is_eof = ssh_channel_is_eof(sftp->channel);
            if (is_eof) {
                ssh_set_error(sftp->session,
                              SSH_FATAL,
                              "Received EOF while reading sftp packet type");
                sftp_set_error(sftp, SSH_FX_EOF);
                goto error;
            } else {
                ssh_set_error(sftp->session,
                              SSH_FATAL,
                              "Timeout while reading sftp packet type");
                sftp_set_error(sftp, SSH_FX_FAILURE);
                goto error;
            }
        }
    } while (nread < 1);

    packet->type = tmpbuf[0];

    /* Remove the packet type size */
    size -= sizeof(uint8_t);

    /* Allocate the receive buffer from payload */
    buffer = ssh_buffer_allocate(packet->payload, size);
    if (buffer == NULL) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        goto error;
    }
    while (size > 0 && size < SFTP_PACKET_SIZE_MAX) {
        nread = ssh_channel_read(sftp->channel, buffer, size, 0);
        if (nread < 0) {
            /* TODO: check if there are cases where an error needs to be set here */
            goto error;
        }

        if (nread > 0) {
            buffer += nread;
            size -= nread;
        } else { /* nread == 0 */
            /* Retry the reading unless the remote was closed */
            is_eof = ssh_channel_is_eof(sftp->channel);
            if (is_eof) {
                ssh_set_error(sftp->session,
                              SSH_REQUEST_DENIED,
                              "Received EOF while reading sftp packet");
                sftp_set_error(sftp, SSH_FX_EOF);
                goto error;
            } else {
                ssh_set_error(sftp->session,
                              SSH_FATAL,
                              "Timeout while reading sftp packet");
                sftp_set_error(sftp, SSH_FX_FAILURE);
                goto error;
            }
        }
    }

    return packet;
error:
    ssh_buffer_reinit(packet->payload);
    return NULL;
}

int sftp_packet_write(sftp_session sftp, uint8_t type, ssh_buffer payload)
{
    uint8_t header[5] = {0};
    uint32_t payload_size;
    int size;
    int rc;

    /* Add size of type */
    payload_size = ssh_buffer_get_len(payload) + sizeof(uint8_t);
    PUSH_BE_U32(header, 0, payload_size);
    PUSH_BE_U8(header, 4, type);

    rc = ssh_buffer_prepend_data(payload, header, sizeof(header));
    if (rc < 0) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return -1;
    }

    if (sftp->nonblocking != NULL) {
        return sftp_nonblocking_packet_write(sftp, payload);
    }

    size = ssh_channel_write(sftp->channel,
                             ssh_buffer_get(payload),
                             ssh_buffer_get_len(payload));
    if (size < 0) {
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return -1;
    }

    if ((uint32_t)size != ssh_buffer_get_len(payload)) {
        SSH_LOG(SSH_LOG_PACKET,
                "Had to write %" PRIu32 " bytes, wrote only %d",
                ssh_buffer_get_len(payload),
                size);
    }

    return size;
}

void sftp_packet_free(sftp_packet packet)
{
    if (packet == NULL) {
        return;
    }

    SSH_BUFFER_FREE(packet->payload);
    free(packet);
}

int buffer_add_attributes(ssh_buffer buffer, sftp_attributes attr)
{
    uint32_t flags = (attr ? attr->flags : 0);
    int rc;

    flags &= (SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_UIDGID |
              SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_ACMODTIME);

    rc = ssh_buffer_pack(buffer, "d", flags);
    if (rc != SSH_OK) {
        return -1;
    }

    if (attr != NULL) {
        if (flags & SSH_FILEXFER_ATTR_SIZE) {
            rc = ssh_buffer_pack(buffer, "q", attr->size);
            if (rc != SSH_OK) {
                return -1;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_UIDGID) {
            rc = ssh_buffer_pack(buffer, "dd", attr->uid, attr->gid);
            if (rc != SSH_OK) {
                return -1;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
            rc = ssh_buffer_pack(buffer, "d", attr->permissions);
            if (rc != SSH_OK) {
                return -1;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_ACMODTIME) {
            rc = ssh_buffer_pack(buffer, "dd", attr->atime, attr->mtime);
            if (rc != SSH_OK) {
                return -1;
            }
        }
    }

    return 0;
}

/*
 * Parse the attributes from a payload from some messages. It is coded on
 * baselines from the protocol version 4.
 * This code is more or less dead but maybe we will need it in the future.
 */
static sftp_attributes sftp_parse_attr_4(sftp_session sftp,
                                         ssh_buffer buf,
                                         int expectnames)
{
    sftp_attributes attr = NULL;
    ssh_string owner = NULL;
    ssh_string group = NULL;
    uint32_t flags = 0;
    int ok = 0;

    /* unused member variable */
    (void) expectnames;

    attr = calloc(1, sizeof(struct sftp_attributes_struct));
    if (attr == NULL) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return NULL;
    }

    /* This isn't really a loop, but it is like a try..catch.. */
    do {
        if (ssh_buffer_get_u32(buf, &flags) != 4) {
            break;
        }

        flags = ntohl(flags);
        attr->flags = flags;

        if (flags & SSH_FILEXFER_ATTR_SIZE) {
            if (ssh_buffer_get_u64(buf, &attr->size) != 8) {
                break;
            }
            attr->size = ntohll(attr->size);
        }

        if (flags & SSH_FILEXFER_ATTR_OWNERGROUP) {
            owner = ssh_buffer_get_ssh_string(buf);
            if (owner == NULL) {
                break;
            }
            attr->owner = ssh_string_to_char(owner);
            SSH_STRING_FREE(owner);
            if (attr->owner == NULL) {
                break;
            }

            group = ssh_buffer_get_ssh_string(buf);
            if (group == NULL) {
                break;
            }
            attr->group = ssh_string_to_char(group);
            SSH_STRING_FREE(group);
            if (attr->group == NULL) {
                break;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
            if (ssh_buffer_get_u32(buf, &attr->permissions) != 4) {
                break;
            }
            attr->permissions = ntohl(attr->permissions);

            /* FIXME on windows! */
            switch (attr->permissions & SSH_S_IFMT) {
            case SSH_S_IFSOCK:
            case SSH_S_IFBLK:
            case SSH_S_IFCHR:
            case SSH_S_IFIFO:
                attr->type = SSH_FILEXFER_TYPE_SPECIAL;
                break;
            case SSH_S_IFLNK:
                attr->type = SSH_FILEXFER_TYPE_SYMLINK;
                break;
            case SSH_S_IFREG:
                attr->type = SSH_FILEXFER_TYPE_REGULAR;
                break;
            case SSH_S_IFDIR:
                attr->type = SSH_FILEXFER_TYPE_DIRECTORY;
                break;
            default:
                attr->type = SSH_FILEXFER_TYPE_UNKNOWN;
                break;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_ACCESSTIME) {
            if (ssh_buffer_get_u64(buf, &attr->atime64) != 8) {
                break;
            }
            attr->atime64 = ntohll(attr->atime64);

            if (flags & SSH_FILEXFER_ATTR_SUBSECOND_TIMES) {
                if (ssh_buffer_get_u32(buf, &attr->atime_nseconds) != 4) {
                    break;
                }
                attr->atime_nseconds = ntohl(attr->atime_nseconds);
            }
        }

        if (flags & SSH_FILEXFER_ATTR_CREATETIME) {
            if (ssh_buffer_get_u64(buf, &attr->createtime) != 8) {
                break;
            }
            attr->createtime = ntohll(attr->createtime);

            if (flags & SSH_FILEXFER_ATTR_SUBSECOND_TIMES) {
                if (ssh_buffer_get_u32(buf, &attr->createtime_nseconds) != 4) {
                    break;
                }
                attr->createtime_nseconds = ntohl(attr->createtime_nseconds);
            }
        }

        if (flags & SSH_FILEXFER_ATTR_MODIFYTIME) {
            if (ssh_buffer_get_u64(buf, &attr->mtime64) != 8) {
                break;
            }
            attr->mtime64 = ntohll(attr->mtime64);

            if (flags & SSH_FILEXFER_ATTR_SUBSECOND_TIMES) {
                if (ssh_buffer_get_u32(buf, &attr->mtime_nseconds) != 4) {
                    break;
                }
                attr->mtime_nseconds = ntohl(attr->mtime_nseconds);
            }
        }

        if (flags & SSH_FILEXFER_ATTR_ACL) {
            if ((attr->acl = ssh_buffer_get_ssh_string(buf)) == NULL) {
                break;
            }
        }

        if (flags & SSH_FILEXFER_ATTR_EXTENDED) {
            if (ssh_buffer_get_u32(buf,&attr->extended_count) != 4) {
                break;
            }
            attr->extended_count = ntohl(attr->extended_count);

            while (attr->extended_count &&
                   (attr->extended_type = ssh_buffer_get_ssh_string(buf)) &&
                   (attr->extended_data = ssh_buffer_get_ssh_string(buf))) {
                attr->extended_count--;
                /* just ignore the extensions -- we can't interpret them */
                SSH_STRING_FREE(attr->extended_type);
                SSH_STRING_FREE(attr->extended_data);
            }

            if (attr->extended_count) {
                break;
            }
        }
        ok = 1;
    } while (0);

    if (ok == 0) {
        /* break issued somewhere */
        SSH_STRING_FREE(attr->acl);
        SSH_STRING_FREE(attr->extended_type);
        SSH_STRING_FREE(attr->extended_data);
        SAFE_FREE(attr->owner);
        SAFE_FREE(attr->group);
        SAFE_FREE(attr);

        ssh_set_error(sftp->session, SSH_FATAL, "Invalid ATTR structure");

        return NULL;
    }

    return attr;
}

enum sftp_longname_field_e {
    SFTP_LONGNAME_PERM = 0,
    SFTP_LONGNAME_FIXME,
    SFTP_LONGNAME_OWNER,
    SFTP_LONGNAME_GROUP,
    SFTP_LONGNAME_SIZE,
    SFTP_LONGNAME_DATE,
    SFTP_LONGNAME_TIME,
    SFTP_LONGNAME_NAME,
};

static char * sftp_parse_longname(const char *longname,
                                  enum sftp_longname_field_e longname_field)
{
    const char *p = NULL, *q = NULL;
    size_t len, field = 0;

    if (longname == NULL || longname_field < SFTP_LONGNAME_PERM ||
        longname_field > SFTP_LONGNAME_NAME) {
        return NULL;
    }

    p = longname;
    /*
     * Find the beginning of the field which is specified
     * by sftp_longname_field_e.
     */
    while (*p != '\0' && field != longname_field) {
        if (isspace(*p)) {
            field++;
            p++;
            while (*p != '\0' && isspace(*p)) {
                p++;
            }
        } else {
            p++;
        }
    }

    /* If we reached NULL before we got our field fail */
    if (field != longname_field) {
        return NULL;
    }

    q = p;
    while (*q != '\0' && !isspace(*q)) {
        q++;
    }

    len = q - p;

    return strndup(p, len);
}

/* sftp version 0-3 code. It is different from the v4 */
/* maybe a paste of the draft is better than the code */
/*
        uint32   flags
        uint64   size           present only if flag SSH_FILEXFER_ATTR_SIZE
        uint32   uid            present only if flag SSH_FILEXFER_ATTR_UIDGID
        uint32   gid            present only if flag SSH_FILEXFER_ATTR_UIDGID
        uint32   permissions    present only if flag SSH_FILEXFER_ATTR_PERMISSIONS
        uint32   atime          present only if flag SSH_FILEXFER_ACMODTIME
        uint32   mtime          present only if flag SSH_FILEXFER_ACMODTIME
        uint32   extended_count present only if flag SSH_FILEXFER_ATTR_EXTENDED
        string   extended_type
        string   extended_data
        ...      more extended data (extended_type - extended_data pairs),
                   so that number of pairs equals extended_count              */
static sftp_attributes sftp_parse_attr_3(sftp_session sftp,
                                         ssh_buffer buf,
                                         int expectname)
{
    sftp_attributes attr;
    int rc;

    attr = calloc(1, sizeof(struct sftp_attributes_struct));
    if (attr == NULL) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return NULL;
    }

    if (expectname) {
        rc = ssh_buffer_unpack(buf, "ss",
                               &attr->name,
                               &attr->longname);
        if (rc != SSH_OK){
            goto error;
        }
        SSH_LOG(SSH_LOG_DEBUG, "Name: %s", attr->name);

        /* Set owner and group if we talk to openssh and have the longname */
        if (ssh_get_openssh_version(sftp->session)) {
            attr->owner = sftp_parse_longname(attr->longname,
                                              SFTP_LONGNAME_OWNER);
            if (attr->owner == NULL) {
                goto error;
            }

            attr->group = sftp_parse_longname(attr->longname,
                                              SFTP_LONGNAME_GROUP);
            if (attr->group == NULL) {
                goto error;
            }
        }
    }

    rc = ssh_buffer_unpack(buf, "d", &attr->flags);
    if (rc != SSH_OK){
        goto error;
    }
    SSH_LOG(SSH_LOG_DEBUG, "Flags: %.8" PRIx32, attr->flags);

    if (attr->flags & SSH_FILEXFER_ATTR_SIZE) {
        rc = ssh_buffer_unpack(buf, "q", &attr->size);
        if(rc != SSH_OK) {
            goto error;
        }
        SSH_LOG(SSH_LOG_DEBUG, "Size: %" PRIu64, (uint64_t)attr->size);
    }

    if (attr->flags & SSH_FILEXFER_ATTR_UIDGID) {
        rc = ssh_buffer_unpack(buf, "dd",
                               &attr->uid,
                               &attr->gid);
        if (rc != SSH_OK) {
            goto error;
        }
    }

    if (attr->flags & SSH_FILEXFER_ATTR_PERMISSIONS) {
        rc = ssh_buffer_unpack(buf, "d", &attr->permissions);
        if (rc != SSH_OK) {
            goto error;
        }

        switch (attr->permissions & SSH_S_IFMT) {
        case SSH_S_IFSOCK:
        case SSH_S_IFBLK:
        case SSH_S_IFCHR:
        case SSH_S_IFIFO:
            attr->type = SSH_FILEXFER_TYPE_SPECIAL;
            break;
        case SSH_S_IFLNK:
            attr->type = SSH_FILEXFER_TYPE_SYMLINK;
            break;
        case SSH_S_IFREG:
            attr->type = SSH_FILEXFER_TYPE_REGULAR;
            break;
        case SSH_S_IFDIR:
            attr->type = SSH_FILEXFER_TYPE_DIRECTORY;
            break;
        default:
            attr->type = SSH_FILEXFER_TYPE_UNKNOWN;
            break;
        }
    }

    if (attr->flags & SSH_FILEXFER_ATTR_ACMODTIME) {
        rc = ssh_buffer_unpack(buf, "dd",
                               &attr->atime,
                               &attr->mtime);
        if (rc != SSH_OK) {
            goto error;
        }
    }

    if (attr->flags & SSH_FILEXFER_ATTR_EXTENDED) {
        rc = ssh_buffer_unpack(buf, "d", &attr->extended_count);
        if (rc != SSH_OK) {
            goto error;
        }

        if (attr->extended_count > 0) {
            rc = ssh_buffer_unpack(buf, "ss",
                                   &attr->extended_type,
                                   &attr->extended_data);
            if (rc != SSH_OK) {
                goto error;
            }
            attr->extended_count--;
        }
        /* just ignore the remaining extensions */

        while (attr->extended_count > 0) {
            ssh_string tmp1,tmp2;
            rc = ssh_buffer_unpack(buf, "SS", &tmp1, &tmp2);
            if (rc != SSH_OK){
                goto error;
            }
            SAFE_FREE(tmp1);
            SAFE_FREE(tmp2);
            attr->extended_count--;
        }
    }

    return attr;

error:
    SSH_STRING_FREE(attr->extended_type);
    SSH_STRING_FREE(attr->extended_data);
    SAFE_FREE(attr->name);
    SAFE_FREE(attr->longname);
    SAFE_FREE(attr->owner);
    SAFE_FREE(attr->group);
    SAFE_FREE(attr);
    ssh_set_error(sftp->session, SSH_FATAL, "Invalid ATTR structure");
    sftp_set_error(sftp, SSH_FX_FAILURE);

    return NULL;
}

sftp_attributes sftp_parse_attr(sftp_session session,
                                ssh_buffer buf,
                                int expectname)
{
    switch (session->version) {
    case 4:
        return sftp_parse_attr_4(session, buf, expectname);
    case 3:
    case 2:
    case 1:
    case 0:
        return sftp_parse_attr_3(session, buf, expectname);
    default:
        ssh_set_error(session->session, SSH_FATAL,
                      "Version %d unsupported by client",
                      session->server_version);
        return NULL;
    }

    return NULL;
}

void sftp_set_error(sftp_session sftp, int errnum)
{
    if (sftp != NULL) {
        sftp->errnum = errnum;
    }
}

void sftp_message_free(sftp_message msg)
{
    if (msg == NULL) {
        return;
    }

    SSH_BUFFER_FREE(msg->payload);
    SAFE_FREE(msg);
}

static sftp_request_queue request_queue_new(sftp_message msg)
{
    sftp_request_queue queue = NULL;

    queue = calloc(1, sizeof(struct sftp_request_queue_struct));
    if (queue == NULL) {
        ssh_set_error_oom(msg->sftp->session);
        sftp_set_error(msg->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    queue->message = msg;

    return queue;
}

static void request_queue_free(sftp_request_queue queue)
{
    if (queue == NULL) {
        return;
    }

    ZERO_STRUCTP(queue);
    SAFE_FREE(queue);
}

static int
sftp_enqueue(sftp_session sftp, sftp_message msg)
{
    sftp_request_queue queue = NULL;
    sftp_request_queue ptr;

    queue = request_queue_new(msg);
    if (queue == NULL) {
        return -1;
    }

    SSH_LOG(SSH_LOG_PACKET,
            "Queued msg id %" PRIu32 " type %d",
            msg->id, msg->packet_type);

    if(sftp->queue == NULL) {
        sftp->queue = queue;
    } else {
        ptr = sftp->queue;
        while(ptr->next) {
            ptr=ptr->next; /* find end of linked list */
        }
        ptr->next = queue; /* add it on bottom */
    }

    return 0;
}

/*
 * Pulls a message from the queue based on the ID.
 * Returns NULL if no message has been found.
 */
sftp_message sftp_dequeue(sftp_session sftp, uint32_t id)
{
    sftp_request_queue prev = NULL;
    sftp_request_queue queue;
    sftp_message msg;

    if(sftp->queue == NULL) {
        return NULL;
    }

    queue = sftp->queue;
    while (queue) {
        if (queue->message->id == id) {
            /* remove from queue */
            if (prev == NULL) {
                sftp->queue = queue->next;
            } else {
                prev->next = queue->next;
            }
            msg = queue->message;
            request_queue_free(queue);
            SSH_LOG(SSH_LOG_PACKET,
                    "Dequeued msg id %" PRIu32 " type %d",
                    msg->id,
                    msg->packet_type);
            return msg;
        }
        prev = queue;
        queue = queue->next;
    }

    return NULL;
}

static sftp_message sftp_get_message(sftp_packet packet)
{
    sftp_session sftp = packet->sftp;
    sftp_message msg = NULL;
    struct ssh_iterator *id_it = NULL;
    bool id_found = false;
    int rc;

    switch (packet->type) {
    case SSH_FXP_STATUS:
    case SSH_FXP_HANDLE:
    case SSH_FXP_DATA:
    case SSH_FXP_ATTRS:
    case SSH_FXP_NAME:
    case SSH_FXP_EXTENDED_REPLY:
        break;
    default:
        ssh_set_error(packet->sftp->session,
                      SSH_FATAL,
                      "Unknown packet type %d",
                      packet->type);
        sftp_set_error(packet->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    msg = calloc(1, sizeof(struct sftp_message_struct));
    if (msg == NULL) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(packet->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    msg->sftp = packet->sftp;
    msg->packet_type = packet->type;

    /* Move the payload from the packet to the message */
    msg->payload = packet->payload;
    packet->payload = NULL;

    rc = ssh_buffer_unpack(msg->payload, "d", &msg->id);
    if (rc != SSH_OK) {
        ssh_set_error(packet->sftp->session, SSH_FATAL,
                "Invalid packet %d: no ID", packet->type);
        sftp_message_free(msg);
        sftp_set_error(packet->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    SSH_LOG(SSH_LOG_PACKET,
            "Packet with id %" PRIu32 " type %d",
            msg->id,
            msg->packet_type);

    /* Validate that this ID is in our outstanding requests list */
    id_it = ssh_list_get_iterator(sftp->outstanding_ids);
    for (; id_it != NULL; id_it = id_it->next) {
        uint32_t *stored_id = (uint32_t *)id_it->data;
        if (*stored_id == msg->id) {
            id_found = true;
            ssh_list_remove(sftp->outstanding_ids, id_it);
            free(stored_id);
            break;
        }
    }

    if (!id_found) {
        ssh_set_error(packet->sftp->session,
                      SSH_FATAL,
                      "Unknown request ID %" PRIu32,
                      msg->id);
        sftp_message_free(msg);
        sftp_set_error(packet->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    return msg;
}

int sftp_get_new_id(sftp_session sftp, uint32_t *id_out)
{
    uint32_t *id = NULL;
    int rc;

    if (id_out == NULL) {
        ssh_set_error_invalid(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    id = malloc(sizeof(uint32_t));
    if (id == NULL) {
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    *id = ++sftp->id_counter;
    rc = ssh_list_append(sftp->outstanding_ids, id);
    if (rc != SSH_OK) {
        free(id);
        ssh_set_error_oom(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    *id_out = *id;

    return SSH_OK;
}

int sftp_read_and_dispatch(sftp_session sftp)
{
    sftp_packet packet = NULL;
    sftp_message msg = NULL;

    packet = sftp_packet_read(sftp);
    if (packet == NULL) {
        /* something nasty happened reading the packet */
        return -1;
    }

    msg = sftp_get_message(packet);
    if (msg == NULL) {
        return -1;
    }

    if (sftp_enqueue(sftp, msg) < 0) {
        sftp_message_free(msg);
        return -1;
    }

    return 0;
}

/*
 * Non-blocking mode, see sftp_set_blocking().
 *
 * The original client reads a packet with blocking channel reads until it is
 * complete, and writes it with a single ssh_channel_write(). On a session
 * that must not wait, both can stop half way, which loses data. Once
 * sftp->nonblocking is set, the client uses the functions below instead:
 *
 * - Everything the channel has received is moved into in_buffer, and a packet
 *   is taken out of it only once it is complete.
 * - A packet is written as far as the channel window of the server allows,
 *   and the rest is kept in out_buffer and written by the following calls.
 *
 * In blocking mode (nonblocking->blocking set), the functions wait with
 * ssh_handle_packets_termination() until they can make progress.
 */

/* Allocate the state of the non-blocking mode */
struct sftp_nonblocking_struct *sftp_nonblocking_new(void)
{
    struct sftp_nonblocking_struct *nb = NULL;

    nb = calloc(1, sizeof(struct sftp_nonblocking_struct));
    if (nb == NULL) {
        return NULL;
    }

    nb->blocking = 1;

    nb->in_buffer = ssh_buffer_new();
    if (nb->in_buffer == NULL) {
        goto error;
    }

    nb->out_buffer = ssh_buffer_new();
    if (nb->out_buffer == NULL) {
        goto error;
    }

    return nb;

error:
    sftp_nonblocking_free(nb);
    return NULL;
}

/*
 * End the operation in progress. Its data stays with the request until the
 * caller takes it with sftp_request_take_data(), or the next request frees it.
 */
static void sftp_request_finish(struct sftp_request_struct *request)
{
    request->op = SFTP_REQUEST_NONE;
    request->object = NULL;
    request->id = 0;
    request->sent = false;
    request->stage = 0;
}

/* Forget the request of the operation in progress and free its data */
static void sftp_request_clear(struct sftp_request_struct *request)
{
    if (request->data != NULL && request->data_free != NULL) {
        request->data_free(request->data);
    }
    ZERO_STRUCTP(request);
}

/* Free the stage and data set with sftp_request_next_stage() */
static void sftp_request_clear_next(struct sftp_nonblocking_struct *nb)
{
    if (nb->next_data != NULL && nb->next_data_free != NULL) {
        nb->next_data_free(nb->next_data);
    }
    nb->next_stage = 0;
    nb->next_data = NULL;
    nb->next_data_free = NULL;
}

void sftp_nonblocking_free(struct sftp_nonblocking_struct *nb)
{
    if (nb == NULL) {
        return;
    }

    sftp_request_clear(&nb->request);
    sftp_request_clear_next(nb);
    SSH_BUFFER_FREE(nb->in_buffer);
    SSH_BUFFER_FREE(nb->out_buffer);
    SAFE_FREE(nb);
}

/*
 * Whether ssh_channel_write() can send now: not during a key exchange, when it
 * would wait (blocking session) or send nothing (non-blocking session).
 */
static bool sftp_nonblocking_can_write(ssh_session session)
{
    switch (session->session_state) {
    case SSH_SESSION_STATE_DH:
    case SSH_SESSION_STATE_INITIAL_KEX:
    case SSH_SESSION_STATE_KEXINIT_RECEIVED:
        return false;
    default:
        return true;
    }
}

/*
 * Termination function for sftp_nonblocking_wait(): stop waiting as soon as
 * there is something to read, something queued can be written, or the
 * channel or the session has failed.
 */
static int sftp_nonblocking_termination(void *user)
{
    sftp_session sftp = (sftp_session)user;
    ssh_channel channel = sftp->channel;
    uint32_t queued;
    bool can_write;

    if (ssh_buffer_get_len(channel->stdout_buffer) > 0) {
        return 1;
    }

    queued = ssh_buffer_get_len(sftp->nonblocking->out_buffer);
    if (queued > 0 && channel->remote_window > 0) {
        can_write = sftp_nonblocking_can_write(sftp->session);
        if (can_write) {
            return 1;
        }
    }

    if (channel->remote_eof != 0 ||
        channel->state != SSH_CHANNEL_STATE_OPEN ||
        sftp->session->session_state == SSH_SESSION_STATE_ERROR) {
        return 1;
    }

    return 0;
}

/*
 * Write as much of out_buffer as the channel window of the server allows.
 *
 * Writing no more than the window means that ssh_channel_write() never has to
 * wait for the server to grow the window.
 *
 * Returns SSH_OK when out_buffer is empty, SSH_AGAIN when data is left in it,
 * SSH_ERROR on error.
 */
static int sftp_nonblocking_flush(sftp_session sftp)
{
    ssh_buffer out_buffer = sftp->nonblocking->out_buffer;
    uint32_t queued;
    uint32_t window;
    int written;

    queued = ssh_buffer_get_len(out_buffer);
    if (queued == 0) {
        return SSH_OK;
    }

    window = ssh_channel_window_size(sftp->channel);
    if (window == 0) {
        return SSH_AGAIN;
    }

    written = ssh_channel_write(sftp->channel,
                                ssh_buffer_get(out_buffer),
                                MIN(queued, window));
    if (written < 0) {
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    ssh_buffer_pass_bytes(out_buffer, (uint32_t)written);
    if ((uint32_t)written < queued) {
        return SSH_AGAIN;
    }

    return SSH_OK;
}

/*
 * Queue a complete sftp packet (length and type included) for sending.
 *
 * If nothing is queued yet, the packet is written directly as far as the
 * window allows, and only the rest is copied to out_buffer.
 *
 * Returns the length of the packet on success, so that the callers see the
 * whole packet as written, or -1 on error.
 */
static int sftp_nonblocking_packet_write(sftp_session sftp, ssh_buffer packet)
{
    ssh_buffer out_buffer = sftp->nonblocking->out_buffer;
    const uint8_t *data = NULL;
    uint32_t len;
    uint32_t left;
    uint32_t window;
    uint32_t queued;
    int written;
    int rc;

    data = ssh_buffer_get(packet);
    len = ssh_buffer_get_len(packet);
    left = len;

    queued = ssh_buffer_get_len(out_buffer);
    if (queued == 0) {
        window = ssh_channel_window_size(sftp->channel);
        if (window > 0) {
            written = ssh_channel_write(sftp->channel, data, MIN(left, window));
            if (written < 0) {
                sftp_set_error(sftp, SSH_FX_FAILURE);
                return -1;
            }
            data += written;
            left -= (uint32_t)written;
        }
    }

    if (left > 0) {
        rc = ssh_buffer_add_data(out_buffer, data, left);
        if (rc < 0) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return -1;
        }
        SSH_LOG(SSH_LOG_PACKET,
                "Queued %" PRIu32 " bytes of an sftp packet of %" PRIu32
                " bytes until the server grows the channel window",
                left,
                len);
    }

    return (int)len;
}

/*
 * One round of input and output that does not wait: write what is queued,
 * process what has arrived on the socket, and move everything the channel has
 * received into in_buffer.
 */
static int sftp_nonblocking_receive(sftp_session sftp)
{
    ssh_buffer in_buffer = sftp->nonblocking->in_buffer;
    void *dest = NULL;
    int available;
    int nread;
    int rc;

    rc = sftp_nonblocking_flush(sftp);
    if (rc == SSH_ERROR) {
        return SSH_ERROR;
    }

    available = ssh_channel_poll(sftp->channel, 0);
    if (available == SSH_ERROR) {
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    if (available > 0) {
        dest = ssh_buffer_allocate(in_buffer, (uint32_t)available);
        if (dest == NULL) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return SSH_ERROR;
        }

        /* The data is already in the channel buffer, so this does not wait */
        nread = ssh_channel_read_timeout(sftp->channel,
                                         dest,
                                         (uint32_t)available,
                                         0,
                                         SSH_TIMEOUT_NONBLOCKING);
        if (nread < 0) {
            ssh_buffer_pass_bytes_end(in_buffer, (uint32_t)available);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return SSH_ERROR;
        }
        if (nread < available) {
            ssh_buffer_pass_bytes_end(in_buffer,
                                      (uint32_t)(available - nread));
        }
    }

    /* Processing the socket may have grown the window of the server */
    rc = sftp_nonblocking_flush(sftp);
    if (rc == SSH_ERROR) {
        return SSH_ERROR;
    }

    return SSH_OK;
}

/*
 * Take the next complete packet out of in_buffer into sftp->read_packet.
 *
 * Returns SSH_OK if a packet was taken, SSH_AGAIN if in_buffer does not hold a
 * complete packet yet, SSH_ERROR on error.
 */
static int sftp_nonblocking_parse(sftp_session sftp)
{
    ssh_buffer in_buffer = sftp->nonblocking->in_buffer;
    sftp_packet packet = sftp->read_packet;
    const uint8_t *data = NULL;
    uint32_t available;
    uint32_t size;
    int rc;

    available = ssh_buffer_get_len(in_buffer);
    if (available < sizeof(uint32_t)) {
        return SSH_AGAIN;
    }

    data = ssh_buffer_get(in_buffer);
    size = PULL_BE_U32(data, 0);
    if (size == 0 || size > SFTP_PACKET_SIZE_MAX) {
        ssh_set_error(sftp->session, SSH_FATAL, "Invalid sftp packet size!");
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    if (available - sizeof(uint32_t) < size) {
        return SSH_AGAIN;
    }

    /* sftp_get_message() takes the payload over, so it may be NULL */
    if (packet->payload == NULL) {
        packet->payload = ssh_buffer_new();
        if (packet->payload == NULL) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return SSH_ERROR;
        }
    } else {
        rc = ssh_buffer_reinit(packet->payload);
        if (rc != 0) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return SSH_ERROR;
        }
    }

    packet->sftp = sftp;
    packet->type = PULL_BE_U8(data, sizeof(uint32_t));

    if (size > sizeof(uint8_t)) {
        rc = ssh_buffer_add_data(packet->payload,
                                 data + sizeof(uint32_t) + sizeof(uint8_t),
                                 size - sizeof(uint8_t));
        if (rc < 0) {
            ssh_set_error_oom(sftp->session);
            sftp_set_error(sftp, SSH_FX_FAILURE);
            return SSH_ERROR;
        }
    }

    ssh_buffer_pass_bytes(in_buffer, sizeof(uint32_t) + size);

    return SSH_OK;
}

/* Fail if no more data can arrive on the channel */
static int sftp_nonblocking_check_channel(sftp_session sftp)
{
    int is_eof;
    int is_closed;

    is_eof = ssh_channel_is_eof(sftp->channel);
    is_closed = ssh_channel_is_closed(sftp->channel);
    if (is_eof != 0 || is_closed != 0) {
        ssh_set_error(sftp->session,
                      SSH_FATAL,
                      "Received EOF while reading sftp packet");
        sftp_set_error(sftp, SSH_FX_EOF);
        return SSH_ERROR;
    }

    return SSH_OK;
}

/*
 * Wait until the channel has new data, queued data can be written, or the
 * session timeout expires.
 *
 * Returns SSH_OK, SSH_AGAIN if the timeout expired, SSH_ERROR on error.
 */
static int sftp_nonblocking_wait(sftp_session sftp)
{
    int rc;

    rc = ssh_handle_packets_termination(sftp->session,
                                        SSH_TIMEOUT_DEFAULT,
                                        sftp_nonblocking_termination,
                                        sftp);
    if (rc == SSH_ERROR) {
        sftp_set_error(sftp, SSH_FX_FAILURE);
    }

    return rc;
}

int sftp_nonblocking_packet_read(sftp_session sftp, bool blocking)
{
    int rc;

    for (;;) {
        rc = sftp_nonblocking_parse(sftp);
        if (rc != SSH_AGAIN) {
            return rc;
        }

        rc = sftp_nonblocking_receive(sftp);
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        rc = sftp_nonblocking_parse(sftp);
        if (rc != SSH_AGAIN) {
            return rc;
        }

        rc = sftp_nonblocking_check_channel(sftp);
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        if (!blocking) {
            return SSH_AGAIN;
        }

        rc = sftp_nonblocking_wait(sftp);
        if (rc != SSH_OK) {
            return rc;
        }
    }
}

/* Queue every complete reply in in_buffer for sftp_dequeue() */
static int sftp_nonblocking_dispatch(sftp_session sftp)
{
    sftp_message msg = NULL;
    int rc;

    for (;;) {
        rc = sftp_nonblocking_parse(sftp);
        if (rc == SSH_AGAIN) {
            return SSH_OK;
        }
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        msg = sftp_get_message(sftp->read_packet);
        if (msg == NULL) {
            return SSH_ERROR;
        }

        rc = sftp_enqueue(sftp, msg);
        if (rc < 0) {
            sftp_message_free(msg);
            return SSH_ERROR;
        }
    }
}

/* sftp_recv_response_msg() for the non-blocking mode */
static int sftp_nonblocking_recv_response_msg(sftp_session sftp,
                                              uint32_t id,
                                              bool blocking,
                                              sftp_message *msg_ptr)
{
    sftp_message msg = NULL;
    int rc;

    for (;;) {
        msg = sftp_dequeue(sftp, id);
        if (msg != NULL) {
            break;
        }

        rc = sftp_nonblocking_receive(sftp);
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        rc = sftp_nonblocking_dispatch(sftp);
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        msg = sftp_dequeue(sftp, id);
        if (msg != NULL) {
            break;
        }

        rc = sftp_nonblocking_check_channel(sftp);
        if (rc == SSH_ERROR) {
            return SSH_ERROR;
        }

        if (!blocking) {
            return SSH_AGAIN;
        }

        rc = sftp_nonblocking_wait(sftp);
        if (rc != SSH_OK) {
            return rc;
        }
    }

    *msg_ptr = msg;
    return SSH_OK;
}

/*
 * Requests of the operation in progress.
 *
 * A client function that can return SSH_AGAIN uses these three functions
 * instead of sftp_get_new_id(), sftp_packet_write() and
 * sftp_recv_response_msg(). Called again after SSH_AGAIN, it gets the id of
 * the request it sent before, does not send it again, and continues waiting
 * for its reply. While sftp->nonblocking is NULL they only call the original
 * functions, so blocking mode is not affected.
 */

int sftp_request_id(sftp_session sftp,
                    enum sftp_request_op op,
                    const void *object,
                    uint32_t *id)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;
    struct sftp_request_struct *request = NULL;
    int rc;

    if (nb == NULL) {
        return sftp_get_new_id(sftp, id);
    }

    request = &nb->request;
    if (request->sent) {
        if (request->op == op && request->object == object) {
            *id = request->id;
            sftp_request_clear_next(nb);
            return SSH_OK;
        }

        ssh_set_error(sftp->session,
                      SSH_REQUEST_DENIED,
                      "Another sftp operation is in progress, call it again "
                      "until it has finished");
        sftp_set_error(sftp, SSH_FX_FAILURE);
        sftp_request_clear_next(nb);
        return SSH_ERROR;
    }

    rc = sftp_get_new_id(sftp, id);
    if (rc != SSH_OK) {
        sftp_request_clear_next(nb);
        return rc;
    }

    /* An earlier operation that failed before sending its request */
    sftp_request_clear(request);

    request->op = op;
    request->object = object;
    request->id = *id;
    request->stage = nb->next_stage;
    request->data = nb->next_data;
    request->data_free = nb->next_data_free;

    nb->next_stage = 0;
    nb->next_data = NULL;
    nb->next_data_free = NULL;

    return SSH_OK;
}

bool sftp_request_is_sent(sftp_session sftp, uint32_t id)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL) {
        return false;
    }

    return nb->request.sent && nb->request.id == id;
}

int sftp_request_send(sftp_session sftp,
                      uint32_t id,
                      uint8_t type,
                      ssh_buffer payload)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;
    bool sent;
    int rc;

    if (nb == NULL) {
        return sftp_packet_write(sftp, type, payload);
    }

    /* Sent by an earlier call of the same operation */
    sent = sftp_request_is_sent(sftp, id);
    if (sent) {
        return 0;
    }

    rc = sftp_packet_write(sftp, type, payload);
    if (rc < 0) {
        return rc;
    }

    if (nb->request.op != SFTP_REQUEST_NONE && nb->request.id == id) {
        nb->request.sent = true;
    }

    return rc;
}

int sftp_request_wait(sftp_session sftp,
                      uint32_t id,
                      bool blocking,
                      sftp_message *msg)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;
    int rc;

    rc = sftp_recv_response_msg(sftp, id, blocking, msg);
    if (nb == NULL || rc == SSH_AGAIN) {
        return rc;
    }

    /* The operation has finished, see sftp_request_take_data() */
    if (nb->request.id == id) {
        sftp_request_finish(&nb->request);
    }

    return rc;
}

int sftp_request_stage(sftp_session sftp, enum sftp_request_op op)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL || !nb->request.sent || nb->request.op != op) {
        return 0;
    }

    return nb->request.stage;
}

void *sftp_request_data(sftp_session sftp)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL) {
        return NULL;
    }

    return nb->request.data;
}

void *sftp_request_take_data(sftp_session sftp)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;
    void *data = NULL;

    if (nb == NULL) {
        return NULL;
    }

    data = nb->request.data;
    nb->request.data = NULL;
    nb->request.data_free = NULL;

    return data;
}

void sftp_request_next_stage(sftp_session sftp,
                             int stage,
                             void *data,
                             void (*data_free)(void *data))
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL) {
        if (data != NULL && data_free != NULL) {
            data_free(data);
        }
        return;
    }

    sftp_request_clear_next(nb);
    nb->next_stage = stage;
    nb->next_data = data;
    nb->next_data_free = data_free;
}

void sftp_request_mark_sent(sftp_session sftp,
                            enum sftp_request_op op,
                            int stage)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL) {
        return;
    }

    sftp_request_clear(&nb->request);
    nb->request.op = op;
    nb->request.sent = true;
    nb->request.stage = stage;
}

void sftp_request_done(sftp_session sftp)
{
    struct sftp_nonblocking_struct *nb = sftp->nonblocking;

    if (nb == NULL) {
        return;
    }

    sftp_request_finish(&nb->request);
}

int sftp_recv_response_msg(sftp_session sftp,
                           uint32_t id,
                           bool blocking,
                           sftp_message *msg_ptr)
{
    sftp_message msg = NULL;
    int rc;

    if (sftp == NULL) {
        return SSH_ERROR;
    }

    if (msg_ptr == NULL) {
        ssh_set_error_invalid(sftp->session);
        sftp_set_error(sftp, SSH_FX_FAILURE);
        return SSH_ERROR;
    }

    if (sftp->nonblocking != NULL) {
        /* A non-blocking sftp session never waits, whatever the caller asks */
        if (sftp->nonblocking->blocking == 0) {
            blocking = false;
        }
        return sftp_nonblocking_recv_response_msg(sftp, id, blocking, msg_ptr);
    }

    SSH_LOG(SSH_LOG_PACKET,
            "Trying to receive response of request id %" PRIu32 " in %s mode",
            id,
            blocking ? "blocking" : "non-blocking");

    /*
     * We deliberately check the queue first for the response before
     * polling/blocking on the channel. The reason for this approach is
     * explained by the following example (And a similar scenario can occur when
     * the async sftp aio API is used, because it provides the control of which
     * responses to receive (and in what order) to the user via the
     * sftp_aio_wait_*() functions)
     *
     * Its possible that while this function is trying to receive some
     * specific response (based on request id), other responses have already
     * arrived (or may arrive) before that specific response on the channel. In
     * that case, this function would collect those other responses from the
     * channel, add them to the sftp response queue (using
     * sftp_read_and_dipatch()) and finally provide the caller with the
     * required specific response.
     *
     * Now, whenever the caller will call this function again to get one of
     * those other responses, it won't be on the channel, instead it would be
     * present in the queue.
     *
     * Assuming that no new response ever comes on the channel, if we don't
     * check the queue first and instead:
     * - (In non blocking mode) poll on the channel, then we'd always get 0
     *    bytes of data and return SSH_AGAIN.
     * - (In blocking mode) wait on the channel, then
     *   sftp_read_and_dispatch() would block infinitely by default if the
     *   user has not set any timeout.
     *
     * Hence checking the queue for the response first and if not found there,
     * polling/blocking on the channel is advised.
     */
    while (msg == NULL) {
        /*
         * Before trying to poll/block on the channel for data, probe the queue
         * to check whether the response is already present in it.
         */
        msg = sftp_dequeue(sftp, id);
        if (msg != NULL) {
            break;
        }

        if (!blocking) {
            rc = ssh_channel_poll(sftp->channel, 0);
            if (rc == SSH_ERROR) {
                sftp_set_error(sftp, SSH_FX_FAILURE);
                return SSH_ERROR;
            }

            if (rc == 0) {
                /* nothing available and we cannot block */
                return SSH_AGAIN;
            }
        }

        rc = sftp_read_and_dispatch(sftp);
        if (rc == -1) {
            /* something nasty has happened */
            return SSH_ERROR;
        }
    }

    *msg_ptr = msg;
    return SSH_OK;
}

sftp_status_message parse_status_msg(sftp_message msg)
{
    sftp_status_message status = NULL;
    int rc;

    if (msg->packet_type != SSH_FXP_STATUS) {
        ssh_set_error(msg->sftp->session, SSH_FATAL,
                      "Not a ssh_fxp_status message passed in!");
        sftp_set_error(msg->sftp, SSH_FX_BAD_MESSAGE);
        return NULL;
    }

    status = calloc(1, sizeof(struct sftp_status_message_struct));
    if (status == NULL) {
        ssh_set_error_oom(msg->sftp->session);
        sftp_set_error(msg->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    status->id = msg->id;
    rc = ssh_buffer_unpack(msg->payload, "d",
                           &status->status);
    if (rc != SSH_OK) {
        SAFE_FREE(status);
        ssh_set_error(msg->sftp->session, SSH_FATAL,
                      "Invalid SSH_FXP_STATUS message");
        sftp_set_error(msg->sftp, SSH_FX_FAILURE);
        return NULL;
    }

    rc = ssh_buffer_unpack(msg->payload, "ss",
                           &status->errormsg,
                           &status->langmsg);

    if (rc != SSH_OK && msg->sftp->version >= 3) {
        SSH_LOG(SSH_LOG_WARN,
                "Invalid SSH_FXP_STATUS message. Missing error message.");
    }

    if (status->errormsg == NULL)
        status->errormsg = strdup("No error message in packet");

    if (status->langmsg == NULL)
        status->langmsg = strdup("");

    if (status->errormsg == NULL || status->langmsg == NULL) {
        ssh_set_error_oom(msg->sftp->session);
        sftp_set_error(msg->sftp, SSH_FX_FAILURE);
        status_msg_free(status);
        return NULL;
    }

    return status;
}

void status_msg_free(sftp_status_message status)
{
    if (status == NULL) {
        return;
    }

    SAFE_FREE(status->errormsg);
    SAFE_FREE(status->langmsg);
    SAFE_FREE(status);
}

#endif /* WITH_SFTP */
