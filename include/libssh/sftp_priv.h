/*
 * This file is part of the SSH Library
 *
 * Copyright (c) 2003-2008 by Aris Adamantiadis
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifndef SFTP_PRIV_H
#define SFTP_PRIV_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The client operations that can return SSH_AGAIN in non-blocking mode. Each
 * public function has its own value, so that a call of a different function
 * is not mistaken for the continuation of the pending one.
 */
enum sftp_request_op {
    SFTP_REQUEST_NONE = 0,
    SFTP_REQUEST_INIT,
    SFTP_REQUEST_OPEN,
    SFTP_REQUEST_CLOSE,
    SFTP_REQUEST_OPENDIR,
    SFTP_REQUEST_READDIR,
    SFTP_REQUEST_CLOSEDIR,
    SFTP_REQUEST_READ,
    SFTP_REQUEST_WRITE,
    SFTP_REQUEST_STAT,
    SFTP_REQUEST_LSTAT,
    SFTP_REQUEST_FSTAT,
    SFTP_REQUEST_SETSTAT,
    SFTP_REQUEST_LSETSTAT,
    SFTP_REQUEST_MKDIR,
    SFTP_REQUEST_RMDIR,
    SFTP_REQUEST_UNLINK,
    SFTP_REQUEST_RENAME,
    SFTP_REQUEST_SYMLINK,
    SFTP_REQUEST_READLINK,
    SFTP_REQUEST_HARDLINK,
    SFTP_REQUEST_FSYNC,
    SFTP_REQUEST_STATVFS,
    SFTP_REQUEST_FSTATVFS,
    SFTP_REQUEST_CANONICALIZE_PATH,
    SFTP_REQUEST_EXPAND_PATH,
    SFTP_REQUEST_HOME_DIRECTORY,
    SFTP_REQUEST_USERS_GROUPS_BY_ID,
};

/*
 * The request of the operation that is in progress in non-blocking mode.
 *
 * Most operations are a single request and reply. A few need a second request
 * after the first reply (sftp_mkdir(), sftp_open() with O_APPEND, sftp_init());
 * stage tells them which request is in flight, and data keeps what they need
 * from the first reply until the second one arrives.
 */
struct sftp_request_struct {
    enum sftp_request_op op;
    /* The file or directory handle the operation works on, or NULL */
    const void *object;
    uint32_t id;
    /* true once the request has been queued for sending */
    bool sent;
    int stage;
    /* Owned by the request until the operation takes it back with
     * sftp_request_take_data(); freed with data_free if it never does */
    void *data;
    void (*data_free)(void *data);
};

/*
 * State of an sftp client session once sftp_set_blocking() has been called.
 *
 * While sftp->nonblocking is NULL the client uses the original blocking code
 * paths unchanged. Once it is set, packets are read through in_buffer and
 * written through out_buffer, so that neither a partially received packet nor
 * a partially sent one is ever lost.
 */
struct sftp_nonblocking_struct {
    /* Nonzero if the sftp functions wait for the replies */
    int blocking;
    /* Received bytes that do not form a complete sftp packet yet */
    ssh_buffer in_buffer;
    /* Packets that do not fit in the channel window of the server yet */
    ssh_buffer out_buffer;
    struct sftp_request_struct request;
    /* Stage and data for the next request, see sftp_request_next_stage() */
    int next_stage;
    void *next_data;
    void (*next_data_free)(void *data);
};

sftp_packet sftp_packet_read(sftp_session sftp);
int sftp_packet_write(sftp_session sftp, uint8_t type, ssh_buffer payload);
void sftp_packet_free(sftp_packet packet);
int buffer_add_attributes(ssh_buffer buffer, sftp_attributes attr);
sftp_attributes sftp_parse_attr(sftp_session session,
                                ssh_buffer buf,
                                int expectname);
/**
 * @brief Reply to the SSH_FXP_INIT message with the SSH_FXP_VERSION message
 *
 * @param  client_msg         The pointer to client message.
 *
 * @return                    0 on success, < 0 on error with ssh and sftp error set.
 *
 * @see sftp_get_error()
 */
int sftp_reply_version(sftp_client_message client_msg);
/**
 * @brief Decode the data from channel buffer into sftp read_packet.
 *
 * @param  sftp         The sftp session handle.
 *
 * @param  data         The pointer to the data buffer of channel.
 * @param  len          The data buffer length
 *
 * @return              Length of data decoded.
 */
int sftp_decode_channel_data_to_packet(sftp_session sftp, void *data, uint32_t len);

void sftp_set_error(sftp_session sftp, int errnum);

void sftp_message_free(sftp_message msg);

int sftp_read_and_dispatch(sftp_session sftp);

sftp_message sftp_dequeue(sftp_session sftp, uint32_t id);

/**
 * @brief Receive the response of an sftp request
 *
 * In blocking mode, if the response hasn't arrived at the time of call, this
 * function waits for the response to arrive.
 *
 * @param sftp           The sftp session via which the request was sent.
 *
 * @param id             The request identifier of the request whose
 *                       corresponding response is required.
 *
 * @param blocking       Flag to indicate the operating mode. true indicates
 *                       blocking mode and false indicates non-blocking mode
 *
 * @param msg_ptr        Pointer to the location to store the response message.
 *                       In case of success, the message is allocated
 *                       dynamically and must be freed (using
 *                       sftp_message_free()) by the caller after usage. In case
 *                       of failure, this is left untouched.
 *
 * @returns SSH_OK on success
 * @returns SSH_ERROR on failure with the sftp and ssh errors set
 * @returns SSH_AGAIN in case of non-blocking mode if the response hasn't
 *          arrived yet.
 *
 * @warning In blocking mode, this may block indefinitely for an invalid request
 *          identifier.
 */
int sftp_recv_response_msg(sftp_session sftp,
                           uint32_t id,
                           bool blocking,
                           sftp_message *msg_ptr);

/**
 * @brief Assigns a new SFTP ID for new requests and assures there is no
 *        collision between them.
 *
 * @param sftp           The sftp session handle.
 * @param id_out         Pointer to store the new ID.
 *
 * @returns SSH_OK on success with the new ID stored in *id
 * @returns SSH_ERROR on failure with the sftp and ssh errors set
 */
int sftp_get_new_id(sftp_session sftp, uint32_t *id_out);

sftp_status_message parse_status_msg(sftp_message msg);

void status_msg_free(sftp_status_message status);

/* Non-blocking mode, see sftp_set_blocking() */
struct sftp_nonblocking_struct *sftp_nonblocking_new(void);
void sftp_nonblocking_free(struct sftp_nonblocking_struct *nb);

/**
 * @brief Read the next sftp packet into sftp->read_packet in non-blocking mode
 *
 * Unlike sftp_packet_read(), this keeps a partially received packet until the
 * rest arrives. Only used while sftp->nonblocking is set.
 *
 * @param sftp           The sftp session.
 * @param blocking       Whether to wait for the packet.
 *
 * @returns SSH_OK when a packet is in sftp->read_packet
 * @returns SSH_AGAIN when no complete packet has arrived yet (or the session
 *          timeout expired in blocking mode)
 * @returns SSH_ERROR on error with the sftp and ssh errors set
 */
int sftp_nonblocking_packet_read(sftp_session sftp, bool blocking);

/**
 * @brief Get the request id for an operation that may return SSH_AGAIN
 *
 * Replaces sftp_get_new_id(). If @p op on @p object returned SSH_AGAIN
 * before, this is the id of the request it already sent; otherwise a new id.
 *
 * @param sftp           The sftp session.
 * @param op             The calling operation.
 * @param object         The sftp_file or sftp_dir it works on, or NULL.
 * @param id             Pointer to store the id.
 *
 * @returns SSH_OK on success
 * @returns SSH_ERROR on error, including when another operation is in
 *          progress, with the sftp and ssh errors set
 */
int sftp_request_id(sftp_session sftp,
                    enum sftp_request_op op,
                    const void *object,
                    uint32_t *id);

/**
 * @brief Send the request of an operation that may return SSH_AGAIN
 *
 * Replaces sftp_packet_write(). Does nothing if an earlier call of the same
 * operation has already sent the request.
 *
 * @returns The value of sftp_packet_write(), 0 if nothing had to be sent
 */
int sftp_request_send(sftp_session sftp,
                      uint32_t id,
                      uint8_t type,
                      ssh_buffer payload);

/**
 * @brief Wait for the reply of an operation that may return SSH_AGAIN
 *
 * Replaces sftp_recv_response_msg(). When it returns anything other than
 * SSH_AGAIN, the operation is no longer in progress; its data can then be
 * taken with sftp_request_take_data().
 */
int sftp_request_wait(sftp_session sftp,
                      uint32_t id,
                      bool blocking,
                      sftp_message *msg);

/* Whether the request with @p id was sent by an earlier call */
bool sftp_request_is_sent(sftp_session sftp, uint32_t id);

/*
 * The stage of the operation in progress if it is @p op, 0 if there is none or
 * another operation is in progress
 */
int sftp_request_stage(sftp_session sftp, enum sftp_request_op op);

/* The data of the operation in progress, still owned by the request */
void *sftp_request_data(sftp_session sftp);

/*
 * Take the data of the last request, once its operation has finished or
 * failed. The caller owns it from then on. NULL if there is none.
 */
void *sftp_request_take_data(sftp_session sftp);

/*
 * Set the stage and data of the next request created by sftp_request_id().
 * The request owns @p data from then on, until sftp_request_take_data(); if
 * no request takes it, it is freed with @p data_free. Outside non-blocking
 * mode it is freed at once.
 */
void sftp_request_next_stage(sftp_session sftp,
                             int stage,
                             void *data,
                             void (*data_free)(void *data));

/*
 * Mark a request without id as sent (the SSH_FXP_INIT packet), so that the
 * operation is in progress.
 */
void sftp_request_mark_sent(sftp_session sftp,
                            enum sftp_request_op op,
                            int stage);

/* End the operation in progress; its data is kept, see
 * sftp_request_take_data() */
void sftp_request_done(sftp_session sftp);

#ifdef __cplusplus
}
#endif

#endif /* SFTP_PRIV_H */
