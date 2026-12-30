/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stddef.h>
#include <sys/types.h>

int packet_send(int fd, const void *data, size_t size, int pass);
int packet_receive(int fd, void *data, size_t size, int *ret_fd, uid_t sender);
int packet_connect(const char *path);
