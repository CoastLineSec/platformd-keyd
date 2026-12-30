/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "prompt.h"

int broker_start(Manager *m, int listener, uid_t service_uid, uid_t prompt_uid);
void broker_stop(Manager *m);
void broker_forget(Manager *m, uint64_t session);
bool broker_available(Manager *m, const Session *s);
int broker_request(Manager *m, const Operation *o);
int broker_connect(Manager *m, const Operation *o, int channel, const uint8_t commitment[32]);
bool broker_ready(Manager *m, int fd);
int broker_receive(Manager *m, int fd, const Operation *o, const uint8_t commitment[32], PromptDecision *reply);
int broker_result(int fd, const Operation *o, const uint8_t commitment[32], unsigned result);
