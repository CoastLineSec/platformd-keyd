/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "keyd.h"
#include "pin.h"

#define PROMPT_VERSION 1U
#define PROMPT_SOCKET "/run/platformd-keyd/prompt"
#define PROMPT_USER "platformd-key-prompt"
#define AGENT_SOCKET "/run/platformd-keyd/agent"

typedef struct PromptRequest {
        uint32_t version, action, uid, damaged;
        uint64_t deadline, n_keys, size;
        uint8_t nonce[32], commitment[32], id[32], digest[32], fingerprint[32];
        char account[257], label[97];
        uint8_t reserved[6];
} PromptRequest;

typedef struct PromptDecision {
        uint32_t version;
        uint8_t nonce[32];
        Decision decision;
        uint8_t reserved;
} PromptDecision;

enum {
        PROMPT_SUCCESS,
        PROMPT_INCORRECT,
        PROMPT_LOCKED,
        PROMPT_FAILED,
        PROMPT_PROCESSING,
};

typedef struct PromptResult {
        uint32_t version, result;
        uint8_t nonce[32], commitment[32];
} PromptResult;

int prompt_run(int fd, const PromptRequest *request);
int prompt_reply(int fd, const PromptRequest *request, bool approve, const char *pin, const char *new_pin);
int prompt_result(int fd, const PromptRequest *request);
