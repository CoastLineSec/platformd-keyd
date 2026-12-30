/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "prompt.h"
#include "packet.h"

#include <errno.h>
#include <sys/mman.h>

_Static_assert(sizeof(PromptRequest) == 560, "Unexpected request size");
_Static_assert(sizeof(PromptDecision) == 136, "Unexpected decision size");
_Static_assert(sizeof(PromptResult) == 72, "Unexpected result size");

int prompt_reply(int fd, const PromptRequest *request, bool approve, const char *pin, const char *new_pin) {
        PromptDecision reply = { .version = PROMPT_VERSION, .decision.approve = approve };
        int r;

        if ((pin && !pin_valid(pin)) || (new_pin && !pin_valid(new_pin)) || (!approve && (pin || new_pin)))
                return -EINVAL;
        if (mlock(&reply, sizeof reply) < 0)
                return -errno;
        memcpy(reply.nonce, request->nonce, sizeof reply.nonce);
        memcpy(reply.decision.commitment, request->commitment, sizeof reply.decision.commitment);
        if (pin)
                strcpy(reply.decision.pin, pin);
        if (new_pin)
                strcpy(reply.decision.new_pin, new_pin);
        r = packet_send(fd, &reply, sizeof reply, -1);
        explicit_bzero(&reply, sizeof reply);
        munlock(&reply, sizeof reply);
        return r;
}

int prompt_result(int fd, const PromptRequest *request) {
        PromptResult result;
        int r;

        r = packet_receive(fd, &result, sizeof result, NULL, (uid_t) -1);
        if (r < 0)
                return r;
        if (result.version != PROMPT_VERSION || result.result > PROMPT_PROCESSING ||
            memcmp(result.nonce, request->nonce, sizeof result.nonce) != 0 ||
            memcmp(result.commitment, request->commitment, sizeof result.commitment) != 0)
                return -EBADMSG;
        return (int) result.result;
}
