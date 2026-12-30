/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <systemd/sd-event.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PD_KEY_ID_SIZE 32U
#define PD_KEY_DATA_MAX 65536U

typedef enum pd_key_availability {
        PD_KEY_UNKNOWN,
        PD_KEY_READY,
        PD_KEY_SETUP_REQUIRED,
        PD_KEY_UNAVAILABLE,
} pd_key_availability;

typedef struct pd_key_request pd_key_request;

typedef struct pd_key_result {
        pd_key_availability availability;
        const uint8_t *key_id;
        const void *data;
        size_t size;
} pd_key_result;

typedef void (*pd_key_callback_t)(pd_key_request *request, int status, const pd_key_result *result, void *userdata);

int pd_key_get_availability(const char *operation, pd_key_availability *ret);
int pd_key_create(const char *label, uint8_t ret_id[PD_KEY_ID_SIZE], void **ret_public, size_t *ret_size);
int pd_key_sign(const uint8_t id[PD_KEY_ID_SIZE], const void *data, size_t size, void **ret_signature, size_t *ret_size);
int pd_key_signed_data(const uint8_t id[PD_KEY_ID_SIZE], const void *data, size_t size, void **ret_data, size_t *ret_size);

int pd_key_get_availability_async(sd_event *event, pd_key_request **ret, const char *operation,
                                  pd_key_callback_t callback, void *userdata);
int pd_key_create_async(sd_event *event, pd_key_request **ret, const char *label,
                        pd_key_callback_t callback, void *userdata);
int pd_key_sign_async(sd_event *event, pd_key_request **ret, const uint8_t id[PD_KEY_ID_SIZE],
                      const void *data, size_t size, pd_key_callback_t callback, void *userdata);

int pd_key_request_cancel(pd_key_request *request);
pd_key_request* pd_key_request_unref(pd_key_request *request);

#ifdef __cplusplus
}
#endif
