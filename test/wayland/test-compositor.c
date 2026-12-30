/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "xdg-shell-server-protocol.h"

#undef NDEBUG
#include <assert.h>
#include <cairo.h>
#include <linux/input-event-codes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <xkbcommon/xkbcommon.h>

/* One xdg_toplevel, one keyboard and shared memory buffers. */
static struct wl_display *display;
static struct wl_resource *surface, *xdg, *window, *keyboard, *output;
static cairo_surface_t *frame;
static bool configured, notify;
static uint32_t pending;
static int scale = 1;
static int min_width, min_height, max_width, max_height;

static uint32_t milliseconds(void) {
        struct timespec ts;

        assert(clock_gettime(CLOCK_MONOTONIC, &ts) >= 0);
        return (uint32_t) (ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

static void destroy(struct wl_resource *resource) {
        struct wl_resource **slot = wl_resource_get_user_data(resource);

        if (slot && *slot == resource)
                *slot = NULL;
        if (slot == &window) {
                min_width = min_height = max_width = max_height = 0;
                configured = false;
                notify = false;
                pending = 0;
                if (frame) {
                        cairo_surface_destroy(frame);
                        frame = NULL;
                        puts("closed");
                }
        }
}

static void keymap(void) {
        struct xkb_context *ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        const struct xkb_rule_names names = { .layout = "us" };
        struct xkb_keymap *map;
        int fd;
        char *text;
        size_t n;

        assert(ctx);
        map = xkb_keymap_new_from_names(ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
        assert(map);
        text = xkb_keymap_get_as_string(map, XKB_KEYMAP_FORMAT_TEXT_V1);
        assert(text);
        n = strlen(text) + 1;
        fd = memfd_create("keymap", MFD_CLOEXEC);
        assert(fd >= 0 && write(fd, text, n) == (ssize_t) n);
        wl_keyboard_send_keymap(keyboard, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd, n);
        close(fd);
        free(text);
        xkb_keymap_unref(map);
        xkb_context_unref(ctx);
}

static void configure(void) {
        uint32_t active = XDG_TOPLEVEL_STATE_ACTIVATED;
        struct wl_array states = { .size = sizeof active, .data = &active };

        assert(output && keyboard);
        wl_surface_send_enter(surface, output);
        xdg_toplevel_send_configure(window, 0, 0, &states);
        xdg_surface_send_configure(xdg, wl_display_next_serial(display));
        configured = true;
}

static void commit(struct wl_resource *resource) {
        struct wl_shm_buffer *buf = wl_shm_buffer_get(resource);
        bool first = !frame;
        int w, h, stride;

        assert(buf);
        assert(min_width > 0 && min_height > 0);
        assert(min_width == max_width && min_height == max_height);
        w = wl_shm_buffer_get_width(buf);
        h = wl_shm_buffer_get_height(buf);
        stride = wl_shm_buffer_get_stride(buf);
        assert(w > 0 && h > 0 && w <= 4096 && h <= 4096 && stride >= w*4 && stride <= 65536);
        if (frame)
                cairo_surface_destroy(frame);
        frame = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, w, h);
        assert(cairo_surface_status(frame) == CAIRO_STATUS_SUCCESS);
        wl_shm_buffer_begin_access(buf);
        for (int i = 0; i < h; i++)
                memcpy(cairo_image_surface_get_data(frame) + i*cairo_image_surface_get_stride(frame),
                       wl_shm_buffer_get_data(buf) + i*stride, w*4);
        wl_shm_buffer_end_access(buf);
        wl_buffer_send_release(resource);
        cairo_surface_mark_dirty(frame);

        if (first) {
                struct wl_array keys = {};
                uint32_t serial = wl_display_next_serial(display);

                wl_keyboard_send_enter(keyboard, serial, surface, &keys);
                wl_keyboard_send_modifiers(keyboard, serial, 0, 0, 0, 0);
                puts("open");
        } else if (notify) {
                notify = false;
                puts("changed");
        }
}

static struct wl_resource *create(struct wl_client *client, const struct wl_interface *interface,
                                  uint32_t version, uint32_t id, struct wl_resource **slot);

static int dispatch(const void *implementation, void *target, uint32_t opcode,
                    const struct wl_message *message, union wl_argument *args) {
        struct wl_client *client = wl_resource_get_client(target);
        const char *name = message->name;
        uint32_t version = wl_resource_get_version(target);

        /* The prompt does not publish clipboard data. */
        assert(strcmp(name, "create_data_source") != 0);
        if (strcmp(name, "destroy") == 0 || strcmp(name, "release") == 0)
                wl_resource_destroy(target);
        else if (target == window && strcmp(name, "set_min_size") == 0) {
                min_width = args[0].i;
                min_height = args[1].i;
        } else if (target == window && strcmp(name, "set_max_size") == 0) {
                max_width = args[0].i;
                max_height = args[1].i;
        }
        else if (strcmp(name, "create_surface") == 0)
                create(client, &wl_surface_interface, version, args[0].n, NULL);
        else if (strcmp(name, "create_region") == 0)
                create(client, &wl_region_interface, 1, args[0].n, NULL);
        else if (strcmp(name, "get_xdg_surface") == 0) {
                assert(!window);
                surface = (struct wl_resource*) args[1].o;
                create(client, &xdg_surface_interface, version, args[0].n, &xdg);
        } else if (strcmp(name, "get_toplevel") == 0)
                create(client, &xdg_toplevel_interface, version, args[0].n, &window);
        else if (strcmp(name, "get_keyboard") == 0) {
                create(client, &wl_keyboard_interface, version, args[0].n, &keyboard);
                keymap();
                wl_keyboard_send_repeat_info(keyboard, 0, 0);
        } else if (strcmp(name, "get_data_device") == 0)
                create(client, &wl_data_device_interface, version, args[0].n, NULL);
        else if (strcmp(name, "frame") == 0) {
                struct wl_resource *callback = create(client, &wl_callback_interface, 1, args[0].n, NULL);

                wl_callback_send_done(callback, milliseconds());
                wl_resource_destroy(callback);
        } else if (target == surface && window && strcmp(name, "commit") == 0) {
                if (!configured)
                        configure();
                else if (pending) {
                        struct wl_resource *buffer = wl_client_get_object(client, pending);
                        if (buffer)
                                commit(buffer);
                        pending = 0;
                }
        } else if (target == surface && window && strcmp(name, "attach") == 0)
                pending = args[0].o ? wl_resource_get_id((struct wl_resource*) args[0].o) : 0;
        return 0;
}

static struct wl_resource *create(struct wl_client *client, const struct wl_interface *interface,
                                  uint32_t version, uint32_t id, struct wl_resource **slot) {
        struct wl_resource *resource = wl_resource_create(client, interface, version, id);

        assert(resource);
        if (slot)
                *slot = resource;
        wl_resource_set_dispatcher(resource, dispatch, interface, slot, destroy);
        return resource;
}

static void bind_global(struct wl_client *client, void *data, uint32_t version, uint32_t id) {
        const struct wl_interface *interface = data;
        struct wl_resource *resource;

        resource = create(client, interface, version, id, interface == &wl_output_interface ? &output : NULL);
        if (interface == &wl_seat_interface) {
                wl_seat_send_name(resource, "seat0");
                wl_seat_send_capabilities(resource, WL_SEAT_CAPABILITY_KEYBOARD);
        } else if (interface == &wl_output_interface) {
                wl_output_send_geometry(resource, 0, 0, 508, 286, WL_OUTPUT_SUBPIXEL_UNKNOWN,
                                        "Test", "Headless", WL_OUTPUT_TRANSFORM_NORMAL);
                wl_output_send_mode(resource, WL_OUTPUT_MODE_CURRENT, 1920, 1080, 60000);
                wl_output_send_scale(resource, scale);
                wl_output_send_done(resource);
        }
}

static int control(int fd, uint32_t mask, void *userdata) {
        char buf[256];
        ssize_t n = read(fd, buf, sizeof buf);

        if (n <= 0) {
                wl_display_terminate(display);
                return 0;
        }
        if (n == 1 && (buf[0] == '+' || buf[0] == '-')) {
                assert(!window);
                scale = buf[0] == '+' ? 2 : 1;
                puts("scaled");
                return 0;
        }
        assert(window && keyboard && frame);
        for (ssize_t i = 0; i < n; i++) {
                unsigned key;

                switch (buf[i]) {
                case '\n': continue;
                case '\r': key = KEY_ENTER; break;
                case '\t': key = KEY_TAB; break;
                case '<':
                        wl_keyboard_send_modifiers(keyboard, wl_display_next_serial(display), 1, 0, 0, 0);
                        key = KEY_TAB;
                        break;
                case ' ': key = KEY_SPACE; break;
                case '!': key = KEY_ESC; break;
                case '#': key = KEY_BACKSPACE; break;
                case 'c':
                        wl_keyboard_send_modifiers(keyboard, wl_display_next_serial(display), 4, 0, 0, 0);
                        key = KEY_C;
                        break;
                case '?': notify = true; continue;
                case 'x': xdg_toplevel_send_close(window); continue;
                case '@':
                        assert(cairo_surface_write_to_png(frame, "frame.png") == CAIRO_STATUS_SUCCESS);
                        puts("saved");
                        continue;
                default:
                        assert(buf[i] >= '0' && buf[i] <= '9');
                        key = buf[i] == '0' ? KEY_0 : KEY_1 + buf[i] - '1';
                }
                wl_keyboard_send_key(keyboard, wl_display_next_serial(display), milliseconds(), key, WL_KEYBOARD_KEY_STATE_PRESSED);
                wl_keyboard_send_key(keyboard, wl_display_next_serial(display), milliseconds(), key, WL_KEYBOARD_KEY_STATE_RELEASED);
                if (buf[i] == 'c' || buf[i] == '<')
                        wl_keyboard_send_modifiers(keyboard, wl_display_next_serial(display), 0, 0, 0, 0);
        }
        explicit_bzero(buf, sizeof buf);
        return 0;
}

int main(int argc, char **argv) {
        struct wl_event_source *input;

        if (argc != 2 || !*argv[1] || strchr(argv[1], '/'))
                return EXIT_FAILURE;
        setbuf(stdout, NULL);
        display = wl_display_create();
        assert(display && wl_display_init_shm(display) == 0);
        assert(wl_global_create(display, &wl_compositor_interface, 4, (void*) &wl_compositor_interface, bind_global));
        assert(wl_global_create(display, &wl_seat_interface, 5, (void*) &wl_seat_interface, bind_global));
        assert(wl_global_create(display, &wl_output_interface, 3, (void*) &wl_output_interface, bind_global));
        assert(wl_global_create(display, &wl_data_device_manager_interface, 3, (void*) &wl_data_device_manager_interface, bind_global));
        assert(wl_global_create(display, &xdg_wm_base_interface, 3, (void*) &xdg_wm_base_interface, bind_global));
        assert(wl_display_add_socket(display, argv[1]) == 0);
        input = wl_event_loop_add_fd(wl_display_get_event_loop(display), STDIN_FILENO, WL_EVENT_READABLE, control, NULL);
        assert(input);
        puts("ready");
        wl_display_run(display);
        wl_event_source_remove(input);
        wl_display_destroy_clients(display);
        wl_display_destroy(display);
        return EXIT_SUCCESS;
}
