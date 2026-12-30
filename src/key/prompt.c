/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "prompt.h"
#include "packet.h"

#include <errno.h>
#include <locale.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <glib/gi18n.h>
#include <glib-unix.h>
#include <gtk/gtk.h>

enum { CURRENT, NEW, REPEAT, N_FIELDS };

typedef struct Pins {
        char field[N_FIELDS][PIN_MAX + 1];
} Pins;

typedef struct Prompt {
        const PromptRequest *request;
        int fd, timer;
        GtkWindow *window;
        GtkWidget *scroll, *input, *message, *buttons, *field[N_FIELDS];
        Pins *pins;
        guint watch;
        bool overflow[N_FIELDS], submitted, processing, done;
} Prompt;

static const char *const actions[] = {
        [ACTION_SIGN]   = N_("Sign data"),
        [ACTION_CREATE] = N_("Create signing key"),
        [ACTION_STATE]  = N_("Show account status"),
        [ACTION_ENROLL] = N_("Set PIN"),
        [ACTION_CHANGE] = N_("Change PIN"),
        [ACTION_LIST]   = N_("List signing keys"),
        [ACTION_REMOVE] = N_("Remove signing key"),
        [ACTION_RESET]  = N_("Reset account"),
};

static GtkWidget* label(const char *text) {
        GtkWidget *w = gtk_label_new(text);

        gtk_label_set_xalign(GTK_LABEL(w), 0);
        gtk_label_set_wrap(GTK_LABEL(w), true);
        gtk_label_set_wrap_mode(GTK_LABEL(w), PANGO_WRAP_WORD_CHAR);
        gtk_label_set_max_width_chars(GTK_LABEL(w), 44);
        return w;
}

static void row(GtkGrid *grid, int index, const char *title, const char *text, bool monospace) {
        GtkWidget *name = label(title), *value = label(text);

        gtk_widget_set_valign(name, GTK_ALIGN_START);
        gtk_widget_set_hexpand(value, true);
        if (monospace)
                gtk_widget_add_css_class(value, "monospace");
        gtk_grid_attach(grid, name, 0, index, 1, 1);
        gtk_grid_attach(grid, value, 1, index, 1, 1);
}

static void describe(GtkBox *box, const PromptRequest *request) {
        GtkGrid *grid = GTK_GRID(gtk_grid_new());
        g_autofree char *account = g_strdup_printf(_("%s (UID %u)"), request->account, request->uid);
        char hex[66];
        int i = 0;

        gtk_box_append(box, label(_("Local application, identity unverified")));
        gtk_grid_set_column_spacing(grid, 18);
        gtk_grid_set_row_spacing(grid, 8);
        gtk_box_append(box, GTK_WIDGET(grid));
        row(grid, i++, _("Account"), account, false);
        if (request->action == ACTION_CREATE)
                row(grid, i++, _("Requested label"), request->label, false);
        if (request->action == ACTION_SIGN || request->action == ACTION_REMOVE) {
                if (request->damaged) {
                        g_autofree char *id = g_base64_encode(request->id, sizeof request->id);

                        row(grid, i++, _("Key ID"), id, true);
                        gtk_box_append(box, label(_("The key is damaged. Its label is unknown.")));
                } else {
                        for (size_t j = 0; j < 12; j++)
                                g_snprintf(hex + j*2, 3, "%02x", request->fingerprint[j]);
                        row(grid, i++, _("Key label"), request->label, false);
                        row(grid, i++, _("Fingerprint"), hex, true);
                }
        }
        if (request->action == ACTION_SIGN) {
                g_autofree char *size = g_strdup_printf(ngettext("%u byte", "%u bytes", request->size),
                                                        (unsigned) request->size);

                for (size_t j = 0; j < sizeof request->digest; j++)
                        g_snprintf(hex + j*2 + j/16, 3, "%02x", request->digest[j]);
                hex[32] = '\n';
                row(grid, i++, _("Data size"), size, false);
                row(grid, i++, _("SHA-256"), hex, true);
                gtk_box_append(box, label(_("The meaning of the data is unknown.")));
        }
        if (request->action == ACTION_CHANGE || request->action == ACTION_RESET) {
                g_autofree char *count = request->n_keys == UINT64_MAX ? g_strdup(_("Unknown")) :
                                         g_strdup_printf("%u", (unsigned) request->n_keys);

                row(grid, i++, _("Signing keys"), count, false);
                if (request->action == ACTION_RESET)
                        gtk_box_append(box, label(_("This removes the PIN and all signing keys.")));
        }
}

static void message(Prompt *p, const char *text, bool error) {
        gtk_label_set_text(GTK_LABEL(p->message), text ?: "");
        gtk_widget_set_visible(p->message, true);
        if (error)
                gtk_widget_add_css_class(p->message, "error");
        else
                gtk_widget_remove_css_class(p->message, "error");
#if GTK_CHECK_VERSION(4, 14, 0)
        if (text)
                gtk_accessible_announce(GTK_ACCESSIBLE(p->window), text, GTK_ACCESSIBLE_ANNOUNCEMENT_PRIORITY_HIGH);
#endif
}

static void cancel(Prompt *p) {
        if (!p->submitted && !p->done)
                (void) prompt_reply(p->fd, p->request, false, NULL, NULL);
        p->done = true;
}

static gboolean on_close(GtkWindow *window, Prompt *p) {
        cancel(p);
        return true;
}

static void update_field(Prompt *p, unsigned i) {
        char mask[3 * PIN_MAX + 1] = {};
        size_t n = strlen(p->pins->field[i]);

        /* Only the mask is passed to GTK. */
        for (size_t j = 0; j < n; j++)
                memcpy(mask + 3*j, "•", 3);
        gtk_label_set_text(GTK_LABEL(gtk_widget_get_first_child(p->field[i])), mask);
        gtk_widget_grab_focus(p->field[i]);
}

static bool check_field(Prompt *p, unsigned i) {
        if (!p->overflow[i] && pin_valid(p->pins->field[i]))
                return true;

        g_autofree char *text = g_strdup_printf(_("The PIN must contain %u to %u digits."), PIN_MIN, PIN_MAX);
        message(p, text, true);
        gtk_widget_grab_focus(p->field[i]);
        return false;
}

static void approve(Prompt *p) {
        int r;

        if (p->submitted || p->done)
                return;
        for (unsigned i = 0; i < N_FIELDS; i++)
                if (p->field[i] && !check_field(p, i))
                        return;
        if (p->field[NEW] && strcmp(p->pins->field[NEW], p->pins->field[REPEAT]) != 0) {
                explicit_bzero(p->pins->field[REPEAT], sizeof p->pins->field[REPEAT]);
                update_field(p, REPEAT);
                message(p, _("The PINs do not match."), true);
                return;
        }

        p->submitted = true;
        r = prompt_reply(p->fd, p->request, true,
                         p->field[CURRENT] ? p->pins->field[CURRENT] : NULL,
                         p->field[NEW] ? p->pins->field[NEW] : NULL);
        explicit_bzero(p->pins, sizeof *p->pins);
        if (r < 0) {
                p->done = true;
                return;
        }
        gtk_widget_set_visible(p->input, false);
        gtk_widget_set_visible(p->buttons, false);
        gtk_widget_set_vexpand(p->scroll, false);
        gtk_widget_set_vexpand(p->message, true);
        gtk_widget_add_css_class(p->message, "title-3");
        gtk_label_set_xalign(GTK_LABEL(p->message), 0.5);
        message(p, _("Waiting for the key service…"), false);
}

static void focus_next(Prompt *p, GtkWidget *focus, bool backwards) {
        GtkWidget *order[N_FIELDS + 2];
        unsigned n = 0;

        /* GtkBox delegates keyboard focus to its children. The PIN mask is not focusable. */
        for (unsigned i = 0; i < N_FIELDS; i++)
                if (p->field[i])
                        order[n++] = p->field[i];
        order[n++] = gtk_widget_get_first_child(p->buttons);
        order[n++] = gtk_widget_get_last_child(p->buttons);

        for (unsigned i = 0; i < n; i++)
                if (order[i] == focus) {
                        gtk_widget_grab_focus(order[backwards ? (i + n - 1) % n : (i + 1) % n]);
                        return;
                }
        gtk_widget_grab_focus(order[backwards ? n - 1 : 0]);
}

static gboolean on_key(GtkEventControllerKey *controller, guint key, guint code, GdkModifierType state, Prompt *p) {
        bool enter = key == GDK_KEY_Return || key == GDK_KEY_KP_Enter || key == GDK_KEY_ISO_Enter;
        GtkWidget *focus = gtk_window_get_focus(p->window);
        unsigned i;

        if (key == GDK_KEY_Escape) {
                cancel(p);
                return true;
        }
        if (p->submitted || p->done)
                return true;
        if ((key == GDK_KEY_Tab || key == GDK_KEY_KP_Tab || key == GDK_KEY_ISO_Left_Tab) &&
            !(state & (GDK_CONTROL_MASK|GDK_ALT_MASK|GDK_SUPER_MASK|GDK_META_MASK))) {
                focus_next(p, focus, key == GDK_KEY_ISO_Left_Tab || (state & GDK_SHIFT_MASK));
                return true;
        }
        if (enter && (p->request->action == ACTION_REMOVE || p->request->action == ACTION_RESET)) {
                if (focus == gtk_widget_get_first_child(p->buttons))
                        cancel(p);
                return true;
        }
        for (i = 0; i < N_FIELDS; i++)
                if (p->field[i] && p->field[i] == focus)
                        break;
        if (i == N_FIELDS)
                return false;

        char *pin = p->pins->field[i];
        size_t n = strlen(pin);
        gunichar c = gdk_keyval_to_unicode(key);
        if ((state & GDK_CONTROL_MASK) && key == GDK_KEY_u) {
                explicit_bzero(pin, PIN_MAX + 1);
                p->overflow[i] = false;
        } else if (state & (GDK_CONTROL_MASK|GDK_ALT_MASK|GDK_SUPER_MASK|GDK_META_MASK))
                return false;
        else if (key == GDK_KEY_BackSpace) {
                if (!p->overflow[i] && n > 0)
                        pin[n-1] = 0;
                p->overflow[i] = false;
        } else if (c >= '0' && c <= '9') {
                if (n == PIN_MAX) {
                        p->overflow[i] = true;
                        (void) check_field(p, i);
                        return true;
                }
                pin[n] = (char) c;
        } else if (enter) {
                if (check_field(p, i)) {
                        if (i + 1 < N_FIELDS && p->field[i+1])
                                gtk_widget_grab_focus(p->field[i+1]);
                        else
                                approve(p);
                }
                return true;
        } else
                return false;

        message(p, NULL, false);
        update_field(p, i);
        return true;
}

static void on_click(GtkGestureClick *gesture, int presses, double x, double y, GtkWidget *widget) {
        gtk_widget_grab_focus(widget);
}

static void add_field(Prompt *p, unsigned i, const char *name) {
        GtkGesture *gesture = gtk_gesture_click_new();
        GtkWidget *w = g_object_new(GTK_TYPE_BOX, "accessible-role", GTK_ACCESSIBLE_ROLE_TEXT_BOX, NULL);
        GtkWidget *mask = gtk_label_new(NULL);

        gtk_widget_set_focusable(w, true);
        gtk_widget_add_css_class(w, "pin");
        gtk_label_set_xalign(GTK_LABEL(mask), 0);
        gtk_label_set_ellipsize(GTK_LABEL(mask), PANGO_ELLIPSIZE_START);
        gtk_box_append(GTK_BOX(w), mask);
        gtk_accessible_update_property(GTK_ACCESSIBLE(w), GTK_ACCESSIBLE_PROPERTY_LABEL, name, -1);
        g_signal_connect(gesture, "pressed", G_CALLBACK(on_click), w);
        gtk_widget_add_controller(w, GTK_EVENT_CONTROLLER(gesture));
        gtk_box_append(GTK_BOX(p->input), label(name));
        gtk_box_append(GTK_BOX(p->input), w);
        p->field[i] = w;
}

static void build_window(Prompt *p) {
        const PromptRequest *r = p->request;
        bool destructive = r->action == ACTION_REMOVE || r->action == ACTION_RESET;
        const char *action = _(actions[r->action]);
        GtkEventController *keys = gtk_event_controller_key_new();
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
        GtkWidget *body = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
        GtkWidget *confirm = gtk_button_new_with_label(action);
        GtkWidget *dismiss = gtk_button_new_with_label(_("Cancel"));
        GtkCssProvider *provider = gtk_css_provider_new();
        const char *style =
                ".pin { padding: 8px; border: 1px solid currentColor; border-radius: 5px; }"
                ".pin:focus { outline: 2px solid currentColor; outline-offset: 1px; }"
                "button:focus { outline: 2px solid currentColor; outline-offset: -4px; }";

#if GTK_CHECK_VERSION(4, 12, 0)
        gtk_css_provider_load_from_string(provider, style);
#else
        gtk_css_provider_load_from_data(provider, style, -1);
#endif
        gtk_style_context_add_provider_for_display(gdk_display_get_default(), GTK_STYLE_PROVIDER(provider),
                                                   GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
        g_object_unref(provider);

        p->window = GTK_WINDOW(gtk_window_new());
        gtk_window_set_title(p->window, action);
        gtk_window_set_resizable(p->window, false);
        gtk_window_set_default_size(p->window, 460, -1);
        gtk_window_set_child(p->window, content);
        g_signal_connect(p->window, "close-request", G_CALLBACK(on_close), p);
        gtk_event_controller_set_propagation_phase(keys, GTK_PHASE_CAPTURE);
        g_signal_connect(keys, "key-pressed", G_CALLBACK(on_key), p);
        gtk_widget_add_controller(GTK_WIDGET(p->window), keys);

        gtk_widget_set_margin_start(content, 20);
        gtk_widget_set_margin_end(content, 20);
        gtk_widget_set_margin_top(content, 20);
        gtk_widget_set_margin_bottom(content, 20);
        p->scroll = gtk_scrolled_window_new();
        gtk_widget_set_focusable(p->scroll, false);
        gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(p->scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
        gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(p->scroll), 530);
        gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(p->scroll), true);
        gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(p->scroll), body);
        gtk_widget_set_vexpand(p->scroll, true);
        gtk_widget_set_margin_start(body, 4);
        gtk_widget_set_margin_end(body, 4);
        gtk_widget_set_margin_bottom(body, 4);
        gtk_box_append(GTK_BOX(content), p->scroll);
        describe(GTK_BOX(body), r);

        p->input = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        if (r->action == ACTION_CREATE || r->action == ACTION_SIGN || r->action == ACTION_CHANGE)
                add_field(p, CURRENT, r->action == ACTION_CHANGE ? _("Current PIN") : _("PIN"));
        if (r->action == ACTION_CHANGE || r->action == ACTION_ENROLL) {
                add_field(p, NEW, _("New PIN"));
                add_field(p, REPEAT, _("Repeat new PIN"));
        }
        gtk_box_append(GTK_BOX(body), p->input);
        p->message = label("");
        gtk_widget_set_visible(p->message, !!gtk_widget_get_first_child(p->input));
        gtk_box_append(GTK_BOX(content), p->message);

        p->buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        gtk_widget_set_halign(p->buttons, GTK_ALIGN_END);
        gtk_widget_add_css_class(confirm, destructive ? "destructive-action" : "suggested-action");
        g_signal_connect_swapped(confirm, "clicked", G_CALLBACK(approve), p);
        g_signal_connect_swapped(dismiss, "clicked", G_CALLBACK(cancel), p);
        gtk_box_append(GTK_BOX(p->buttons), dismiss);
        gtk_box_append(GTK_BOX(p->buttons), confirm);
        gtk_box_append(GTK_BOX(content), p->buttons);
}

static gboolean on_timeout(int fd, GIOCondition events, gpointer userdata) {
        Prompt *p = userdata;

        p->done = true;
        return G_SOURCE_CONTINUE;
}

static gboolean on_result(int fd, GIOCondition events, gpointer userdata) {
        Prompt *p = userdata;
        int r;

        if (p->done || !p->submitted || !(events & G_IO_IN))
                goto finish;
        r = prompt_result(fd, p->request);
        if (r == PROMPT_PROCESSING && p->request->action == ACTION_CHANGE && !p->processing) {
                p->processing = true;
                if (timerfd_settime(p->timer, 0, &(struct itimerspec) { .it_value.tv_sec = 600 }, NULL) < 0)
                        goto finish;
                return G_SOURCE_CONTINUE;
        }
        switch (r) {
        case PROMPT_SUCCESS:
                message(p, _("Operation completed."), false);
                break;
        case PROMPT_INCORRECT:
                message(p, _("Incorrect PIN."), true);
                break;
        case PROMPT_LOCKED:
                message(p, _("TPM locked out."), true);
                break;
        case PROMPT_FAILED:
                message(p, _("Operation failed."), true);
                break;
        default:
                goto finish;
        }
        if (timerfd_settime(p->timer, 0, &(struct itimerspec) {
                        .it_value = r == PROMPT_SUCCESS ? (struct timespec) { 1, 500000000 } : (struct timespec) { 3, 0 },
                }, NULL) < 0)
                goto finish;
        p->watch = 0;
        return G_SOURCE_REMOVE;
finish:
        p->done = true;
        return G_SOURCE_CONTINUE;
}

int prompt_run(int fd, const PromptRequest *request) {
        Prompt p = { .request = request, .fd = fd };
        struct itimerspec timer = {
                .it_value.tv_sec = request->deadline / 1000000,
                .it_value.tv_nsec = request->deadline % 1000000 * 1000,
        };
        guint timeout;
        int r;

        if (request->action >= G_N_ELEMENTS(actions) || request->deadline == 0 || !getenv("WAYLAND_SOCKET"))
                return -EINVAL;
        p.timer = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC|TFD_NONBLOCK);
        if (p.timer < 0)
                return -errno;
        p.pins = mmap(NULL, sizeof *p.pins, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (p.pins == MAP_FAILED || mlock(p.pins, sizeof *p.pins) < 0 ||
            madvise(p.pins, sizeof *p.pins, MADV_DONTDUMP) < 0 ||
            madvise(p.pins, sizeof *p.pins, MADV_DONTFORK) < 0 ||
            timerfd_settime(p.timer, TFD_TIMER_ABSTIME, &timer, NULL) < 0) {
                r = -errno;
                goto finish;
        }

        setlocale(LC_ALL, "");
        bindtextdomain("platformd-keyd", LOCALEDIR);
        bind_textdomain_codeset("platformd-keyd", "UTF-8");
        textdomain("platformd-keyd");
        g_set_prgname("platformd-key-prompt");
        gdk_set_allowed_backends("wayland");
        if (!gtk_init_check() || packet_send(fd, &request->version, sizeof request->version, -1) < 0) {
                r = -ENXIO;
                goto finish;
        }
        build_window(&p);
        timeout = g_unix_fd_add_full(G_PRIORITY_HIGH, p.timer, G_IO_IN, on_timeout, &p, NULL);
        p.watch = g_unix_fd_add_full(G_PRIORITY_HIGH, fd, G_IO_IN|G_IO_HUP|G_IO_ERR, on_result, &p, NULL);
        gtk_window_present(p.window);
        gtk_widget_grab_focus(p.field[CURRENT] ?: p.field[NEW] ?: gtk_widget_get_first_child(p.buttons));
        while (!p.done)
                g_main_context_iteration(NULL, true);
        if (p.watch)
                g_source_remove(p.watch);
        g_source_remove(timeout);
        gtk_window_destroy(p.window);
        r = 0;
finish:
        if (p.pins != MAP_FAILED) {
                explicit_bzero(p.pins, sizeof *p.pins);
                munmap(p.pins, sizeof *p.pins);
        }
        close(p.timer);
        return r;
}
