#ifndef FORM_H
#define FORM_H

#include "cgit.h"

extern int cgit_request_is_post(void);
extern int cgit_form_read(struct string_list *fields);
extern const char *cgit_form_get(const struct string_list *fields, const char *name);
extern void cgit_form_clear(struct string_list *fields);

extern int cgit_form_passes_turnstile(const struct string_list *fields, const char *action);
extern int cgit_form_passes_csrf(const struct string_list *fields);
extern char *cgit_form_trimmed(const struct string_list *fields, const char *name);
extern int cgit_form_is_plain_single_line(const char *text);

extern void cgit_form_open(const char *location, const char *class);
extern void cgit_form_print_input(const char *label, const char *name, const char *type,
				  const char *value, int max_length,
				  const char *autocomplete, int required);
extern void cgit_form_print_textarea(const char *label, const char *name,
				     const char *value, int max_length, int required);
extern void cgit_form_print_submit(const char *label, const char *turnstile_action);
extern void cgit_form_print_unavailable(void);
extern void cgit_form_set_status(int status);

#endif /* FORM_H */
