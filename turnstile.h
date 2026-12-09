#ifndef TURNSTILE_H
#define TURNSTILE_H

extern int cgit_turnstile_configured(void);
extern void cgit_turnstile_print_widget(const char *action);
extern int cgit_turnstile_verify(const char *token, const char *action);

#endif /* TURNSTILE_H */
