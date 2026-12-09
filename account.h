#ifndef ACCOUNT_H
#define ACCOUNT_H

#include "cgit.h"

#define ACCOUNT_MIN_PASSWORD_LENGTH 8
#define ACCOUNT_MAX_PASSWORD_LENGTH 128
#define ACCOUNT_MAX_EMAIL_LENGTH 254
#define ACCOUNT_MIN_USERNAME_LENGTH 2
#define ACCOUNT_MAX_USERNAME_LENGTH 32

extern int cgit_account_session_cookie_present(void);
extern void cgit_account_load(void);
extern int cgit_account_signed_in(void);
extern int cgit_account_set_site_admin(const char *email, int is_site_admin);

extern int cgit_account_email_is_valid(const char *email);
extern int cgit_account_username_is_valid(const char *username);
extern char *cgit_account_display_name(sqlite3_int64 user_id, const char *username);
extern char *cgit_account_hash_password(const char *password);
extern int cgit_account_password_matches(const char *password_hash, const char *password);

extern char *cgit_account_start_session(sqlite3_int64 user_id);
extern char *cgit_account_end_session(void);

extern int cgit_account_csrf_matches(const char *submitted);
extern void cgit_account_print_csrf_field(void);

extern void cgit_account_redirect(const char *encoded_location, const char *set_cookie);

#endif /* ACCOUNT_H */
