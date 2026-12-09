/* ui-account.c: sign-in, registration and sign-out pages
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "ui-account.h"
#include "account.h"
#include "db.h"
#include "form.h"
#include "html.h"
#include "ratelimit.h"
#include "turnstile.h"
#include "ui-shared.h"

#define SIGN_IN_WINDOW_SECONDS (15 * 60)
#define SIGN_IN_FAILURES_PER_EMAIL 10
#define SIGN_IN_FAILURES_PER_ADDRESS 30
#define REGISTER_WINDOW_SECONDS (60 * 60)
#define REGISTRATIONS_PER_ADDRESS 5

struct account_form_copy {
	const char *page;
	const char *title;
	int asks_for_username;
	const char *password_label;
	const char *password_autocomplete;
	const char *button;
	const char *other_prompt;
	const char *other_page;
	const char *other_link;
};

struct account_form_values {
	char *email;
	char *username;
};

static const struct account_form_copy sign_in_copy = {
	"signin", "Sign in", 0, "Password", "current-password", "Sign in",
	"No account yet?", "register", "Register",
};

static const struct account_form_copy register_copy = {
	"register", "Register", 1, "Password (at least 8 characters)", "new-password",
	"Create account", "Already registered?", "signin", "Sign in",
};

static void print_account_form(const struct account_form_copy *copy, int status,
			       const char *error, const struct account_form_values *values)
{
	char *location;

	ctx.page.title = copy->title;
	if (status)
		cgit_form_set_status(status);
	cgit_print_layout_start();
	html("<div class='account-panel'>\n<h2>");
	html_txt(copy->title);
	html("</h2>\n");
	if (error)
		cgit_print_error("%s", error);
	if (!cgit_turnstile_configured() || !cgit_db()) {
		cgit_form_print_unavailable();
	} else {
		location = cgit_site_page_location(copy->page, NULL);
		cgit_form_open(location, "stacked-form");
		cgit_form_print_input("Email", "email", "email", values ? values->email : NULL,
				      ACCOUNT_MAX_EMAIL_LENGTH, "email", 1);
		if (copy->asks_for_username)
			cgit_form_print_input("Username (letters, digits, hyphens and underscores)",
					      "username", "text",
					      values ? values->username : NULL,
					      ACCOUNT_MAX_USERNAME_LENGTH, "username", 1);
		cgit_form_print_input(copy->password_label, "password", "password", NULL,
				      ACCOUNT_MAX_PASSWORD_LENGTH,
				      copy->password_autocomplete, 1);
		cgit_form_print_submit(copy->button, copy->page);
		html("</form>\n");
		free(location);
	}
	html("<p>");
	html_txt(copy->other_prompt);
	html(" ");
	cgit_site_page_link(copy->other_link, copy->other_page, NULL);
	html("</p>\n</div>\n");
	cgit_print_layout_end();
}

static void redirect_home(const char *set_cookie)
{
	char *location = cgit_site_page_location(NULL, NULL);

	cgit_account_redirect(location, set_cookie);
	free(location);
}

static char *address_bucket(const char *purpose)
{
	const char *address = cgit_client_address();

	return fmtalloc("%s-address:%s", purpose, address ? address : "unknown");
}

static char *email_bucket(const char *email)
{
	char *bucket = fmtalloc("signin-email:%s", email);
	char *cursor;

	for (cursor = bucket; *cursor; cursor++)
		*cursor = tolower(*cursor);
	return bucket;
}

static int find_user(const char *email, sqlite3_int64 *user_id, char **password_hash)
{
	sqlite3_stmt *statement;
	int found = 0;

	statement = cgit_db_prepare("SELECT id, password_hash FROM users WHERE email = ?1");
	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, email, -1, SQLITE_STATIC);
	if (sqlite3_step(statement) == SQLITE_ROW) {
		*user_id = sqlite3_column_int64(statement, 0);
		*password_hash = xstrdup((const char *)sqlite3_column_text(statement, 1));
		found = 1;
	}
	sqlite3_finalize(statement);
	return found;
}

static int username_is_taken(const char *username)
{
	sqlite3_stmt *statement;
	int taken;

	statement = cgit_db_prepare("SELECT 1 FROM users WHERE username = ?1");
	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, username, -1, SQLITE_STATIC);
	taken = sqlite3_step(statement) == SQLITE_ROW;
	sqlite3_finalize(statement);
	return taken;
}

static int create_user(const struct account_form_values *values, const char *password_hash,
		       sqlite3_int64 *user_id)
{
	sqlite3_stmt *statement;
	int result;

	statement = cgit_db_prepare(
		"INSERT INTO users (email, username, password_hash, created_at)"
		" VALUES (?1, ?2, ?3, ?4)");
	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, values->email, -1, SQLITE_STATIC);
	sqlite3_bind_text(statement, 2, values->username, -1, SQLITE_STATIC);
	sqlite3_bind_text(statement, 3, password_hash, -1, SQLITE_STATIC);
	sqlite3_bind_int64(statement, 4, time(NULL));
	result = cgit_db_step_done(statement);
	if (!result)
		*user_id = sqlite3_last_insert_rowid(cgit_db());
	return result;
}

static int password_length_is_valid(const char *password, int check_minimum)
{
	size_t length = password ? strlen(password) : 0;

	if (!length || length > ACCOUNT_MAX_PASSWORD_LENGTH)
		return 0;
	return !check_minimum || length >= ACCOUNT_MIN_PASSWORD_LENGTH;
}

static void finish_with_session(const struct account_form_copy *copy,
				sqlite3_int64 user_id,
				const struct account_form_values *values)
{
	char *cookie = cgit_account_start_session(user_id);

	if (!cookie) {
		print_account_form(copy, 503,
				   "Could not sign you in. Try again later.", values);
		return;
	}
	redirect_home(cookie);
	free(cookie);
}

static void hash_and_discard(const char *password)
{
	free(cgit_account_hash_password(password));
}

static void handle_sign_in(const struct string_list *fields,
			   const struct account_form_values *values)
{
	const struct account_form_copy *copy = &sign_in_copy;
	const char *password = cgit_form_get(fields, "password");
	char *email_limit = email_bucket(values->email);
	char *address_limit = address_bucket("signin");
	char *password_hash = NULL;
	sqlite3_int64 user_id = 0;
	int found;

	if (!cgit_form_passes_turnstile(fields, copy->page)) {
		print_account_form(copy, 403,
				   "Could not confirm that you are human. Try again.", values);
		goto done;
	}
	if (cgit_rate_limit_reached(email_limit, SIGN_IN_FAILURES_PER_EMAIL,
				    SIGN_IN_WINDOW_SECONDS) ||
	    cgit_rate_limit_reached(address_limit, SIGN_IN_FAILURES_PER_ADDRESS,
				    SIGN_IN_WINDOW_SECONDS)) {
		print_account_form(copy, 429,
				   "Too many sign-in attempts. Wait 15 minutes and try again.",
				   values);
		goto done;
	}
	if (!cgit_account_email_is_valid(values->email) ||
	    !password_length_is_valid(password, 0)) {
		print_account_form(copy, 400, "Your email or password is incorrect.", values);
		goto done;
	}
	found = find_user(values->email, &user_id, &password_hash);
	if (found < 0) {
		print_account_form(copy, 503, "Could not sign you in. Try again later.", values);
		goto done;
	}
	if (!found)
		hash_and_discard(password);
	if (!found || !cgit_account_password_matches(password_hash, password)) {
		cgit_rate_limit_record(email_limit);
		cgit_rate_limit_record(address_limit);
		print_account_form(copy, 403, "Your email or password is incorrect.", values);
		goto done;
	}
	finish_with_session(copy, user_id, values);
done:
	free(password_hash);
	free(email_limit);
	free(address_limit);
}

static const char *registration_error(const struct string_list *fields,
				      const struct account_form_values *values, int *status)
{
	const char *password = cgit_form_get(fields, "password");
	int taken;

	*status = 400;
	if (!cgit_account_email_is_valid(values->email))
		return "Enter a valid email address.";
	if (!cgit_account_username_is_valid(values->username))
		return "Choose a username of 2 to 32 letters, digits, hyphens or underscores.";
	if (!password_length_is_valid(password, 1))
		return "Choose a password of 8 to 128 characters.";
	taken = username_is_taken(values->username);
	if (taken < 0) {
		*status = 503;
		return "Could not create your account. Try again later.";
	}
	if (taken) {
		*status = 409;
		return "That username is taken. Choose another.";
	}
	return NULL;
}

static void handle_register(const struct string_list *fields,
			    const struct account_form_values *values)
{
	const struct account_form_copy *copy = &register_copy;
	char *address_limit = address_bucket("register");
	char *password_hash = NULL;
	sqlite3_int64 user_id = 0;
	const char *error;
	int status, result;

	if (!cgit_form_passes_turnstile(fields, copy->page)) {
		print_account_form(copy, 403,
				   "Could not confirm that you are human. Try again.", values);
		goto done;
	}
	if (cgit_rate_limit_reached(address_limit, REGISTRATIONS_PER_ADDRESS,
				    REGISTER_WINDOW_SECONDS)) {
		print_account_form(copy, 429,
				   "Too many new accounts from your network. Try again in an hour.",
				   values);
		goto done;
	}
	error = registration_error(fields, values, &status);
	if (error) {
		print_account_form(copy, status, error, values);
		goto done;
	}
	password_hash = cgit_account_hash_password(cgit_form_get(fields, "password"));
	result = password_hash ? create_user(values, password_hash, &user_id) : -1;
	if (result > 0) {
		print_account_form(copy, 409,
				   "An account with this email or username already exists.",
				   values);
		goto done;
	}
	if (result < 0) {
		print_account_form(copy, 503,
				   "Could not create your account. Try again later.", values);
		goto done;
	}
	cgit_rate_limit_record(address_limit);
	finish_with_session(copy, user_id, values);
done:
	free(password_hash);
	free(address_limit);
}

static void serve_account_page(const struct account_form_copy *copy,
			       void (*handle)(const struct string_list *fields,
					      const struct account_form_values *values))
{
	struct account_form_values values = { NULL, NULL };
	struct string_list fields;

	if (cgit_account_signed_in()) {
		redirect_home(NULL);
		return;
	}
	if (!cgit_request_is_post()) {
		print_account_form(copy, 0, NULL, NULL);
		return;
	}
	if (cgit_form_read(&fields)) {
		print_account_form(copy, 400, "Could not read the form. Try again.", NULL);
	} else if (!cgit_turnstile_configured() || !cgit_db()) {
		print_account_form(copy, 503, NULL, NULL);
	} else {
		values.email = cgit_form_trimmed(&fields, "email");
		values.username = cgit_form_trimmed(&fields, "username");
		handle(&fields, &values);
	}
	cgit_form_clear(&fields);
	free(values.email);
	free(values.username);
}

void cgit_print_signin(void)
{
	serve_account_page(&sign_in_copy, handle_sign_in);
}

void cgit_print_register(void)
{
	serve_account_page(&register_copy, handle_register);
}

void cgit_print_signout(void)
{
	struct string_list fields;
	char *cookie;

	if (!cgit_request_is_post() || !cgit_account_signed_in()) {
		redirect_home(NULL);
		return;
	}
	if (cgit_form_read(&fields) || !cgit_form_passes_csrf(&fields)) {
		cgit_form_clear(&fields);
		ctx.page.title = "Sign out";
		cgit_print_error_page(403, "Forbidden",
				      "Could not sign you out. Reload the page and try again.");
		return;
	}
	cgit_form_clear(&fields);
	cookie = cgit_account_end_session();
	redirect_home(cookie);
	free(cookie);
}
