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
#include "turnstile.h"
#include "ui-shared.h"

struct account_form_copy {
	const char *page;
	const char *title;
	const char *password_label;
	const char *password_autocomplete;
	const char *button;
	const char *other_prompt;
	const char *other_page;
	const char *other_link;
};

static const struct account_form_copy sign_in_copy = {
	"signin", "Sign in", "Password", "current-password", "Sign in",
	"No account yet?", "register", "Register",
};

static const struct account_form_copy register_copy = {
	"register", "Register", "Password (at least 8 characters)", "new-password",
	"Create account", "Already registered?", "signin", "Sign in",
};

static void print_account_form(const struct account_form_copy *copy, int status,
			       const char *error, const char *email)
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
		cgit_form_print_input("Email", "email", "email", email,
				      ACCOUNT_MAX_EMAIL_LENGTH, "email", 1);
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

static int create_user(const char *email, const char *password_hash, sqlite3_int64 *user_id)
{
	sqlite3_stmt *statement;
	int result;

	statement = cgit_db_prepare(
		"INSERT INTO users (email, password_hash, created_at) VALUES (?1, ?2, ?3)");
	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, email, -1, SQLITE_STATIC);
	sqlite3_bind_text(statement, 2, password_hash, -1, SQLITE_STATIC);
	sqlite3_bind_int64(statement, 3, time(NULL));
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
				sqlite3_int64 user_id, const char *email)
{
	char *cookie = cgit_account_start_session(user_id);

	if (!cookie) {
		print_account_form(copy, 503,
				   "Could not sign you in. Try again later.", email);
		return;
	}
	redirect_home(cookie);
	free(cookie);
}

static void handle_sign_in(const struct string_list *fields)
{
	const struct account_form_copy *copy = &sign_in_copy;
	const char *password = cgit_form_get(fields, "password");
	char *email = cgit_form_trimmed(fields, "email");
	char *password_hash = NULL;
	sqlite3_int64 user_id = 0;
	int found;

	if (!cgit_form_passes_turnstile(fields, copy->page)) {
		print_account_form(copy, 403,
				   "Could not confirm that you are human. Try again.", email);
		goto done;
	}
	if (!cgit_account_email_is_valid(email) || !password_length_is_valid(password, 0)) {
		print_account_form(copy, 400, "Your email or password is incorrect.", email);
		goto done;
	}
	found = find_user(email, &user_id, &password_hash);
	if (found < 0) {
		print_account_form(copy, 503, "Could not sign you in. Try again later.", email);
		goto done;
	}
	if (!found || !cgit_account_password_matches(password_hash, password)) {
		print_account_form(copy, 403, "Your email or password is incorrect.", email);
		goto done;
	}
	finish_with_session(copy, user_id, email);
done:
	free(password_hash);
	free(email);
}

static void handle_register(const struct string_list *fields)
{
	const struct account_form_copy *copy = &register_copy;
	const char *password = cgit_form_get(fields, "password");
	char *email = cgit_form_trimmed(fields, "email");
	char *password_hash = NULL;
	sqlite3_int64 user_id = 0;
	int result;

	if (!cgit_form_passes_turnstile(fields, copy->page)) {
		print_account_form(copy, 403,
				   "Could not confirm that you are human. Try again.", email);
		goto done;
	}
	if (!cgit_account_email_is_valid(email)) {
		print_account_form(copy, 400, "Enter a valid email address.", email);
		goto done;
	}
	if (!password_length_is_valid(password, 1)) {
		print_account_form(copy, 400,
				   "Choose a password of 8 to 128 characters.", email);
		goto done;
	}
	password_hash = cgit_account_hash_password(password);
	if (!password_hash) {
		print_account_form(copy, 503,
				   "Could not create your account. Try again later.", email);
		goto done;
	}
	result = create_user(email, password_hash, &user_id);
	if (result > 0) {
		print_account_form(copy, 409,
				   "An account with this email already exists. Sign in instead.",
				   email);
		goto done;
	}
	if (result < 0) {
		print_account_form(copy, 503,
				   "Could not create your account. Try again later.", email);
		goto done;
	}
	finish_with_session(copy, user_id, email);
done:
	free(password_hash);
	free(email);
}

static void serve_account_page(const struct account_form_copy *copy,
			       void (*handle)(const struct string_list *fields))
{
	struct string_list fields;

	if (cgit_account_signed_in()) {
		redirect_home(NULL);
		return;
	}
	if (!cgit_request_is_post()) {
		print_account_form(copy, 0, NULL, NULL);
		return;
	}
	if (cgit_form_read(&fields))
		print_account_form(copy, 400, "Could not read the form. Try again.", NULL);
	else if (!cgit_turnstile_configured() || !cgit_db())
		print_account_form(copy, 503, NULL, NULL);
	else
		handle(&fields);
	cgit_form_clear(&fields);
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
