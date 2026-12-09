/* account.c: password hashing, browser sessions and CSRF tokens
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "account.h"
#include "db.h"
#include "html.h"
#include "ui-shared.h"

#include <sodium.h>

#define SESSION_COOKIE_NAME "cgit_session"
#define SESSION_TOKEN_BYTES 32
#define SESSION_TOKEN_HEX_LENGTH (SESSION_TOKEN_BYTES * 2)
#define SESSION_LIFETIME_SECONDS (30 * 24 * 60 * 60)
#define PASSWORD_HASH_PASSES 2
#define PASSWORD_HASH_MEMORY_BYTES (19 * 1024 * 1024)

static int sodium_ready(void)
{
	static int state;

	if (!state)
		state = sodium_init() < 0 ? -1 : 1;
	if (state < 0)
		fprintf(stderr, "[cgit] Could not initialise libsodium\n");
	return state > 0;
}

static char *random_hex_token(void)
{
	unsigned char bytes[SESSION_TOKEN_BYTES];
	char *hex = xmalloc(SESSION_TOKEN_HEX_LENGTH + 1);

	randombytes_buf(bytes, sizeof(bytes));
	sodium_bin2hex(hex, SESSION_TOKEN_HEX_LENGTH + 1, bytes, sizeof(bytes));
	sodium_memzero(bytes, sizeof(bytes));
	return hex;
}

static char *hash_session_token(const char *token)
{
	unsigned char digest[crypto_generichash_BYTES];
	char *hex = xmalloc(crypto_generichash_BYTES * 2 + 1);

	crypto_generichash(digest, sizeof(digest), (const unsigned char *)token,
			   strlen(token), NULL, 0);
	sodium_bin2hex(hex, crypto_generichash_BYTES * 2 + 1, digest, sizeof(digest));
	return hex;
}

static char *read_session_cookie(void)
{
	static const char prefix[] = SESSION_COOKIE_NAME "=";
	const char *cursor = ctx.env.http_cookie;
	size_t length;

	while (cursor && *cursor) {
		while (*cursor == ' ' || *cursor == ';')
			cursor++;
		length = strcspn(cursor, ";");
		if (!strncmp(cursor, prefix, strlen(prefix))) {
			cursor += strlen(prefix);
			length -= strlen(prefix);
			if (length != SESSION_TOKEN_HEX_LENGTH ||
			    strspn(cursor, "0123456789abcdef") < length)
				return NULL;
			return xstrndup(cursor, length);
		}
		cursor += length;
	}
	return NULL;
}

int cgit_account_session_cookie_present(void)
{
	char *token = read_session_cookie();
	int present = token != NULL;

	free(token);
	return present;
}

int cgit_account_set_site_admin(const char *email, int is_site_admin)
{
	sqlite3_stmt *statement;
	int result;

	statement = cgit_db_prepare("UPDATE users SET is_site_admin = ?1 WHERE email = ?2");
	if (!statement)
		return -1;
	sqlite3_bind_int(statement, 1, is_site_admin ? 1 : 0);
	sqlite3_bind_text(statement, 2, email, -1, SQLITE_STATIC);
	result = cgit_db_step_done(statement);
	if (result)
		return -1;
	return sqlite3_changes(cgit_db()) ? 0 : 1;
}

void cgit_account_load(void)
{
	sqlite3_stmt *statement;
	char *token, *token_hash;

	token = read_session_cookie();
	if (!token || !sodium_ready()) {
		free(token);
		return;
	}
	token_hash = hash_session_token(token);
	free(token);

	statement = cgit_db_prepare(
		"SELECT sessions.user_id, sessions.csrf_token,"
		" users.username, users.is_site_admin"
		" FROM sessions JOIN users ON users.id = sessions.user_id"
		" WHERE sessions.token_hash = ?1 AND sessions.expires_at > ?2");
	if (statement) {
		sqlite3_bind_text(statement, 1, token_hash, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 2, time(NULL));
		if (sqlite3_step(statement) == SQLITE_ROW) {
			ctx.account.user_id = sqlite3_column_int64(statement, 0);
			ctx.account.csrf_token = xstrdup((const char *)sqlite3_column_text(statement, 1));
			ctx.account.username = cgit_account_display_name(
				ctx.account.user_id, (const char *)sqlite3_column_text(statement, 2));
			ctx.account.is_site_admin = sqlite3_column_int(statement, 3);
		}
		sqlite3_finalize(statement);
	}
	free(token_hash);
}

int cgit_account_signed_in(void)
{
	return ctx.account.user_id != 0;
}

int cgit_account_email_is_valid(const char *email)
{
	const char *at, *cursor;
	size_t length = strlen(email);

	if (length < 3 || length > ACCOUNT_MAX_EMAIL_LENGTH)
		return 0;
	for (cursor = email; *cursor; cursor++)
		if ((unsigned char)*cursor <= ' ' || *cursor == 0x7f)
			return 0;
	at = strchr(email, '@');
	return at && at != email && at[1] && !strchr(at + 1, '@');
}

int cgit_account_username_is_valid(const char *username)
{
	size_t length = strlen(username);

	if (length < ACCOUNT_MIN_USERNAME_LENGTH || length > ACCOUNT_MAX_USERNAME_LENGTH)
		return 0;
	return strspn(username, "abcdefghijklmnopqrstuvwxyz"
				"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == length;
}

char *cgit_account_display_name(sqlite3_int64 user_id, const char *username)
{
	if (username && *username)
		return xstrdup(username);
	return fmtalloc("member-%lld", (long long)user_id);
}

char *cgit_account_hash_password(const char *password)
{
	char hash[crypto_pwhash_STRBYTES];

	if (!sodium_ready())
		return NULL;
	if (crypto_pwhash_str_alg(hash, password, strlen(password),
				  PASSWORD_HASH_PASSES, PASSWORD_HASH_MEMORY_BYTES,
				  crypto_pwhash_ALG_ARGON2ID13)) {
		fprintf(stderr, "[cgit] Could not hash password: out of memory\n");
		return NULL;
	}
	return xstrdup(hash);
}

int cgit_account_password_matches(const char *password_hash, const char *password)
{
	if (!sodium_ready())
		return 0;
	return !crypto_pwhash_str_verify(password_hash, password, strlen(password));
}

static const char *cookie_path(void)
{
	const char *root = cgit_rooturl();

	if (!root || root[0] != '/' || strpbrk(root, "; ,\t\r\n"))
		return "/";
	return root;
}

static char *session_cookie(const char *value, long max_age)
{
	return fmtalloc("%s=%s; Path=%s; Max-Age=%ld; HttpOnly; SameSite=Lax%s",
			SESSION_COOKIE_NAME, value, cookie_path(), max_age,
			ctx.cfg.account_cookie_secure ? "; Secure" : "");
}

char *cgit_account_start_session(sqlite3_int64 user_id)
{
	sqlite3_stmt *statement;
	char *token, *token_hash, *csrf_token, *cookie = NULL;
	time_t now = time(NULL);

	if (!sodium_ready())
		return NULL;

	statement = cgit_db_prepare("DELETE FROM sessions WHERE expires_at <= ?1");
	if (statement) {
		sqlite3_bind_int64(statement, 1, now);
		cgit_db_step_done(statement);
	}

	token = random_hex_token();
	token_hash = hash_session_token(token);
	csrf_token = random_hex_token();
	statement = cgit_db_prepare(
		"INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)"
		" VALUES (?1, ?2, ?3, ?4)");
	if (statement) {
		sqlite3_bind_text(statement, 1, token_hash, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 2, user_id);
		sqlite3_bind_text(statement, 3, csrf_token, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 4, now + SESSION_LIFETIME_SECONDS);
		if (!cgit_db_step_done(statement))
			cookie = session_cookie(token, SESSION_LIFETIME_SECONDS);
	}
	sodium_memzero(token, SESSION_TOKEN_HEX_LENGTH);
	free(token);
	free(token_hash);
	free(csrf_token);
	return cookie;
}

char *cgit_account_end_session(void)
{
	sqlite3_stmt *statement;
	char *token = read_session_cookie();
	char *token_hash;

	if (token && sodium_ready()) {
		token_hash = hash_session_token(token);
		statement = cgit_db_prepare("DELETE FROM sessions WHERE token_hash = ?1");
		if (statement) {
			sqlite3_bind_text(statement, 1, token_hash, -1, SQLITE_STATIC);
			cgit_db_step_done(statement);
		}
		free(token_hash);
	}
	free(token);
	return session_cookie("", 0);
}

int cgit_account_csrf_matches(const char *submitted)
{
	size_t length;

	if (!cgit_account_signed_in() || !submitted || !sodium_ready())
		return 0;
	length = strlen(ctx.account.csrf_token);
	return strlen(submitted) == length &&
	       !sodium_memcmp(submitted, ctx.account.csrf_token, length);
}

void cgit_account_print_csrf_field(void)
{
	if (cgit_account_signed_in())
		html_hidden("csrf", ctx.account.csrf_token);
}

static int is_header_safe(const char *value)
{
	for (; *value; value++)
		if ((unsigned char)*value <= ' ' || *value == 0x7f)
			return 0;
	return 1;
}

void cgit_account_redirect(const char *encoded_location, const char *set_cookie)
{
	html("Status: 303 See Other\n");
	html("Cache-Control: no-store\n");
	if (set_cookie)
		htmlf("Set-Cookie: %s\n", set_cookie);
	htmlf("Location: %s\n\n", is_header_safe(encoded_location) ? encoded_location : "/");
}
