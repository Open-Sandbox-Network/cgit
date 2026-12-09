/* ratelimit.c: sliding-window rate limits stored in the account database
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "ratelimit.h"
#include "db.h"

static char *read_trusted_header(void)
{
	struct strbuf variable = STRBUF_INIT;
	const char *header = ctx.cfg.client_address_header;
	const char *value;
	char *address = NULL;
	size_t length;

	strbuf_addstr(&variable, "HTTP_");
	for (; *header; header++)
		strbuf_addch(&variable, *header == '-' ? '_' : toupper(*header));
	value = getenv(variable.buf);
	strbuf_release(&variable);
	if (!value)
		return NULL;
	while (*value == ' ')
		value++;
	length = strcspn(value, ", ");
	if (length)
		address = xstrndup(value, length);
	return address;
}

const char *cgit_client_address(void)
{
	static const char *address;

	if (address)
		return address;
	if (ctx.cfg.client_address_header && *ctx.cfg.client_address_header)
		address = read_trusted_header();
	if (!address)
		address = ctx.env.remote_addr;
	return address;
}

int cgit_rate_limit_reached(const char *bucket, int limit, int window_seconds)
{
	sqlite3_stmt *statement;
	int events = limit;

	statement = cgit_db_prepare(
		"SELECT COUNT(*) FROM rate_limit_events WHERE bucket = ?1 AND occurred_at > ?2");
	if (!statement)
		return 1;
	sqlite3_bind_text(statement, 1, bucket, -1, SQLITE_STATIC);
	sqlite3_bind_int64(statement, 2, time(NULL) - window_seconds);
	if (sqlite3_step(statement) == SQLITE_ROW)
		events = sqlite3_column_int(statement, 0);
	sqlite3_finalize(statement);
	return events >= limit;
}

void cgit_rate_limit_record(const char *bucket)
{
	sqlite3_stmt *statement;
	time_t now = time(NULL);

	statement = cgit_db_prepare("DELETE FROM rate_limit_events WHERE occurred_at <= ?1");
	if (statement) {
		sqlite3_bind_int64(statement, 1, now - RATE_LIMIT_MAX_WINDOW_SECONDS);
		cgit_db_step_done(statement);
	}
	statement = cgit_db_prepare(
		"INSERT INTO rate_limit_events (bucket, occurred_at) VALUES (?1, ?2)");
	if (statement) {
		sqlite3_bind_text(statement, 1, bucket, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 2, now);
		cgit_db_step_done(statement);
	}
}
