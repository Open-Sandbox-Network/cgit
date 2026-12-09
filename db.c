/* db.c: SQLite storage for accounts, organizations and comments
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "db.h"

static const char initial_schema[] =
	"CREATE TABLE IF NOT EXISTS users ("
	" id INTEGER PRIMARY KEY,"
	" email TEXT NOT NULL UNIQUE COLLATE NOCASE,"
	" password_hash TEXT NOT NULL,"
	" created_at INTEGER NOT NULL);"
	"CREATE TABLE IF NOT EXISTS sessions ("
	" token_hash TEXT PRIMARY KEY,"
	" user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
	" csrf_token TEXT NOT NULL,"
	" expires_at INTEGER NOT NULL);"
	"CREATE INDEX IF NOT EXISTS sessions_by_expiry ON sessions(expires_at);"
	"CREATE TABLE IF NOT EXISTS organizations ("
	" id INTEGER PRIMARY KEY,"
	" slug TEXT NOT NULL UNIQUE COLLATE NOCASE,"
	" name TEXT NOT NULL,"
	" description TEXT NOT NULL DEFAULT '',"
	" created_at INTEGER NOT NULL);"
	"CREATE TABLE IF NOT EXISTS organization_owners ("
	" organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,"
	" user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
	" PRIMARY KEY (organization_id, user_id));"
	"CREATE INDEX IF NOT EXISTS organization_owners_by_user ON organization_owners(user_id);"
	"CREATE TABLE IF NOT EXISTS organization_repositories ("
	" repository_url TEXT PRIMARY KEY,"
	" organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE);"
	"CREATE INDEX IF NOT EXISTS organization_repositories_by_organization"
	" ON organization_repositories(organization_id);"
	"CREATE TABLE IF NOT EXISTS comments ("
	" id INTEGER PRIMARY KEY,"
	" repository_url TEXT NOT NULL,"
	" user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,"
	" author_name TEXT NOT NULL,"
	" body TEXT NOT NULL,"
	" created_at INTEGER NOT NULL);"
	"CREATE INDEX IF NOT EXISTS comments_by_repository ON comments(repository_url, id);";

static const char usernames_admins_and_rate_limits[] =
	"ALTER TABLE users ADD COLUMN username TEXT COLLATE NOCASE;"
	"ALTER TABLE users ADD COLUMN is_site_admin INTEGER NOT NULL DEFAULT 0;"
	"CREATE UNIQUE INDEX IF NOT EXISTS users_by_username ON users(username);"
	"CREATE TABLE IF NOT EXISTS rate_limit_events ("
	" bucket TEXT NOT NULL,"
	" occurred_at INTEGER NOT NULL);"
	"CREATE INDEX IF NOT EXISTS rate_limit_events_by_bucket"
	" ON rate_limit_events(bucket, occurred_at);"
	"CREATE INDEX IF NOT EXISTS rate_limit_events_by_time"
	" ON rate_limit_events(occurred_at);";

static const char *const migrations[] = {
	initial_schema,
	usernames_admins_and_rate_limits,
};

#define SCHEMA_VERSION ((int)ARRAY_SIZE(migrations))

static sqlite3 *connection;
static int open_failed;

static void close_connection(void)
{
	if (connection)
		sqlite3_close_v2(connection);
	connection = NULL;
}

static int read_schema_version(void)
{
	sqlite3_stmt *statement;
	int version = -1;

	if (sqlite3_prepare_v2(connection, "PRAGMA user_version", -1, &statement, NULL) != SQLITE_OK)
		return -1;
	if (sqlite3_step(statement) == SQLITE_ROW)
		version = sqlite3_column_int(statement, 0);
	sqlite3_finalize(statement);
	return version;
}

static int open_connection(void);

static int apply_schema(void)
{
	char *error = NULL;
	char *set_version;
	int version;

	if (read_schema_version() == SCHEMA_VERSION)
		return 0;
	if (sqlite3_exec(connection, "BEGIN IMMEDIATE", NULL, NULL, &error) != SQLITE_OK)
		goto failed;
	version = read_schema_version();
	if (version < 0 || version > SCHEMA_VERSION)
		goto failed_in_transaction;
	for (; version < SCHEMA_VERSION; version++)
		if (sqlite3_exec(connection, migrations[version], NULL, NULL, &error) != SQLITE_OK)
			goto failed_in_transaction;
	set_version = fmtalloc("PRAGMA user_version = %d", SCHEMA_VERSION);
	if (sqlite3_exec(connection, set_version, NULL, NULL, &error) != SQLITE_OK) {
		free(set_version);
		goto failed_in_transaction;
	}
	free(set_version);
	if (sqlite3_exec(connection, "COMMIT", NULL, NULL, &error) != SQLITE_OK)
		goto failed_in_transaction;
	return 0;

failed_in_transaction:
	sqlite3_exec(connection, "ROLLBACK", NULL, NULL, NULL);
failed:
	fprintf(stderr, "[cgit] Could not prepare account-db schema: %s\n",
		error ? error : sqlite3_errmsg(connection));
	sqlite3_free(error);
	return -1;
}

sqlite3 *cgit_db(void)
{
	mode_t previous_umask;

	if (connection || open_failed)
		return connection;

	open_failed = 1;
	if (!ctx.cfg.account_db || !*ctx.cfg.account_db) {
		fprintf(stderr, "[cgit] account-db is not set in cgitrc\n");
		return NULL;
	}
	previous_umask = umask(077);
	if (!open_connection())
		open_failed = 0;
	umask(previous_umask);
	return connection;
}

static int open_connection(void)
{
	char *error = NULL;

	if (sqlite3_open_v2(ctx.cfg.account_db, &connection,
			    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
			    NULL) != SQLITE_OK) {
		fprintf(stderr, "[cgit] Could not open account-db: %s\n",
			connection ? sqlite3_errmsg(connection) : "out of memory");
		close_connection();
		return -1;
	}
	atexit(close_connection);
	sqlite3_busy_timeout(connection, 5000);
	if (sqlite3_exec(connection,
			 "PRAGMA journal_mode = WAL;"
			 "PRAGMA synchronous = NORMAL;"
			 "PRAGMA foreign_keys = ON;",
			 NULL, NULL, &error) != SQLITE_OK) {
		fprintf(stderr, "[cgit] Could not configure account-db: %s\n", error);
		sqlite3_free(error);
		close_connection();
		return -1;
	}
	if (apply_schema()) {
		close_connection();
		return -1;
	}
	return 0;
}

sqlite3_stmt *cgit_db_prepare(const char *sql)
{
	sqlite3_stmt *statement;
	sqlite3 *database = cgit_db();

	if (!database)
		return NULL;
	if (sqlite3_prepare_v2(database, sql, -1, &statement, NULL) != SQLITE_OK) {
		fprintf(stderr, "[cgit] Could not prepare query: %s\n",
			sqlite3_errmsg(database));
		return NULL;
	}
	return statement;
}

int cgit_db_step_done(sqlite3_stmt *statement)
{
	int result;

	if (!statement)
		return -1;
	result = sqlite3_step(statement);
	if (result != SQLITE_DONE && result != SQLITE_CONSTRAINT)
		fprintf(stderr, "[cgit] Query failed: %s\n", sqlite3_errmsg(connection));
	sqlite3_finalize(statement);
	if (result == SQLITE_DONE)
		return 0;
	return result == SQLITE_CONSTRAINT ? 1 : -1;
}

static int exec_simple(const char *sql)
{
	sqlite3 *database = cgit_db();

	if (!database)
		return -1;
	if (sqlite3_exec(database, sql, NULL, NULL, NULL) != SQLITE_OK) {
		fprintf(stderr, "[cgit] Query failed: %s\n", sqlite3_errmsg(database));
		return -1;
	}
	return 0;
}

int cgit_db_begin(void)
{
	return exec_simple("BEGIN IMMEDIATE");
}

int cgit_db_commit(void)
{
	return exec_simple("COMMIT");
}

void cgit_db_rollback(void)
{
	if (connection)
		sqlite3_exec(connection, "ROLLBACK", NULL, NULL, NULL);
}
