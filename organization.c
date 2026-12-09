/* organization.c: organization lookups and access rules
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "organization.h"
#include "account.h"
#include "db.h"

static char *column_text(sqlite3_stmt *statement, int column)
{
	const unsigned char *text = sqlite3_column_text(statement, column);

	return xstrdup(text ? (const char *)text : "");
}

int cgit_organization_find(const char *slug, struct cgit_organization *organization)
{
	sqlite3_stmt *statement;
	int found = 0;

	memset(organization, 0, sizeof(*organization));
	if (!slug || !cgit_organization_slug_is_valid(slug))
		return 0;
	statement = cgit_db_prepare(
		"SELECT id, slug, name, description FROM organizations WHERE slug = ?1");
	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, slug, -1, SQLITE_STATIC);
	if (sqlite3_step(statement) == SQLITE_ROW) {
		organization->id = sqlite3_column_int64(statement, 0);
		organization->slug = column_text(statement, 1);
		organization->name = column_text(statement, 2);
		organization->description = column_text(statement, 3);
		found = 1;
	}
	sqlite3_finalize(statement);
	return found;
}

void cgit_organization_release(struct cgit_organization *organization)
{
	free(organization->slug);
	free(organization->name);
	free(organization->description);
	memset(organization, 0, sizeof(*organization));
}

int cgit_organization_slug_is_valid(const char *slug)
{
	size_t length = strlen(slug);

	if (!length || length > ORGANIZATION_MAX_SLUG_LENGTH)
		return 0;
	if (!isalnum(slug[0]) || slug[length - 1] == '-')
		return 0;
	return strspn(slug, "abcdefghijklmnopqrstuvwxyz0123456789-") == length;
}

int cgit_organization_is_owned_by(sqlite3_int64 organization_id, sqlite3_int64 user_id)
{
	sqlite3_stmt *statement;
	int owned = 0;

	statement = cgit_db_prepare(
		"SELECT 1 FROM organization_owners WHERE organization_id = ?1 AND user_id = ?2");
	if (!statement)
		return 0;
	sqlite3_bind_int64(statement, 1, organization_id);
	sqlite3_bind_int64(statement, 2, user_id);
	owned = sqlite3_step(statement) == SQLITE_ROW;
	sqlite3_finalize(statement);
	return owned;
}

int cgit_organization_can_manage(const struct cgit_organization *organization)
{
	if (!cgit_account_signed_in())
		return 0;
	return ctx.account.is_site_admin ||
	       cgit_organization_is_owned_by(organization->id, ctx.account.user_id);
}

int cgit_organization_can_claim_repository(const struct cgit_repo *repo)
{
	char *bracketed_email;
	int matches;

	if (!cgit_account_signed_in() || repo->hide || repo->ignore)
		return 0;
	if (ctx.account.is_site_admin)
		return 1;
	if (!repo->owner)
		return 0;
	if (!strcasecmp(repo->owner, ctx.account.email))
		return 1;
	bracketed_email = fmtalloc("<%s>", ctx.account.email);
	matches = strcasestr(repo->owner, bracketed_email) != NULL;
	free(bracketed_email);
	return matches;
}

void cgit_organization_apply_sections(void)
{
	sqlite3_stmt *statement;
	struct cgit_repo *repo;

	if (!ctx.cfg.account_db)
		return;
	statement = cgit_db_prepare(
		"SELECT organization_repositories.repository_url, organizations.name"
		" FROM organization_repositories JOIN organizations"
		" ON organizations.id = organization_repositories.organization_id");
	if (!statement)
		return;
	while (sqlite3_step(statement) == SQLITE_ROW) {
		repo = cgit_get_repoinfo((const char *)sqlite3_column_text(statement, 0));
		if (repo)
			repo->section = column_text(statement, 1);
	}
	sqlite3_finalize(statement);
}
