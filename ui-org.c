/* ui-org.c: organization list, detail and management pages
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "ui-org.h"
#include "account.h"
#include "db.h"
#include "form.h"
#include "html.h"
#include "organization.h"
#include "ratelimit.h"
#include "turnstile.h"
#include "ui-shared.h"

#define TURNSTILE_ACTION "organization"
#define ORGANIZATIONS_PER_USER_PER_DAY 10

struct organization_fields {
	char *slug;
	char *name;
	char *description;
};

struct outcome {
	int status;
	const char *error;
};

static const struct outcome succeeded = { 0, NULL };

static struct outcome failed(int status, const char *error)
{
	struct outcome result = { status, error };
	return result;
}

static void read_organization_fields(const struct string_list *fields,
				     struct organization_fields *values)
{
	char *cursor;

	values->slug = cgit_form_trimmed(fields, "slug");
	for (cursor = values->slug; *cursor; cursor++)
		*cursor = tolower(*cursor);
	values->name = cgit_form_trimmed(fields, "name");
	values->description = cgit_form_trimmed(fields, "description");
}

static void release_organization_fields(struct organization_fields *values)
{
	free(values->slug);
	free(values->name);
	free(values->description);
}

static const char *name_and_description_error(const char *name, const char *description)
{
	if (!*name || strlen(name) > ORGANIZATION_MAX_NAME_LENGTH ||
	    !cgit_form_is_plain_single_line(name))
		return "Enter a name of up to 100 characters on one line.";
	if (strlen(description) > ORGANIZATION_MAX_DESCRIPTION_LENGTH)
		return "Keep the description to 500 characters or fewer.";
	return NULL;
}

static void print_description(const char *description)
{
	if (!description || !*description)
		return;
	html("<p class='organization-description'>");
	html_txt(description);
	html("</p>\n");
}

static void load_visible_repository_counts(struct string_list *counts)
{
	struct string_list_item *item;
	struct cgit_repo *repo;
	sqlite3_stmt *statement;

	string_list_init_dup(counts);
	statement = cgit_db_prepare(
		"SELECT organization_id, repository_url FROM organization_repositories");
	if (!statement)
		return;
	while (sqlite3_step(statement) == SQLITE_ROW) {
		repo = cgit_get_repoinfo((const char *)sqlite3_column_text(statement, 1));
		if (!repo || repo->hide)
			continue;
		item = string_list_insert(counts, fmt("%lld",
				(long long)sqlite3_column_int64(statement, 0)));
		item->util = (void *)((intptr_t)item->util + 1);
	}
	sqlite3_finalize(statement);
}

static int visible_repository_count(struct string_list *counts, sqlite3_int64 organization_id)
{
	struct string_list_item *item =
		string_list_lookup(counts, fmt("%lld", (long long)organization_id));

	return item ? (int)(intptr_t)item->util : 0;
}

static void print_organization_list(void)
{
	struct string_list counts;
	sqlite3_stmt *statement;
	int rows = 0;

	statement = cgit_db_prepare(
		"SELECT slug, name, description, id FROM organizations"
		" ORDER BY name COLLATE NOCASE");
	if (!statement) {
		cgit_print_error("Could not load organizations. Try again later.");
		return;
	}
	load_visible_repository_counts(&counts);
	while (sqlite3_step(statement) == SQLITE_ROW) {
		if (!rows++)
			html("<table summary='organization list' class='list nowrap'>"
			     "<tr class='nohover'><th class='left'>Name</th>"
			     "<th class='left'>Description</th>"
			     "<th class='left'>Repositories</th></tr>\n");
		html("<tr><td class='toplevel-repo'>");
		cgit_site_page_link((const char *)sqlite3_column_text(statement, 1), "org",
				    (const char *)sqlite3_column_text(statement, 0));
		html("</td><td>");
		if (html_ntxt((const char *)sqlite3_column_text(statement, 2),
			      ctx.cfg.max_repodesc_len) < 0)
			html("...");
		htmlf("</td><td>%d</td></tr>\n",
		      visible_repository_count(&counts, sqlite3_column_int64(statement, 3)));
	}
	sqlite3_finalize(statement);
	string_list_clear(&counts, 0);
	if (rows)
		html("</table>\n");
	else
		html("<p class='muted'>No organizations.</p>\n");
}

static void print_create_form(const struct organization_fields *values)
{
	char *location;

	html("<div class='account-panel'>\n<h3>New organization</h3>\n");
	if (!cgit_turnstile_configured()) {
		cgit_form_print_unavailable();
		html("</div>\n");
		return;
	}
	location = cgit_site_page_location("orgs", NULL);
	cgit_form_open(location, "stacked-form");
	cgit_form_print_input("Name", "name", "text", values ? values->name : NULL,
			      ORGANIZATION_MAX_NAME_LENGTH, "off", 1);
	cgit_form_print_input("Short name (lowercase letters, digits and hyphens)", "slug",
			      "text", values ? values->slug : NULL,
			      ORGANIZATION_MAX_SLUG_LENGTH, "off", 1);
	cgit_form_print_textarea("Description", "description",
				 values ? values->description : NULL,
				 ORGANIZATION_MAX_DESCRIPTION_LENGTH, 0);
	cgit_form_print_submit("Create organization", TURNSTILE_ACTION);
	html("</form>\n</div>\n");
	free(location);
}

static void print_organizations_page(struct outcome outcome,
				     const struct organization_fields *values)
{
	ctx.page.title = "Organizations";
	if (outcome.status)
		cgit_form_set_status(outcome.status);
	cgit_print_layout_start();
	if (outcome.error)
		cgit_print_error("%s", outcome.error);
	print_organization_list();
	if (cgit_account_signed_in())
		print_create_form(values);
	cgit_print_layout_end();
}

static struct outcome create_organization(const struct organization_fields *values,
					  char **created_slug)
{
	char rate_limit_bucket[64];
	sqlite3_stmt *statement;
	sqlite3_int64 organization_id;
	const char *error;
	int result;

	xsnprintf(rate_limit_bucket, sizeof(rate_limit_bucket),
		  RATE_LIMIT_ORGANIZATION_USER_BUCKET, (long long)ctx.account.user_id);
	if (!cgit_organization_slug_is_valid(values->slug))
		return failed(400, "Use up to 39 lowercase letters, digits or hyphens for the "
				   "short name, starting with a letter or digit.");
	error = name_and_description_error(values->name, values->description);
	if (error)
		return failed(400, error);
	if (cgit_rate_limit_reached(rate_limit_bucket, ORGANIZATIONS_PER_USER_PER_DAY,
				    RATE_LIMIT_MAX_WINDOW_SECONDS))
		return failed(429, "You have created many organizations today. Try again tomorrow.");

	if (cgit_db_begin())
		return failed(503, "Could not create the organization. Try again later.");
	statement = cgit_db_prepare(
		"INSERT INTO organizations (slug, name, description, created_at)"
		" VALUES (?1, ?2, ?3, ?4)");
	if (statement) {
		sqlite3_bind_text(statement, 1, values->slug, -1, SQLITE_STATIC);
		sqlite3_bind_text(statement, 2, values->name, -1, SQLITE_STATIC);
		sqlite3_bind_text(statement, 3, values->description, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 4, time(NULL));
	}
	result = cgit_db_step_done(statement);
	if (result) {
		cgit_db_rollback();
		if (result > 0)
			return failed(409, "That short name is taken. Choose another.");
		return failed(503, "Could not create the organization. Try again later.");
	}
	organization_id = sqlite3_last_insert_rowid(cgit_db());
	statement = cgit_db_prepare(
		"INSERT INTO organization_owners (organization_id, user_id) VALUES (?1, ?2)");
	if (statement) {
		sqlite3_bind_int64(statement, 1, organization_id);
		sqlite3_bind_int64(statement, 2, ctx.account.user_id);
	}
	result = cgit_db_step_done(statement);
	if (!result)
		cgit_rate_limit_record(rate_limit_bucket);
	if (result || cgit_db_commit()) {
		cgit_db_rollback();
		return failed(503, "Could not create the organization. Try again later.");
	}
	*created_slug = xstrdup(values->slug);
	return succeeded;
}

static struct outcome check_submission(const struct string_list *fields)
{
	if (!cgit_form_passes_csrf(fields))
		return failed(403, "Could not save your changes. Reload the page and try again.");
	if (!cgit_turnstile_configured())
		return failed(503, "This form is unavailable right now. Try again later.");
	if (!cgit_form_passes_turnstile(fields, TURNSTILE_ACTION))
		return failed(403, "Could not confirm that you are human. Try again.");
	return succeeded;
}

static void redirect_to(const char *page, const char *organization)
{
	char *location = cgit_site_page_location(page, organization);

	cgit_account_redirect(location, NULL);
	free(location);
}

void cgit_print_organizations(void)
{
	struct organization_fields values = { NULL, NULL, NULL };
	struct string_list fields;
	struct outcome outcome;
	char *created_slug = NULL;

	if (!cgit_request_is_post()) {
		print_organizations_page(succeeded, NULL);
		return;
	}
	if (!cgit_account_signed_in()) {
		redirect_to("signin", NULL);
		return;
	}
	if (cgit_form_read(&fields)) {
		cgit_form_clear(&fields);
		print_organizations_page(failed(400, "Could not read the form. Try again."), NULL);
		return;
	}
	read_organization_fields(&fields, &values);
	outcome = check_submission(&fields);
	if (!outcome.error)
		outcome = create_organization(&values, &created_slug);
	cgit_form_clear(&fields);

	if (created_slug)
		redirect_to("org", created_slug);
	else
		print_organizations_page(outcome, &values);
	free(created_slug);
	release_organization_fields(&values);
}

static void load_assigned_repositories(struct string_list *assigned)
{
	sqlite3_stmt *statement;

	string_list_init_dup(assigned);
	statement = cgit_db_prepare("SELECT repository_url FROM organization_repositories");
	if (!statement)
		return;
	while (sqlite3_step(statement) == SQLITE_ROW)
		string_list_insert(assigned, (const char *)sqlite3_column_text(statement, 0));
	sqlite3_finalize(statement);
}

static void print_repository_options(void)
{
	struct string_list assigned;
	struct cgit_repo *repo;
	int i, options = 0;

	if (!ctx.account.is_site_admin) {
		html("<p class='muted'>A site admin can add repositories.</p>\n");
		return;
	}
	load_assigned_repositories(&assigned);
	for (i = 0; i < cgit_repolist.count; i++) {
		repo = &cgit_repolist.repos[i];
		if (string_list_has_string(&assigned, repo->url) ||
		    !cgit_organization_can_assign_repository(repo))
			continue;
		if (!options++)
			html("<label>Add a repository<select name='add-repository'>"
			     "<option value=''></option>\n");
		html_option(repo->url, repo->name, NULL);
	}
	if (options)
		html("</select></label>\n");
	else
		html("<p class='muted'>Every repository already belongs to an organization.</p>\n");
	string_list_clear(&assigned, 0);
}

static void print_repositories(const struct cgit_organization *organization, int manage)
{
	sqlite3_stmt *statement;
	struct cgit_repo *repo;
	const char *url;
	char *location, *repo_location;
	int rows = 0;

	html("<h3>Repositories</h3>\n");
	if (manage) {
		location = cgit_site_page_location("org", organization->slug);
		cgit_form_open(location, "stacked-form");
		html_hidden("action", "repositories");
		free(location);
	}
	statement = cgit_db_prepare(
		"SELECT repository_url FROM organization_repositories"
		" WHERE organization_id = ?1 ORDER BY repository_url");
	if (statement) {
		sqlite3_bind_int64(statement, 1, organization->id);
		while (sqlite3_step(statement) == SQLITE_ROW) {
			url = (const char *)sqlite3_column_text(statement, 0);
			repo = cgit_get_repoinfo(url);
			if ((!repo || repo->hide) && !manage)
				continue;
			if (!rows++)
				html("<table summary='organization repositories' class='list nowrap'>\n");
			html("<tr>");
			if (manage) {
				html("<td class='checkbox'><label><input type='checkbox' name='");
				html_attr(fmt("remove-repository:%s", url));
				html("' value='1'/> Remove</label></td>");
			}
			html("<td class='toplevel-repo'>");
			if (repo && !repo->hide) {
				repo_location = cgit_repourl(repo->url);
				html_link_open(repo_location, NULL, NULL);
				html_txt(repo->name);
				html_link_close();
				free(repo_location);
				html("</td><td>");
				if (html_ntxt(repo->desc, ctx.cfg.max_repodesc_len) < 0)
					html("...");
			} else {
				html_txt(url);
				html("</td><td>");
			}
			html("</td></tr>\n");
		}
		sqlite3_finalize(statement);
	}
	if (rows)
		html("</table>\n");
	else
		html("<p class='muted'>No repositories.</p>\n");
	if (manage) {
		print_repository_options();
		cgit_form_print_submit("Update repositories", TURNSTILE_ACTION);
		html("</form>\n");
	}
}

static void print_settings_form(const struct cgit_organization *organization)
{
	char *location = cgit_site_page_location("org", organization->slug);

	html("<h3>Settings</h3>\n");
	cgit_form_open(location, "stacked-form");
	html_hidden("action", "settings");
	cgit_form_print_input("Name", "name", "text", organization->name,
			      ORGANIZATION_MAX_NAME_LENGTH, "off", 1);
	cgit_form_print_textarea("Description", "description", organization->description,
				 ORGANIZATION_MAX_DESCRIPTION_LENGTH, 0);
	cgit_form_print_submit("Save changes", TURNSTILE_ACTION);
	html("</form>\n");
	free(location);
}

static void print_owners_form(const struct cgit_organization *organization)
{
	char *location = cgit_site_page_location("org", organization->slug);
	sqlite3_stmt *statement;

	html("<h3>Owners</h3>\n");
	cgit_form_open(location, "stacked-form");
	html_hidden("action", "owners");
	statement = cgit_db_prepare(
		"SELECT users.id, users.username FROM organization_owners"
		" JOIN users ON users.id = organization_owners.user_id"
		" WHERE organization_owners.organization_id = ?1"
		" ORDER BY users.username COLLATE NOCASE");
	if (statement) {
		sqlite3_bind_int64(statement, 1, organization->id);
		html("<ul class='owner-list'>\n");
		while (sqlite3_step(statement) == SQLITE_ROW) {
			sqlite3_int64 owner_id = sqlite3_column_int64(statement, 0);
			char *owner_name = cgit_account_display_name(
				owner_id, (const char *)sqlite3_column_text(statement, 1));

			html("<li><label><input type='checkbox' name='");
			html_attr(fmt("remove-owner:%lld", (long long)owner_id));
			html("' value='1'/> Remove</label> ");
			html_txt(owner_name);
			html("</li>\n");
			free(owner_name);
		}
		html("</ul>\n");
		sqlite3_finalize(statement);
	}
	cgit_form_print_input("Add an owner by username", "add-owner", "text", NULL,
			      ACCOUNT_MAX_USERNAME_LENGTH, "off", 0);
	cgit_form_print_submit("Update owners", TURNSTILE_ACTION);
	html("</form>\n");
	free(location);
}

static void print_delete_form(const struct cgit_organization *organization)
{
	char *location = cgit_site_page_location("org", organization->slug);
	char *label = fmtalloc("Type %s to confirm", organization->slug);

	html("<h3>Delete organization</h3>\n");
	cgit_form_open(location, "stacked-form danger-zone");
	html_hidden("action", "delete");
	cgit_form_print_input(label, "confirm-slug", "text", NULL,
			      ORGANIZATION_MAX_SLUG_LENGTH, "off", 1);
	cgit_form_print_submit("Delete organization", TURNSTILE_ACTION);
	html("</form>\n");
	free(label);
	free(location);
}

static void print_organization_page(const struct cgit_organization *organization,
				    struct outcome outcome)
{
	int manage = cgit_organization_can_manage(organization);

	ctx.page.title = organization->name;
	if (outcome.status)
		cgit_form_set_status(outcome.status);
	cgit_print_layout_start();
	html("<div class='organization'>\n<h2>");
	html_txt(organization->name);
	html("</h2>\n");
	if (outcome.error)
		cgit_print_error("%s", outcome.error);
	print_description(organization->description);
	if (manage && !cgit_turnstile_configured()) {
		cgit_form_print_unavailable();
		manage = 0;
	}
	print_repositories(organization, manage);
	if (manage) {
		print_settings_form(organization);
		print_owners_form(organization);
		print_delete_form(organization);
	}
	html("</div>\n");
	cgit_print_layout_end();
}

static struct outcome update_settings(const struct cgit_organization *organization,
				      const struct string_list *fields)
{
	struct organization_fields values;
	sqlite3_stmt *statement;
	const char *error;
	struct outcome outcome = succeeded;

	read_organization_fields(fields, &values);
	error = name_and_description_error(values.name, values.description);
	if (error) {
		outcome = failed(400, error);
		goto done;
	}
	statement = cgit_db_prepare(
		"UPDATE organizations SET name = ?1, description = ?2 WHERE id = ?3");
	if (statement) {
		sqlite3_bind_text(statement, 1, values.name, -1, SQLITE_STATIC);
		sqlite3_bind_text(statement, 2, values.description, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 3, organization->id);
	}
	if (cgit_db_step_done(statement))
		outcome = failed(503, "Could not save your changes. Try again later.");
done:
	release_organization_fields(&values);
	return outcome;
}

static int remove_listed(const struct string_list *fields, const char *prefix,
			 const char *sql, sqlite3_int64 organization_id, int bind_as_integer)
{
	const struct string_list_item *item;
	sqlite3_stmt *statement;
	const char *value;

	for_each_string_list_item(item, fields) {
		if (!skip_prefix(item->string, prefix, &value) || !*value)
			continue;
		statement = cgit_db_prepare(sql);
		if (!statement)
			return -1;
		sqlite3_bind_int64(statement, 1, organization_id);
		if (bind_as_integer)
			sqlite3_bind_int64(statement, 2, strtoll(value, NULL, 10));
		else
			sqlite3_bind_text(statement, 2, value, -1, SQLITE_STATIC);
		if (cgit_db_step_done(statement))
			return -1;
	}
	return 0;
}

static int find_user_id(const char *username, sqlite3_int64 *user_id)
{
	sqlite3_stmt *statement = cgit_db_prepare("SELECT id FROM users WHERE username = ?1");
	int found = 0;

	if (!statement)
		return -1;
	sqlite3_bind_text(statement, 1, username, -1, SQLITE_STATIC);
	if (sqlite3_step(statement) == SQLITE_ROW) {
		*user_id = sqlite3_column_int64(statement, 0);
		found = 1;
	}
	sqlite3_finalize(statement);
	return found;
}

static int count_owners(sqlite3_int64 organization_id)
{
	sqlite3_stmt *statement = cgit_db_prepare(
		"SELECT COUNT(*) FROM organization_owners WHERE organization_id = ?1");
	int owners = -1;

	if (!statement)
		return -1;
	sqlite3_bind_int64(statement, 1, organization_id);
	if (sqlite3_step(statement) == SQLITE_ROW)
		owners = sqlite3_column_int(statement, 0);
	sqlite3_finalize(statement);
	return owners;
}

static struct outcome update_owners(const struct cgit_organization *organization,
				    const struct string_list *fields)
{
	static const struct outcome unavailable = {
		503, "Could not update the owners. Try again later."
	};
	char *new_owner_name = cgit_form_trimmed(fields, "add-owner");
	sqlite3_int64 new_owner_id = 0;
	sqlite3_stmt *statement;
	struct outcome outcome = succeeded;
	int found, owners;

	if (*new_owner_name) {
		found = cgit_account_username_is_valid(new_owner_name) ?
			find_user_id(new_owner_name, &new_owner_id) : 0;
		if (found < 0) {
			outcome = unavailable;
			goto done;
		}
		if (!found) {
			outcome = failed(400, "No member has that username.");
			goto done;
		}
	}
	if (cgit_db_begin()) {
		outcome = unavailable;
		goto done;
	}
	if (new_owner_id) {
		statement = cgit_db_prepare(
			"INSERT OR IGNORE INTO organization_owners (organization_id, user_id)"
			" VALUES (?1, ?2)");
		if (statement) {
			sqlite3_bind_int64(statement, 1, organization->id);
			sqlite3_bind_int64(statement, 2, new_owner_id);
		}
		if (cgit_db_step_done(statement))
			goto rollback;
	}
	if (remove_listed(fields, "remove-owner:",
			  "DELETE FROM organization_owners"
			  " WHERE organization_id = ?1 AND user_id = ?2",
			  organization->id, 1))
		goto rollback;
	owners = count_owners(organization->id);
	if (owners < 0)
		goto rollback;
	if (!owners) {
		cgit_db_rollback();
		outcome = failed(400, "An organization needs at least one owner.");
		goto done;
	}
	if (cgit_db_commit())
		goto rollback;
	goto done;

rollback:
	cgit_db_rollback();
	outcome = unavailable;
done:
	free(new_owner_name);
	return outcome;
}

static struct outcome update_repositories(const struct cgit_organization *organization,
					  const struct string_list *fields)
{
	static const struct outcome unavailable = {
		503, "Could not update the repositories. Try again later."
	};
	const char *added_url = cgit_form_get(fields, "add-repository");
	struct cgit_repo *added = NULL;
	sqlite3_stmt *statement;
	int result;

	if (added_url && *added_url) {
		added = cgit_get_repoinfo(added_url);
		if (!added || !cgit_organization_can_assign_repository(added))
			return failed(403, "You cannot add that repository.");
	}
	if (cgit_db_begin())
		return unavailable;
	if (remove_listed(fields, "remove-repository:",
			  "DELETE FROM organization_repositories"
			  " WHERE organization_id = ?1 AND repository_url = ?2",
			  organization->id, 0)) {
		cgit_db_rollback();
		return unavailable;
	}
	if (added) {
		statement = cgit_db_prepare(
			"INSERT INTO organization_repositories (repository_url, organization_id)"
			" VALUES (?1, ?2)");
		if (statement) {
			sqlite3_bind_text(statement, 1, added->url, -1, SQLITE_STATIC);
			sqlite3_bind_int64(statement, 2, organization->id);
		}
		result = cgit_db_step_done(statement);
		if (result) {
			cgit_db_rollback();
			if (result > 0)
				return failed(409, "That repository already belongs to an organization.");
			return unavailable;
		}
	}
	if (cgit_db_commit()) {
		cgit_db_rollback();
		return unavailable;
	}
	return succeeded;
}

static struct outcome delete_organization(const struct cgit_organization *organization,
					  const struct string_list *fields)
{
	char *confirmation = cgit_form_trimmed(fields, "confirm-slug");
	sqlite3_stmt *statement;
	int matches = !strcasecmp(confirmation, organization->slug);

	free(confirmation);
	if (!matches)
		return failed(400, "Type the organization's short name to confirm.");
	statement = cgit_db_prepare("DELETE FROM organizations WHERE id = ?1");
	if (statement)
		sqlite3_bind_int64(statement, 1, organization->id);
	if (cgit_db_step_done(statement))
		return failed(503, "Could not delete the organization. Try again later.");
	return succeeded;
}

static void handle_organization_post(const struct cgit_organization *organization)
{
	struct string_list fields;
	struct outcome outcome;
	const char *action;
	int deleted = 0;

	if (!cgit_account_signed_in()) {
		redirect_to("signin", NULL);
		return;
	}
	if (cgit_form_read(&fields)) {
		outcome = failed(400, "Could not read the form. Try again.");
		goto finish;
	}
	if (!cgit_organization_can_manage(organization)) {
		outcome = failed(403, "Only owners of this organization can change it.");
		goto finish;
	}
	outcome = check_submission(&fields);
	if (outcome.error)
		goto finish;

	action = cgit_form_get(&fields, "action");
	if (!action)
		outcome = failed(400, "Could not read the form. Try again.");
	else if (!strcmp(action, "settings"))
		outcome = update_settings(organization, &fields);
	else if (!strcmp(action, "owners"))
		outcome = update_owners(organization, &fields);
	else if (!strcmp(action, "repositories"))
		outcome = update_repositories(organization, &fields);
	else if (!strcmp(action, "delete")) {
		outcome = delete_organization(organization, &fields);
		deleted = !outcome.error;
	} else
		outcome = failed(400, "Could not read the form. Try again.");

finish:
	cgit_form_clear(&fields);
	if (outcome.error)
		print_organization_page(organization, outcome);
	else if (deleted)
		redirect_to("orgs", NULL);
	else
		redirect_to("org", organization->slug);
}

void cgit_print_organization(void)
{
	struct cgit_organization organization;
	int found = cgit_organization_find(ctx.qry.organization, &organization);

	if (found < 0) {
		ctx.page.title = "Organizations";
		cgit_print_error_page(503, "Service Unavailable",
				      "Could not load this organization. Try again later.");
		return;
	}
	if (!found) {
		ctx.page.title = "Organizations";
		cgit_print_error_page(404, "Not found", "No organization has that name.");
		return;
	}
	if (cgit_request_is_post())
		handle_organization_post(&organization);
	else
		print_organization_page(&organization, succeeded);
	cgit_organization_release(&organization);
}
