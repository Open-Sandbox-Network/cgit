/* ui-comments.c: comments on repositories by signed-in members
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "ui-comments.h"
#include "account.h"
#include "db.h"
#include "form.h"
#include "html.h"
#include "ratelimit.h"
#include "turnstile.h"
#include "ui-shared.h"

#define COMMENTS_PER_PAGE 50
#define MAX_COMMENT_CHARACTERS 4000
#define COMMENTS_PER_USER_PER_HOUR 20
#define COMMENT_WINDOW_SECONDS (60 * 60)
#define TURNSTILE_ACTION "comment"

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

static size_t count_characters(const char *text)
{
	size_t characters = 0;

	for (; *text; text++)
		if (((unsigned char)*text & 0xc0) != 0x80)
			characters++;
	return characters;
}

static int current_offset(void)
{
	return ctx.qry.ofs > 0 ? ctx.qry.ofs : 0;
}

static void print_pager_link(const char *label, int offset)
{
	char *location = cgit_repo_page_location(ctx.repo->url, "comments");
	char *paged = offset ? fmtalloc("%s%cofs=%d", location,
					strchr(location, '?') ? '&' : '?', offset)
			     : xstrdup(location);

	html("<li>");
	html_link_open(paged, NULL, NULL);
	html_txt(label);
	html_link_close();
	html("</li>");
	free(paged);
	free(location);
}

static void print_delete_form(sqlite3_int64 comment_id)
{
	char *location = cgit_repo_page_location(ctx.repo->url, "comments");

	cgit_form_open(location, "comment-delete");
	html_hidden("action", "delete");
	html_hidden("comment", fmt("%lld", (long long)comment_id));
	html("<button type='submit'>Remove</button></form>");
	free(location);
}

static void print_comment(sqlite3_stmt *statement)
{
	sqlite3_int64 comment_id = sqlite3_column_int64(statement, 0);
	int is_guest = sqlite3_column_type(statement, 1) == SQLITE_NULL;
	sqlite3_int64 author_id = sqlite3_column_int64(statement, 1);

	html("<article class='comment'>\n<header>");
	html("<strong>");
	html_txt((const char *)sqlite3_column_text(statement, 2));
	html("</strong>");
	if (is_guest)
		html(" <span class='comment-guest'>guest</span>");
	html(" ");
	cgit_print_age(sqlite3_column_int64(statement, 4), 0, -1);
	if (cgit_account_signed_in() &&
	    (ctx.account.is_site_admin || (!is_guest && author_id == ctx.account.user_id)))
		print_delete_form(comment_id);
	html("</header>\n<div class='comment-body'>");
	html_txt((const char *)sqlite3_column_text(statement, 3));
	html("</div>\n</article>\n");
}

static void print_comment_list(void)
{
	sqlite3_stmt *statement;
	int offset = current_offset();
	int rows = 0, has_more = 0;

	statement = cgit_db_prepare(
		"SELECT comments.id, comments.user_id,"
		" COALESCE(users.username, comments.author_name),"
		" comments.body, comments.created_at"
		" FROM comments LEFT JOIN users ON users.id = comments.user_id"
		" WHERE comments.repository_url = ?1"
		" ORDER BY comments.id DESC LIMIT ?2 OFFSET ?3");
	if (!statement) {
		cgit_print_error("Could not load comments. Try again later.");
		return;
	}
	sqlite3_bind_text(statement, 1, ctx.repo->url, -1, SQLITE_STATIC);
	sqlite3_bind_int(statement, 2, COMMENTS_PER_PAGE + 1);
	sqlite3_bind_int(statement, 3, offset);
	while (sqlite3_step(statement) == SQLITE_ROW) {
		if (rows++ == COMMENTS_PER_PAGE) {
			has_more = 1;
			break;
		}
		print_comment(statement);
	}
	sqlite3_finalize(statement);

	if (!rows && !offset)
		html("<p class='muted'>No comments yet.</p>\n");
	if (!offset && !has_more)
		return;
	html("<ul class='pager'>");
	if (offset)
		print_pager_link("Newer", offset > COMMENTS_PER_PAGE ? offset - COMMENTS_PER_PAGE : 0);
	if (has_more)
		print_pager_link("Older", offset + COMMENTS_PER_PAGE);
	html("</ul>\n");
}

static void print_comment_form(const char *draft_body)
{
	char *location;

	if (!cgit_account_signed_in()) {
		html("<p class='muted'>");
		cgit_site_page_link("Sign in", "signin", NULL);
		html(" to comment.</p>\n");
		return;
	}
	if (!cgit_turnstile_configured()) {
		cgit_form_print_unavailable();
		return;
	}
	location = cgit_repo_page_location(ctx.repo->url, "comments");
	cgit_form_open(location, "stacked-form comment-form");
	html_hidden("action", "post");
	html("<p class='muted'>Commenting as ");
	html_txt(ctx.account.username);
	html("</p>\n");
	cgit_form_print_textarea("Comment", "body", draft_body, MAX_COMMENT_CHARACTERS, 1);
	cgit_form_print_submit("Post comment", TURNSTILE_ACTION);
	html("</form>\n");
	free(location);
}

static void print_comments_page(struct outcome outcome, const char *draft_body)
{
	ctx.page.title = fmtalloc("Comments - %s", ctx.repo->name);
	if (outcome.status)
		cgit_form_set_status(outcome.status);
	cgit_print_layout_start();
	html("<div class='comments'>\n");
	if (outcome.error)
		cgit_print_error("%s", outcome.error);
	if (!cgit_db()) {
		cgit_print_error("Comments are unavailable right now. Try again later.");
	} else {
		if (!current_offset())
			print_comment_form(draft_body);
		print_comment_list();
	}
	html("</div>\n");
	cgit_print_layout_end();
}

static struct outcome delete_comment(const struct string_list *fields)
{
	const char *comment = cgit_form_get(fields, "comment");
	sqlite3_stmt *statement;

	statement = cgit_db_prepare(
		"DELETE FROM comments WHERE id = ?1 AND repository_url = ?2"
		" AND (?3 OR user_id = ?4)");
	if (statement) {
		sqlite3_bind_int64(statement, 1, comment ? strtoll(comment, NULL, 10) : 0);
		sqlite3_bind_text(statement, 2, ctx.repo->url, -1, SQLITE_STATIC);
		sqlite3_bind_int(statement, 3, ctx.account.is_site_admin);
		sqlite3_bind_int64(statement, 4, ctx.account.user_id);
	}
	if (cgit_db_step_done(statement))
		return failed(503, "Could not remove the comment. Try again later.");
	if (!sqlite3_changes(cgit_db()))
		return failed(403, "You cannot remove that comment.");
	return succeeded;
}

static struct outcome post_comment(const struct string_list *fields, const char *body)
{
	char rate_limit_bucket[64];
	sqlite3_stmt *statement;

	if (!cgit_turnstile_configured())
		return failed(503, "This form is unavailable right now. Try again later.");
	if (!cgit_form_passes_turnstile(fields, TURNSTILE_ACTION))
		return failed(403, "Could not confirm that you are human. Try again.");
	if (!*body)
		return failed(400, "Write a comment before posting.");
	if (count_characters(body) > MAX_COMMENT_CHARACTERS)
		return failed(400, "Keep your comment to 4000 characters or fewer.");
	xsnprintf(rate_limit_bucket, sizeof(rate_limit_bucket), RATE_LIMIT_COMMENT_USER_BUCKET,
		  (long long)ctx.account.user_id);
	if (cgit_rate_limit_reached(rate_limit_bucket, COMMENTS_PER_USER_PER_HOUR,
				    COMMENT_WINDOW_SECONDS))
		return failed(429, "You are commenting too often. Wait a while and try again.");

	statement = cgit_db_prepare(
		"INSERT INTO comments (repository_url, user_id, author_name, body, created_at)"
		" VALUES (?1, ?2, ?3, ?4, ?5)");
	if (statement) {
		sqlite3_bind_text(statement, 1, ctx.repo->url, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 2, ctx.account.user_id);
		sqlite3_bind_text(statement, 3, ctx.account.username, -1, SQLITE_STATIC);
		sqlite3_bind_text(statement, 4, body, -1, SQLITE_STATIC);
		sqlite3_bind_int64(statement, 5, time(NULL));
	}
	if (cgit_db_step_done(statement))
		return failed(503, "Could not post your comment. Try again later.");
	cgit_rate_limit_record(rate_limit_bucket);
	return succeeded;
}

void cgit_print_comments(void)
{
	struct string_list fields;
	struct outcome outcome;
	const char *action;
	char *body = NULL;
	char *location;

	if (!cgit_request_is_post()) {
		print_comments_page(succeeded, NULL);
		return;
	}
	if (!cgit_account_signed_in()) {
		location = cgit_site_page_location("signin", NULL);
		cgit_account_redirect(location, NULL);
		free(location);
		return;
	}
	if (cgit_form_read(&fields) || !cgit_form_passes_csrf(&fields)) {
		cgit_form_clear(&fields);
		print_comments_page(failed(403, "Could not save your changes. "
					   "Reload the page and try again."), NULL);
		return;
	}
	body = cgit_form_trimmed(&fields, "body");
	action = cgit_form_get(&fields, "action");

	if (!cgit_db())
		outcome = failed(503, NULL);
	else if (action && !strcmp(action, "delete"))
		outcome = delete_comment(&fields);
	else
		outcome = post_comment(&fields, body);
	cgit_form_clear(&fields);

	if (outcome.status) {
		print_comments_page(outcome, body);
	} else {
		location = cgit_repo_page_location(ctx.repo->url, "comments");
		cgit_account_redirect(location, NULL);
		free(location);
	}
	free(body);
}
