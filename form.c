/* form.c: bounded parsing of url-encoded POST bodies
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "form.h"
#include "html.h"
#include "account.h"
#include "turnstile.h"
#include "ui-shared.h"

#define MAX_FORM_BODY_BYTES (64 * 1024)
#define MAX_FORM_FIELDS 1024

static struct string_list *fields_being_parsed;

int cgit_request_is_post(void)
{
	return ctx.env.request_method && !strcmp(ctx.env.request_method, "POST");
}

static int is_url_encoded(void)
{
	static const char expected[] = "application/x-www-form-urlencoded";
	const char *type = ctx.env.content_type;

	if (!type || strncasecmp(type, expected, strlen(expected)))
		return 0;
	type += strlen(expected);
	return !*type || *type == ';' || *type == ' ';
}

static void collect_field(const char *name, const char *value)
{
	struct string_list_item *item;

	if (fields_being_parsed->nr >= MAX_FORM_FIELDS ||
	    cgit_form_get(fields_being_parsed, name))
		return;
	item = string_list_append(fields_being_parsed, name);
	item->util = xstrdup(value ? value : "");
}

static int origin_matches_host(const char *origin)
{
	const char *host = ctx.env.http_host;
	const char *separator = strstr(origin, "://");

	if (!host || !separator)
		return 0;
	return !strcasecmp(separator + 3, host);
}

static int is_same_origin_request(void)
{
	const char *fetch_site = getenv("HTTP_SEC_FETCH_SITE");
	const char *origin = getenv("HTTP_ORIGIN");

	if (fetch_site)
		return !strcmp(fetch_site, "same-origin") || !strcmp(fetch_site, "none");
	if (origin)
		return origin_matches_host(origin);
	return 1;
}

int cgit_form_read(struct string_list *fields)
{
	size_t expected_length = ctx.env.content_length;
	size_t received = 0;
	ssize_t chunk;
	char *body;

	string_list_init_dup(fields);
	if (!is_same_origin_request() || !is_url_encoded() ||
	    expected_length > MAX_FORM_BODY_BYTES)
		return -1;

	body = xmalloc(expected_length + 1);
	while (received < expected_length) {
		chunk = xread(STDIN_FILENO, body + received, expected_length - received);
		if (chunk <= 0)
			break;
		received += chunk;
	}
	if (received != expected_length) {
		free(body);
		return -1;
	}
	body[received] = '\0';

	fields_being_parsed = fields;
	http_parse_querystring(body, collect_field);
	fields_being_parsed = NULL;
	free(body);
	return 0;
}

const char *cgit_form_get(const struct string_list *fields, const char *name)
{
	const struct string_list_item *item;

	for_each_string_list_item(item, fields)
		if (!strcmp(item->string, name))
			return item->util;
	return NULL;
}

void cgit_form_clear(struct string_list *fields)
{
	string_list_clear(fields, 1);
}

int cgit_form_passes_turnstile(const struct string_list *fields, const char *action)
{
	return cgit_turnstile_verify(cgit_form_get(fields, "cf-turnstile-response"), action);
}

int cgit_form_passes_csrf(const struct string_list *fields)
{
	return cgit_account_csrf_matches(cgit_form_get(fields, "csrf"));
}

char *cgit_form_trimmed(const struct string_list *fields, const char *name)
{
	struct strbuf value = STRBUF_INIT;

	strbuf_addstr(&value, cgit_form_get(fields, name) ? cgit_form_get(fields, name) : "");
	strbuf_trim(&value);
	return strbuf_detach(&value, NULL);
}

static int is_invisible_code_point(unsigned int code_point)
{
	return code_point == 0xad || code_point == 0x61c || code_point == 0x180e ||
	       (code_point >= 0x200b && code_point <= 0x200f) ||
	       (code_point >= 0x2028 && code_point <= 0x202e) ||
	       (code_point >= 0x2060 && code_point <= 0x206f) ||
	       code_point == 0xfeff ||
	       (code_point >= 0xfff9 && code_point <= 0xfffb);
}

static int decode_utf8(const unsigned char **cursor, unsigned int *code_point)
{
	const unsigned char *bytes = *cursor;
	int continuation_bytes, i;

	if (bytes[0] < 0x80) {
		*code_point = bytes[0];
		continuation_bytes = 0;
	} else if ((bytes[0] & 0xe0) == 0xc0) {
		*code_point = bytes[0] & 0x1f;
		continuation_bytes = 1;
	} else if ((bytes[0] & 0xf0) == 0xe0) {
		*code_point = bytes[0] & 0x0f;
		continuation_bytes = 2;
	} else if ((bytes[0] & 0xf8) == 0xf0) {
		*code_point = bytes[0] & 0x07;
		continuation_bytes = 3;
	} else {
		return -1;
	}
	for (i = 1; i <= continuation_bytes; i++) {
		if ((bytes[i] & 0xc0) != 0x80)
			return -1;
		*code_point = (*code_point << 6) | (bytes[i] & 0x3f);
	}
	*cursor = bytes + continuation_bytes + 1;
	return 0;
}

int cgit_form_is_plain_single_line(const char *text)
{
	const unsigned char *cursor = (const unsigned char *)text;
	unsigned int code_point;

	while (*cursor) {
		if (decode_utf8(&cursor, &code_point))
			return 0;
		if (code_point < ' ' || (code_point >= 0x7f && code_point < 0xa0) ||
		    is_invisible_code_point(code_point))
			return 0;
	}
	return 1;
}

void cgit_form_open(const char *location, const char *class)
{
	html("<form method='post' action='");
	html_attr(location);
	html("'");
	if (class) {
		html(" class='");
		html_attr(class);
		html("'");
	}
	html(">\n");
	cgit_account_print_csrf_field();
}

void cgit_form_print_input(const char *label, const char *name, const char *type,
			   const char *value, int max_length,
			   const char *autocomplete, int required)
{
	html("<label>");
	html_txt(label);
	html("<input type='");
	html_attr(type);
	html("' name='");
	html_attr(name);
	html("'");
	if (value) {
		html(" value='");
		html_attr(value);
		html("'");
	}
	if (max_length > 0)
		htmlf(" maxlength='%d'", max_length);
	if (autocomplete) {
		html(" autocomplete='");
		html_attr(autocomplete);
		html("'");
	}
	if (required)
		html(" required");
	html("/></label>\n");
}

void cgit_form_print_textarea(const char *label, const char *name,
			      const char *value, int max_length, int required)
{
	html("<label>");
	html_txt(label);
	html("<textarea rows='5' name='");
	html_attr(name);
	html("'");
	if (max_length > 0)
		htmlf(" maxlength='%d'", max_length);
	if (required)
		html(" required");
	html(">");
	if (value)
		html_txt(value);
	html("</textarea></label>\n");
}

void cgit_form_print_submit(const char *label, const char *turnstile_action)
{
	if (turnstile_action)
		cgit_turnstile_print_widget(turnstile_action);
	html("<button type='submit'>");
	html_txt(label);
	html("</button>\n");
}

void cgit_form_print_unavailable(void)
{
	cgit_print_error("This form is unavailable right now. Try again later.");
}

void cgit_form_set_status(int status)
{
	ctx.page.status = status;
	switch (status) {
	case 400:
		ctx.page.statusmsg = "Bad Request";
		break;
	case 403:
		ctx.page.statusmsg = "Forbidden";
		break;
	case 404:
		ctx.page.statusmsg = "Not Found";
		break;
	case 409:
		ctx.page.statusmsg = "Conflict";
		break;
	case 429:
		ctx.page.statusmsg = "Too Many Requests";
		break;
	default:
		ctx.page.status = 503;
		ctx.page.statusmsg = "Service Unavailable";
	}
}
