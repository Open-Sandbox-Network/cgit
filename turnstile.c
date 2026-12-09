/* turnstile.c: Cloudflare Turnstile widget and server-side validation
 *
 * Licensed under GNU General Public License v2
 *   (see COPYING for full license text)
 */

#include "cgit.h"
#include "turnstile.h"
#include "html.h"
#include "ratelimit.h"

#include <curl/curl.h>

#define SITEVERIFY_URL "https://challenges.cloudflare.com/turnstile/v0/siteverify"
#define MAX_TOKEN_LENGTH 2048
#define MAX_RESPONSE_BYTES (16 * 1024)

static char *secret_key;
static int secret_key_loaded;

static const char *read_secret_key(void)
{
	char *line = NULL;
	size_t size;

	if (secret_key_loaded)
		return secret_key;
	secret_key_loaded = 1;
	if (!ctx.cfg.turnstile_secret_file || !*ctx.cfg.turnstile_secret_file) {
		fprintf(stderr, "[cgit] turnstile-secret-file is not set in cgitrc\n");
		return NULL;
	}
	if (read_first_line(ctx.cfg.turnstile_secret_file, &line, &size)) {
		fprintf(stderr, "[cgit] Could not read turnstile-secret-file\n");
		free(line);
		return NULL;
	}
	secret_key = trim_end(line, '\r');
	free(line);
	if (!secret_key)
		fprintf(stderr, "[cgit] turnstile-secret-file is empty\n");
	return secret_key;
}

int cgit_turnstile_configured(void)
{
	if (!ctx.cfg.turnstile_site_key || !*ctx.cfg.turnstile_site_key) {
		fprintf(stderr, "[cgit] turnstile-site-key is not set in cgitrc\n");
		return 0;
	}
	return read_secret_key() != NULL;
}

void cgit_turnstile_print_widget(const char *action)
{
	static int script_printed;

	html("<div class='cf-turnstile' data-appearance='interaction-only' data-sitekey='");
	html_attr(ctx.cfg.turnstile_site_key);
	html("' data-action='");
	html_attr(action);
	html("'></div>\n");
	if (script_printed)
		return;
	script_printed = 1;
	html("<script src='https://challenges.cloudflare.com/turnstile/v0/api.js' async defer></script>\n");
}

struct response_buffer {
	char data[MAX_RESPONSE_BYTES + 1];
	size_t length;
};

static size_t collect_response(char *chunk, size_t size, size_t count, void *destination)
{
	struct response_buffer *buffer = destination;
	size_t bytes = size * count;

	if (bytes > MAX_RESPONSE_BYTES - buffer->length)
		return 0;
	memcpy(buffer->data + buffer->length, chunk, bytes);
	buffer->length += bytes;
	buffer->data[buffer->length] = '\0';
	return bytes;
}

static const char *find_json_value(const char *json, const char *key)
{
	size_t key_length = strlen(key);
	const char *cursor = json;

	while ((cursor = strchr(cursor, '"'))) {
		cursor++;
		if (strncmp(cursor, key, key_length) || cursor[key_length] != '"')
			continue;
		cursor += key_length + 1;
		while (isspace(*cursor))
			cursor++;
		if (*cursor != ':')
			continue;
		cursor++;
		while (isspace(*cursor))
			cursor++;
		return cursor;
	}
	return NULL;
}

static int json_string_equals(const char *value, const char *expected)
{
	size_t expected_length = strlen(expected);

	if (!value || *value != '"')
		return 0;
	value++;
	return !strncasecmp(value, expected, expected_length) && value[expected_length] == '"';
}

static int uses_test_site_key(void)
{
	const char *key = ctx.cfg.turnstile_site_key;

	return strlen(key) == 24 && strchr("123", key[0]) && key[1] == 'x' &&
	       strspn(key + 2, "0") == 20;
}

static char *request_hostname(void)
{
	const char *host = ctx.env.http_host;

	if (!host || !*host)
		return NULL;
	if (*host == '[')
		return xstrndup(host + 1, strcspn(host + 1, "]"));
	return xstrndup(host, strcspn(host, ":"));
}

static int response_accepts(const char *json, const char *action)
{
	const char *success = find_json_value(json, "success");
	char *hostname;
	int accepted;

	if (!success || strncmp(success, "true", 4))
		return 0;
	if (uses_test_site_key())
		return 1;
	hostname = request_hostname();
	accepted = hostname &&
		   json_string_equals(find_json_value(json, "action"), action) &&
		   json_string_equals(find_json_value(json, "hostname"), hostname);
	free(hostname);
	return accepted;
}

static int append_field(struct strbuf *body, CURL *curl, const char *name, const char *value)
{
	char *escaped = curl_easy_escape(curl, value, 0);

	if (!escaped)
		return -1;
	if (body->len)
		strbuf_addch(body, '&');
	strbuf_addf(body, "%s=%s", name, escaped);
	curl_free(escaped);
	return 0;
}

int cgit_turnstile_verify(const char *token, const char *action)
{
	struct response_buffer *response;
	struct strbuf body = STRBUF_INIT;
	const char *secret = read_secret_key();
	long status = 0;
	int accepted = 0;
	CURLcode result;
	CURL *curl;

	if (!secret || !token || !*token || strlen(token) > MAX_TOKEN_LENGTH)
		return 0;
	if (curl_global_init(CURL_GLOBAL_DEFAULT))
		return 0;
	curl = curl_easy_init();
	if (!curl) {
		curl_global_cleanup();
		return 0;
	}
	response = xcalloc(1, sizeof(*response));

	if (append_field(&body, curl, "secret", secret) ||
	    append_field(&body, curl, "response", token) ||
	    (cgit_client_address() &&
	     append_field(&body, curl, "remoteip", cgit_client_address())))
		goto done;

	curl_easy_setopt(curl, CURLOPT_URL, SITEVERIFY_URL);
	curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
	curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.buf);
	curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)body.len);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
	curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect_response);
	curl_easy_setopt(curl, CURLOPT_WRITEDATA, response);

	result = curl_easy_perform(curl);
	if (result != CURLE_OK) {
		fprintf(stderr, "[cgit] Turnstile validation failed: %s\n",
			curl_easy_strerror(result));
		goto done;
	}
	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
	if (status != 200) {
		fprintf(stderr, "[cgit] Turnstile validation returned HTTP %ld\n", status);
		goto done;
	}
	accepted = response_accepts(response->data, action);

done:
	strbuf_release(&body);
	free(response);
	curl_easy_cleanup(curl);
	curl_global_cleanup();
	return accepted;
}
