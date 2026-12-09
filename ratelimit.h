#ifndef RATELIMIT_H
#define RATELIMIT_H

#define RATE_LIMIT_MAX_WINDOW_SECONDS (24 * 60 * 60)
#define RATE_LIMIT_COMMENT_USER_BUCKET "comment-user:%lld"
#define RATE_LIMIT_ORGANIZATION_USER_BUCKET "organization-user:%lld"

extern const char *cgit_client_address(void);
extern int cgit_rate_limit_reached(const char *bucket, int limit, int window_seconds);
extern void cgit_rate_limit_record(const char *bucket);

#endif /* RATELIMIT_H */
