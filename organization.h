#ifndef ORGANIZATION_H
#define ORGANIZATION_H

#include "cgit.h"

#define ORGANIZATION_MAX_SLUG_LENGTH 39
#define ORGANIZATION_MAX_NAME_LENGTH 100
#define ORGANIZATION_MAX_DESCRIPTION_LENGTH 500

struct cgit_organization {
	sqlite3_int64 id;
	char *slug;
	char *name;
	char *description;
};

extern int cgit_organization_find(const char *slug, struct cgit_organization *organization);
extern void cgit_organization_release(struct cgit_organization *organization);
extern int cgit_organization_slug_is_valid(const char *slug);
extern int cgit_organization_is_owned_by(sqlite3_int64 organization_id, sqlite3_int64 user_id);
extern int cgit_organization_can_manage(const struct cgit_organization *organization);
extern int cgit_organization_can_assign_repository(const struct cgit_repo *repo);
extern void cgit_organization_apply_sections(void);

#endif /* ORGANIZATION_H */
