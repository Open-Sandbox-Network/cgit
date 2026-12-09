#ifndef DB_H
#define DB_H

#include "cgit.h"

extern sqlite3 *cgit_db(void);
extern sqlite3_stmt *cgit_db_prepare(const char *sql);
extern int cgit_db_step_done(sqlite3_stmt *statement);
extern int cgit_db_begin(void);
extern int cgit_db_commit(void);
extern void cgit_db_rollback(void);

#endif /* DB_H */
