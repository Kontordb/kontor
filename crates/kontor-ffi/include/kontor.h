/*
 * Kontor's C ABI (spec doc 17 W12, D-20). Link with libkontor_ffi (the
 * static or the shared library that `cargo build -p kontor-ffi` makes).
 *
 * A failing call returns NULL, or -1, and stores its reason in *error if
 * error is not NULL; free that with kontor_string_free. A handle may be
 * used from any thread; params and answers from one thread at a time, and
 * none of them while it is being freed or closed. Text is UTF-8, passed
 * with its length; text that comes out also ends with a NUL, which the
 * length leaves out. Column names and reasons come as C strings only: a
 * NUL in one ends it. Every pointer a call returns stays valid until the
 * object it came from is freed.
 */
#ifndef KONTOR_H
#define KONTOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Kontor kontor;
typedef struct Params kontor_params;
typedef struct Answer kontor_answer;

enum {
    KONTOR_NONE = -1, /* no such cell */
    KONTOR_NULL = 0,
    KONTOR_BOOL = 1,
    KONTOR_INT = 2,
    KONTOR_FLOAT = 3,
    KONTOR_TEXT = 4,  /* also every type with no cell of its own */
    KONTOR_BYTES = 5,
};

/* Opens the domain of the device in dir, which the kontor program set up. */
kontor *kontor_open(const char *dir, char **error);
/* Closes the domain, and returns once it is closed. */
void kontor_close(kontor *k);
/* 1 if the node could be reached when the domain was opened, 0 if not
 * (writes then wait on the device), -1 if the domain stopped. */
int kontor_online(const kontor *k);
/* Runs one statement; params may be NULL. */
kontor_answer *kontor_run(const kontor *k, const char *sql,
                          const kontor_params *params, char **error);
void kontor_string_free(char *s);

kontor_params *kontor_params_new(void);
void kontor_params_free(kontor_params *p);
/* Each adds the next parameter: 0 if it did, -1 if not. */
int kontor_params_null(kontor_params *p);
int kontor_params_bool(kontor_params *p, int v);
int kontor_params_int(kontor_params *p, int64_t v);
int kontor_params_float(kontor_params *p, double v);
int kontor_params_text(kontor_params *p, const uint8_t *at, size_t len);
int kontor_params_bytes(kontor_params *p, const uint8_t *at, size_t len);

void kontor_answer_free(kontor_answer *a);
size_t kontor_answer_columns(const kontor_answer *a);
const char *kontor_answer_column(const kontor_answer *a, size_t i);
size_t kontor_answer_rows(const kontor_answer *a);
uint64_t kontor_answer_changed(const kontor_answer *a);
int kontor_answer_type(const kontor_answer *a, size_t row, size_t column);
int kontor_answer_bool(const kontor_answer *a, size_t row, size_t column);
int64_t kontor_answer_int(const kontor_answer *a, size_t row, size_t column);
double kontor_answer_float(const kontor_answer *a, size_t row, size_t column);
/* Text and bytes cells; *len (if len is not NULL) gets their length.
 * Empty bytes give a pointer that is not NULL but must not be read. */
const uint8_t *kontor_answer_bytes(const kontor_answer *a, size_t row,
                                   size_t column, size_t *len);

#ifdef __cplusplus
}
#endif

#endif
