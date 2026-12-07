// Package kontor is Kontor for Go: a device's domain, and SQL on it,
// through the C ABI of kontor-ffi.
//
//	k, err := kontor.Open("/home/me/.kontor")
//	if err != nil { ... }
//	defer k.Close()
//	a, err := k.Run("SELECT email FROM shop.customers WHERE id = $1", 1)
//
// Set the device up with the kontor program first. Build kontor-ffi
// (cargo build --release -p kontor-ffi) before this package: it links
// target/release/libkontor_ffi.a. Values are nil, bool, int64 (and the
// smaller integer types), float64, string and []byte; values of other SQL types
// come back as strings, and go in as strings that the statement casts, as
// in CAST($1 AS DATE).
package kontor

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/kontor-ffi/include
#cgo LDFLAGS: ${SRCDIR}/../../target/release/libkontor_ffi.a -ldl -lm -lpthread
#include <stdlib.h>
#include "kontor.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// Domain is a device's domain, open. Any goroutine may use it.
type Domain struct {
	mu sync.RWMutex
	k  *C.kontor
}

// Answer is what a statement did: its columns, its rows, and how many rows
// it changed.
type Answer struct {
	Columns []string
	Rows    [][]any
	Changed uint64
}

// ErrClosed is returned by a domain that was closed.
var ErrClosed = errors.New("kontor: the domain is closed")

func failure(e *C.char) error {
	defer C.kontor_string_free(e)
	return errors.New(C.GoString(e))
}

// Open opens the domain of the device in dir, which the kontor program set
// up.
func Open(dir string) (*Domain, error) {
	d := C.CString(dir)
	defer C.free(unsafe.Pointer(d))
	var e *C.char
	k := C.kontor_open(d, &e)
	if k == nil {
		return nil, failure(e)
	}
	return &Domain{k: k}, nil
}

// Close closes the domain.
func (d *Domain) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	C.kontor_close(d.k)
	d.k = nil
}

// Online says whether the node could be reached when the domain was
// opened. If not, writes wait on the device until it can be.
func (d *Domain) Online() (bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.k == nil {
		return false, ErrClosed
	}
	return C.kontor_online(d.k) == 1, nil
}

func bind(p *C.kontor_params, v any) error {
	var r C.int
	switch v := v.(type) {
	case nil:
		r = C.kontor_params_null(p)
	case bool:
		b := C.int(0)
		if v {
			b = 1
		}
		r = C.kontor_params_bool(p, b)
	case int:
		r = C.kontor_params_int(p, C.int64_t(v))
	case int8:
		r = C.kontor_params_int(p, C.int64_t(v))
	case int16:
		r = C.kontor_params_int(p, C.int64_t(v))
	case int32:
		r = C.kontor_params_int(p, C.int64_t(v))
	case int64:
		r = C.kontor_params_int(p, C.int64_t(v))
	case uint8:
		r = C.kontor_params_int(p, C.int64_t(v))
	case uint16:
		r = C.kontor_params_int(p, C.int64_t(v))
	case uint32:
		r = C.kontor_params_int(p, C.int64_t(v))
	case float32:
		r = C.kontor_params_float(p, C.double(v))
	case float64:
		r = C.kontor_params_float(p, C.double(v))
	case string:
		b := []byte(v)
		r = C.kontor_params_text(p, bytesAt(b), C.size_t(len(b)))
		runtime.KeepAlive(b)
	case []byte:
		r = C.kontor_params_bytes(p, bytesAt(v), C.size_t(len(v)))
		runtime.KeepAlive(v)
	default:
		return fmt.Errorf("kontor: a parameter of type %T", v)
	}
	if r != 0 {
		return fmt.Errorf("kontor: the parameter %v was refused", v)
	}
	return nil
}

func bytesAt(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Run runs one statement, with values for its parameters ($1, $2 and so
// on). Writes commit unless a transaction is open: BEGIN, COMMIT and
// ROLLBACK are statements too.
func (d *Domain) Run(sql string, params ...any) (*Answer, error) {
	p := C.kontor_params_new()
	defer C.kontor_params_free(p)
	for _, v := range params {
		if err := bind(p, v); err != nil {
			return nil, err
		}
	}
	s := C.CString(sql)
	defer C.free(unsafe.Pointer(s))
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.k == nil {
		return nil, ErrClosed
	}
	var e *C.char
	a := C.kontor_run(d.k, s, p, &e)
	if a == nil {
		return nil, failure(e)
	}
	defer C.kontor_answer_free(a)
	out := &Answer{Changed: uint64(C.kontor_answer_changed(a))}
	columns := int(C.kontor_answer_columns(a))
	for i := 0; i < columns; i++ {
		out.Columns = append(out.Columns, C.GoString(C.kontor_answer_column(a, C.size_t(i))))
	}
	rows := int(C.kontor_answer_rows(a))
	for r := 0; r < rows; r++ {
		row := make([]any, columns)
		for c := 0; c < columns; c++ {
			row[c] = cell(a, C.size_t(r), C.size_t(c))
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

func cell(a *C.kontor_answer, r, c C.size_t) any {
	switch C.kontor_answer_type(a, r, c) {
	case C.KONTOR_BOOL:
		return C.kontor_answer_bool(a, r, c) != 0
	case C.KONTOR_INT:
		return int64(C.kontor_answer_int(a, r, c))
	case C.KONTOR_FLOAT:
		return float64(C.kontor_answer_float(a, r, c))
	case C.KONTOR_TEXT, C.KONTOR_BYTES:
		var n C.size_t
		at := C.kontor_answer_bytes(a, r, c, &n)
		b := C.GoBytes(unsafe.Pointer(at), C.int(n))
		if C.kontor_answer_type(a, r, c) == C.KONTOR_TEXT {
			return string(b)
		}
		return b
	default:
		return nil
	}
}
