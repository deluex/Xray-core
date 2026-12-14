// Package main exposes Xray-core as a C shared library so a host process
// (for example CPython through ctypes) can start and stop the proxy in
// process instead of spawning a separate executable.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// buildTag is injected at build time with
// -X github.com/xtls/xray-core/python/cshared.buildTag=<git describe>.
var buildTag = "dev"

var (
	mu       sync.Mutex
	instance *core.Instance
	running  atomic.Bool
)

func main() {}

func panicError(ret **C.char) {
	if r := recover(); r != nil {
		*ret = C.CString(fmt.Sprintf("panic: %v\n%s", r, debug.Stack()))
	}
}

func errorString(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

// XrayStartJSON starts an Xray instance from a JSON/JSONC configuration.
// It returns NULL on success or a malloc'ed error string on failure; the
// caller must release non-NULL results with XrayFreeString.
//
//export XrayStartJSON
func XrayStartJSON(configJSON *C.char) (ret *C.char) {
	defer panicError(&ret)

	mu.Lock()
	defer mu.Unlock()

	if instance != nil {
		return C.CString("xray is already running")
	}
	if configJSON == nil {
		return C.CString("config JSON is nil")
	}

	cfg, err := serial.LoadJSONConfig(strings.NewReader(C.GoString(configJSON)))
	if err != nil {
		return errorString(err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return errorString(err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return errorString(err)
	}

	instance = inst
	running.Store(true)
	return nil
}

// XrayStop closes the running instance. It is idempotent.
//
//export XrayStop
func XrayStop() (ret *C.char) {
	defer panicError(&ret)

	mu.Lock()
	defer mu.Unlock()

	if instance == nil {
		return nil
	}
	err := instance.Close()
	instance = nil
	running.Store(false)
	return errorString(err)
}

// XrayIsRunning reports whether an instance is currently running.
//
//export XrayIsRunning
func XrayIsRunning() C.int {
	if running.Load() {
		return 1
	}
	return 0
}

// XrayVersion returns a malloc'ed version statement; the caller must release
// it with XrayFreeString.
//
//export XrayVersion
func XrayVersion() *C.char {
	statement := strings.Join(core.VersionStatement(), "\n")
	if buildTag != "" {
		statement += "\nbuild: " + buildTag
	}
	return C.CString(statement)
}

// XrayFreeString releases a string returned by this library.
//
//export XrayFreeString
func XrayFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}
