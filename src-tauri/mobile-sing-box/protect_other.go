//go:build !android

package main

/*
#include <stdint.h>
*/
import "C"

//export DiehaoSingBoxSetBypassNetwork
func DiehaoSingBoxSetBypassNetwork(netHandle C.uint64_t) {
	_ = netHandle
}

//export DiehaoSingBoxEnsureProtectServer
func DiehaoSingBoxEnsureProtectServer(socketPath *C.char, errorBuffer *C.char, errorCapacity C.size_t) C.int {
	_ = socketPath
	_ = errorBuffer
	_ = errorCapacity
	return 0
}
