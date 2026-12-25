//go:build android

package main

/*
#cgo android LDFLAGS: -landroid
#include <android/multinetwork.h>
*/
import "C"

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

var (
	bypassNetHandle atomic.Uint64
	protectMu       sync.Mutex
	protectPath     string
	protectListener *net.UnixListener
)

//export DiehaoSingBoxSetBypassNetwork
func DiehaoSingBoxSetBypassNetwork(netHandle C.uint64_t) {
	bypassNetHandle.Store(uint64(netHandle))
}

func handleProtectConn(conn *net.UnixConn) {
	defer conn.Close()
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*8))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return
	}
	handle := bypassNetHandle.Load()
	for _, msg := range msgs {
		fds, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if handle != 0 {
				_ = C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd))
			}
			_ = syscall.Close(fd)
		}
	}
	_, _ = conn.Write([]byte{0})
}

//export DiehaoSingBoxEnsureProtectServer
func DiehaoSingBoxEnsureProtectServer(socketPath *C.char, errorBuffer *C.char, errorCapacity C.size_t) C.int {
	defer func() {
		if recover() != nil {
			writeError(errorBuffer, errorCapacity, "protect socket 初始化异常")
		}
	}()
	if socketPath == nil {
		writeError(errorBuffer, errorCapacity, "protect socket 路径为空")
		return 0
	}
	path := C.GoString(socketPath)
	if path == "" {
		writeError(errorBuffer, errorCapacity, "protect socket 路径为空")
		return 0
	}

	protectMu.Lock()
	defer protectMu.Unlock()

	if protectListener != nil && protectPath == path {
		return 1
	}
	if protectListener != nil {
		_ = protectListener.Close()
		protectListener = nil
		if protectPath != "" {
			_ = os.Remove(protectPath)
		}
	}
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	_ = os.Chmod(path, 0600)
	protectListener = ln
	protectPath = path

	go func(listener *net.UnixListener) {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go handleProtectConn(conn)
		}
	}(ln)
	return 1
}
