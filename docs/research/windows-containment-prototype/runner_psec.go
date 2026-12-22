//go:build windows

package main

import (
	"fmt"
	"path/filepath"
	"unsafe"

	flatbuffers "github.com/google/flatbuffers/go"
	"golang.org/x/sys/windows"
)

// Option B: process security environment, the primitive under Microsoft's MXC "processcontainer".
// Layout: microsoft/mxc v1.3.0 external/windows-sdk/ProcessSecurityEnvironment.fbs

const procThreadAttributeSecurityEnvironment = 35 | 0x20000

var (
	processModel   = windows.NewLazySystemDLL("processmodel.dll")
	procCreatePSE  = processModel.NewProc("CreateProcessSecurityEnvironment")
	procClosePSE   = processModel.NewProc("CloseProcessSecurityEnvironment")
	procSupportPSE = processModel.NewProc("QueryProcessSecurityEnvironmentSupport")
)

func psecSupport() (uint64, error) {
	if err := procSupportPSE.Find(); err != nil {
		return 0, err
	}
	var f uint64
	if hr, _, _ := procSupportPSE.Call(uintptr(unsafe.Pointer(&f))); int32(hr) < 0 {
		return 0, fmt.Errorf("QueryProcessSecurityEnvironmentSupport: HRESULT 0x%08X", uint32(hr))
	}
	return f, nil
}

// Read everything, write only the approved roots, leave the network open (Contained does not restrict it).
func psecSpec(readWrite, readOnly []string) []byte {
	b := flatbuffers.NewBuilder(1024)
	strs := func(v []string) flatbuffers.UOffsetT {
		var o []flatbuffers.UOffsetT
		for _, s := range v {
			o = append(o, b.CreateString(s))
		}
		b.StartVector(4, len(o), 4)
		for i := len(o) - 1; i >= 0; i-- {
			b.PrependUOffsetT(o[i])
		}
		return b.EndVector(len(o))
	}
	caps := b.CreateString("internetClient,privateNetworkClientServer,networkLoopback")
	rw, ro := strs(readWrite), strs(readOnly)
	peer := b.CreateString("MXC-Loopback")
	b.StartObject(3) // EndpointPolicy
	b.PrependInt8Slot(0, 1, 0)
	egress := b.EndObject()
	b.StartObject(4) // NetworkPolicy
	b.PrependUOffsetTSlot(1, egress, 0)
	b.PrependUOffsetTSlot(2, peer, 0)
	network := b.EndObject()
	b.StartObject(10) // ProcessSecurityEnvironment
	b.PrependUOffsetTSlot(1, caps, 0)
	b.PrependUOffsetTSlot(4, rw, 0)
	b.PrependUOffsetTSlot(5, ro, 0)
	b.PrependUOffsetTSlot(7, network, 0)
	b.Prep(2, 4) // SchemaVersion 1.0
	b.PrependUint16(0)
	b.PrependUint16(1)
	b.PrependStructSlot(0, b.Offset(), 0)
	b.FinishWithFileIdentifier(b.EndObject(), []byte("PSEC"))
	return b.FinishedBytes()
}

func securityEnvironment(roots []string) (windows.Handle, error) {
	if err := procCreatePSE.Find(); err != nil {
		return 0, fmt.Errorf("this Windows build has no process security environment: %w", err)
	}
	var rw []string
	for _, r := range roots {
		abs, err := filepath.Abs(r)
		if err != nil {
			return 0, err
		}
		rw = append(rw, abs)
	}
	spec := psecSpec(rw, []string{`C:\`})
	var h windows.Handle
	hr, _, _ := procCreatePSE.Call(uintptr(unsafe.Pointer(&spec[0])), uintptr(len(spec)), 0, uintptr(unsafe.Pointer(&h)))
	if int32(hr) < 0 {
		return 0, fmt.Errorf("CreateProcessSecurityEnvironment: HRESULT 0x%08X", uint32(hr))
	}
	return h, nil
}

func closeSecurityEnvironment(h windows.Handle) { procClosePSE.Call(uintptr(h)) }
