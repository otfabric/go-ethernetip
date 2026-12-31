// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"fmt"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/latest"
	"github.com/otfabric/go-ethernetip/internal/logx"
)

// AssemblyKind is the role of an assembly instance in I/O connections.
type AssemblyKind uint8

// Assembly kinds.
const (
	// AssemblyInput is produced by the server (T->O): the application
	// sets its data, originators read it.
	AssemblyInput AssemblyKind = iota + 1
	// AssemblyOutput is consumed by the server (O->T): originators write
	// it, the application reads it. One connection owns it at a time
	// (exclusive owner).
	AssemblyOutput
	// AssemblyConfig receives the configuration data of Forward_Open.
	AssemblyConfig
	// AssemblyInputOnly is the heartbeat connection point of input-only
	// connections: an O->T point without data.
	AssemblyInputOnly
	// AssemblyListenOnly is the heartbeat connection point of listen-only
	// connections, which only join an existing multicast T->O production.
	AssemblyListenOnly
)

// String returns "input", "output", "config", "input-only" or
// "listen-only".
func (k AssemblyKind) String() string {
	switch k {
	case AssemblyInput:
		return "input"
	case AssemblyOutput:
		return "output"
	case AssemblyConfig:
		return "config"
	case AssemblyInputOnly:
		return "input-only"
	case AssemblyListenOnly:
		return "listen-only"
	default:
		return fmt.Sprintf("kind-%d", uint8(k))
	}
}

// Assembly is an instance of the Assembly object: a block of data that I/O
// connections produce or consume and explicit messages read (attribute 3)
// and, for output and configuration assemblies, write. An Assembly is safe
// for concurrent use.
type Assembly struct {
	instance uint32
	kind     AssemblyKind
	size     int
	log      *logx.Logger

	mu      sync.Mutex
	data    []byte
	run     bool
	owner   *ioConn // exclusive owner of an output assembly
	onWrite func(data []byte, run bool)
	// producers are the change-of-state productions of an input assembly.
	producers map[*implicit.Connection]bool

	// lane delivers I/O writes to onWrite off the I/O endpoint's
	// receiving goroutine (writeIO), on a worker of the server's s.wg;
	// delivered is the copy it hands to onWrite, owned by the lane's
	// goroutine.
	lane      *latest.Lane
	delivered []byte
}

// Instance returns the instance number.
func (a *Assembly) Instance() uint32 { return a.instance }

// Kind returns the kind.
func (a *Assembly) Kind() AssemblyKind { return a.kind }

// Size returns the size of the data in octets.
func (a *Assembly) Size() int { return a.size }

// Data returns a copy of the data.
func (a *Assembly) Data() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]byte(nil), a.data...)
}

// Run reports whether the last data consumed from a connection said run
// (output assemblies; false before the first datagram and after the
// connection closed).
func (a *Assembly) Run() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.run
}

// SetData replaces the data; it must be exactly Size octets. data is
// copied: the caller may reuse it. Connections producing the assembly send
// it from their next interval on.
func (a *Assembly) SetData(data []byte) error {
	if len(data) != a.size {
		return fmt.Errorf("%w: %d octets for assembly %d of %d", ethernetip.ErrInvalidOption, len(data), a.instance, a.size)
	}
	a.mu.Lock()
	changed := !bytes.Equal(a.data, data)
	copy(a.data, data)
	var trig []*implicit.Connection
	if changed {
		for c := range a.producers {
			trig = append(trig, c)
		}
	}
	a.mu.Unlock()
	for _, c := range trig {
		c.Trigger()
	}
	return nil
}

// OnWrite sets a function called with the new data whenever an originator
// writes the assembly, by an I/O connection (with its run/idle state), by
// Set_Attribute_Single (run true) or, for a configuration assembly, by the
// configuration data of a Forward_Open (run true); data is only valid
// during the call.
//
// For Set_Attribute_Single and configuration data it is called on the
// request's session goroutine, as a handler of the request: the calls of
// two sessions may overlap, and come in another order than their data was
// stored in; Data returns what the assembly holds. For I/O data
// it is called on a delivery goroutine of the assembly, never on the I/O
// endpoint's receiving goroutine: the data and run state are stored (Data,
// Run) when the datagram arrives, and OnWrite is then called with the
// latest of them. Data that arrives while an earlier write waits for
// delivery replaces it: that write is not delivered and is counted
// (Superseded). A slow OnWrite therefore delays no I/O connection and no
// connection timeout; it only sees fewer writes. Server.Close and
// Server.Shutdown still deliver the I/O write that waits when they are
// called, after the OnWrite call in progress, and wait for both within
// their bound; past it they count the call in progress (Server.Abandoned),
// nothing more is delivered once it returns, and a write that is then not
// delivered is counted (Discarded).
//
// It is not called when the I/O connection that owns the assembly ends,
// although Run then returns false: an application that puts its outputs in
// a safe state must watch for that itself, with
// ethernetip.ServerMetrics.OnConnectionClosed or Run.
//
// When it does not return normally, the failure is logged with its stack:
// the data stays written, a Set_Attribute_Single is answered with general
// status 0x10 (device state conflict), a Forward_Open is refused with it,
// and I/O delivery goes on. When it calls runtime.Goexit, the data stays
// written too: I/O delivery goes on with a new delivery goroutine;
// otherwise the request is not answered (see [Object]).
func (a *Assembly) OnWrite(f func(data []byte, run bool)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.onWrite = f
}

// Superseded returns the number of I/O writes OnWrite was not called for
// because later data replaced them before they were delivered.
func (a *Assembly) Superseded() uint64 { return a.lane.Superseded() }

// Discarded returns the number of I/O writes OnWrite was not called for
// because the server closed first: a write still waiting when Close or
// Shutdown reached its bound, or one stored after them.
func (a *Assembly) Discarded() uint64 { return a.lane.Discarded() }

// writeIO stores data the I/O connection c consumed and signals the
// delivery to OnWrite; on the I/O endpoint's receiving goroutine, which it
// never blocks. Data of a connection that no longer owns the assembly (it
// ended) is not stored.
func (a *Assembly) writeIO(c *ioConn, data []byte, run bool) {
	a.mu.Lock()
	if a.owner != c {
		a.mu.Unlock()
		return
	}
	copy(a.data, data)
	a.run = run
	if a.onWrite != nil {
		// Under a.mu, with the data: a Close after this delivers it or
		// counts it.
		a.lane.Signal()
	}
	a.mu.Unlock()
}

// deliverIO calls OnWrite with the latest I/O write; on the lane's
// goroutine.
func (a *Assembly) deliverIO() {
	a.mu.Lock()
	a.delivered = append(a.delivered[:0], a.data...)
	run, f := a.run, a.onWrite
	a.mu.Unlock()
	if f != nil {
		data := a.delivered
		callback.Do(a.log, "Assembly.OnWrite", func() { f(data, run) })
	}
}

// write stores the configuration data of a Forward_Open, and reports
// whether OnWrite returned normally.
func (a *Assembly) write(data []byte) bool {
	a.mu.Lock()
	return a.storeUnlock(data)
}

// writeFree is write for Set_Attribute_Single: it stores nothing, and
// reports stored false, while an I/O connection owns the assembly.
func (a *Assembly) writeFree(data []byte) (stored, ok bool) {
	a.mu.Lock()
	if a.owner != nil {
		a.mu.Unlock()
		return false, false
	}
	return true, a.storeUnlock(data)
}

// storeUnlock stores data, releases a.mu, which the caller holds, and calls
// OnWrite.
func (a *Assembly) storeUnlock(data []byte) bool {
	copy(a.data, data)
	a.run = true
	f := a.onWrite
	a.mu.Unlock()
	return f == nil || callback.Do(a.log, "Assembly.OnWrite", func() { f(data, true) })
}

// assemblyObject is the Assembly object (class 0x04).
type assemblyObject struct {
	*StandardObject

	mu    sync.Mutex
	insts map[uint32]*Assembly
}

func newAssemblyObject(*Server) *assemblyObject {
	return &assemblyObject{StandardObject: NewObject(cip.ClassAssembly, 2), insts: map[uint32]*Assembly{}}
}

func (o *assemblyObject) get(inst uint32) *Assembly {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.insts[inst]
}

// closeLanes stops the I/O deliveries of every assembly (latest.Lane.Close).
func (o *assemblyObject) closeLanes() {
	o.mu.Lock()
	lanes := make([]*latest.Lane, 0, len(o.insts))
	for _, a := range o.insts {
		lanes = append(lanes, a.lane)
	}
	o.mu.Unlock()
	for _, l := range lanes {
		l.Close()
	}
}

// AddAssembly adds an assembly instance of size octets. Heartbeat kinds
// have size 0.
func (s *Server) AddAssembly(instance uint32, kind AssemblyKind, size int) (*Assembly, error) {
	if instance == 0 || size < 0 || size > 65000 {
		return nil, invalidOption("assembly instance %d of %d octets", instance, size)
	}
	if (kind == AssemblyInputOnly || kind == AssemblyListenOnly) && size != 0 {
		return nil, invalidOption("heartbeat assembly %d with data", instance)
	}
	if kind < AssemblyInput || kind > AssemblyListenOnly {
		return nil, invalidOption("assembly kind %d", kind)
	}
	o := s.assemblies
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.insts[instance] != nil {
		return nil, invalidOption("assembly instance %d exists", instance)
	}
	a := &Assembly{instance: instance, kind: kind, size: size, data: make([]byte, size), log: s.log}
	a.lane = latest.NewIn(&s.wg, a.deliverIO)
	o.insts[instance] = a
	in := o.AddInstance(instance)
	settable := kind == AssemblyOutput || kind == AssemblyConfig
	attr := Attribute{Get: a.Data, InGetAll: true}
	if settable {
		attr.Set = func(d []byte) cip.GeneralStatus {
			if st := fixedSize(d, size); st != cip.StatusSuccess {
				return st
			}
			stored, ok := a.writeFree(d)
			switch {
			case !stored:
				return cip.StatusObjectStateConflict
			case !ok:
				return statusHandlerFailed
			}
			return cip.StatusSuccess
		}
	}
	in.SetAttribute(3, attr)
	in.SetAttribute(4, Attribute{Get: func() []byte { return cip.AppendUint16(nil, saturate16(size)) }})
	return a, nil
}

// Assembly returns assembly instance, or nil.
func (s *Server) Assembly(instance uint32) *Assembly { return s.assemblies.get(instance) }
