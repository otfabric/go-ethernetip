// SPDX-License-Identifier: MIT

package implicit

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/latest"
)

// Kinds of socket faults, in the order of the counters of faultReports.
const (
	faultReceive = iota // a read from the socket failed
	faultSend           // a datagram was not sent
	faultKinds
)

// faultMessages are the log entries of the kinds.
var faultMessages = [faultKinds]string{"I/O receive errors", "I/O datagrams not sent"}

// faultReports logs the socket faults of the endpoint's cyclic goroutines
// (the receiving goroutine, the connections' production goroutines) off
// those goroutines: they count the fault, keep the latest error, and signal
// a lane (internal/latest), which neither blocks nor allocates. The lane's
// goroutine logs one Debug entry per kind with the faults since its
// previous entry and the latest error. A peer that makes the socket report
// errors (ICMP) therefore chooses neither how often the application's
// logger runs nor whether it delays the cyclic goroutines.
type faultReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu      sync.Mutex
	total   [faultKinds]uint64
	pending [faultKinds]uint64
	last    [faultKinds]error
}

func newFaultReports(e *Endpoint) *faultReports {
	r := &faultReports{e: e}
	r.lane = latest.New(r.deliver)
	return r
}

// add counts a fault of kind with err and signals the lane.
func (r *faultReports) add(kind int, err error) {
	r.mu.Lock()
	r.total[kind]++
	r.pending[kind]++
	r.last[kind] = err
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it logs the faults counted since its previous
// call, one entry per kind.
func (r *faultReports) deliver() {
	r.mu.Lock()
	pending, last := r.pending, r.last
	r.pending, r.last = [faultKinds]uint64{}, [faultKinds]error{}
	r.mu.Unlock()
	for i, n := range pending {
		if n > 0 {
			r.e.log.Debug(faultMessages[i], "count", n, "error", last[i])
		}
	}
}

// counts returns the faults of each kind over the endpoint's life.
func (r *faultReports) counts() [faultKinds]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}
