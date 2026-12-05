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
// goroutine, a worker of the endpoint's lanes group, logs inside its App
// one Debug entry per kind with the faults since its previous entry and
// the latest error, as long as the reports are not closed. A peer that makes the socket report
// errors (ICMP) therefore chooses neither how often the application's
// logger runs nor whether it delays the cyclic goroutines.
type faultReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu      sync.Mutex
	total   [faultKinds]uint64
	pending [faultKinds]uint64
	last    [faultKinds]error
	closed  bool
}

func newFaultReports(e *Endpoint) *faultReports {
	r := &faultReports{e: e}
	r.lane = latest.NewIn(&e.lanes, r.deliver)
	return r
}

// add counts a fault of kind with err and signals the lane; without a
// logger it only counts.
func (r *faultReports) add(kind int, err error) {
	r.mu.Lock()
	r.total[kind]++
	if r.e.log == nil {
		r.mu.Unlock()
		return
	}
	r.pending[kind]++
	r.last[kind] = err
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it logs the faults counted since its previous
// call, one entry per kind; no entry starts once the reports are closed
// (Endpoint.Close returned).
func (r *faultReports) deliver() {
	r.mu.Lock()
	pending, last := r.pending, r.last
	r.pending, r.last = [faultKinds]uint64{}, [faultKinds]error{}
	r.mu.Unlock()
	for i, n := range pending {
		if n == 0 {
			continue
		}
		if r.isClosed() {
			return
		}
		r.e.log.Debug(faultMessages[i], "count", n, "error", last[i])
	}
}

// isClosed reports whether close was called.
func (r *faultReports) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// close stops the reports; an entry in progress is not waited for here:
// the endpoint's lanes group is, within its bound. The counters go on.
func (r *faultReports) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.lane.Close()
}

// counts returns the faults of each kind over the endpoint's life.
func (r *faultReports) counts() [faultKinds]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total
}
