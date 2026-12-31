// SPDX-License-Identifier: MIT

// Package iohook gives an implicit connection code of the library's own
// (server, scanner) that runs on its cyclic goroutines: a producer that
// returns the data of the next datagram, and a consumer that takes the data
// of each new datagram. The library's code only copies data under a lock of
// its own and signals its own delivery lane; the application's code never
// runs there (engineering policy, CONC-R01). An application gives data with
// implicit.Connection.SetProduced and receives it with implicit.Config.OnData,
// on a goroutine of the connection's.
//
// Package implicit sets the functions when it is initialised.
package iohook

import "context"

// SetProducer sets, on the *implicit.Config cfg, the producer called at
// every production of the connection on its goroutine.
var SetProducer func(cfg any, produce func() (data []byte, run bool))

// SetConsumer sets, on the *implicit.Config cfg, the consumer called with
// the data of each consumed datagram that carries new data on the
// endpoint's receiving goroutine. data is only valid during the call.
var SetConsumer func(cfg any, consume func(data []byte, run bool))

// CloseAll closes the *implicit.Connection values conns of one endpoint as
// the endpoint's Shutdown does: all of them stop, then what they leave
// behind is waited for within ctx. One that ended or timed out before is
// left alone.
var CloseAll func(ctx context.Context, conns []any)
