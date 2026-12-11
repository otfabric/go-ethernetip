// SPDX-License-Identifier: MIT

// Package cip encodes and decodes the Common Industrial Protocol: data
// types, EPATH segments ([Path]), requests and responses of the Message
// Router ([Request], [Response]), Multiple Service Packet, and the Connection
// Manager's Forward_Open and Forward_Close ([ForwardOpen], [ForwardClose]).
//
// It is a pure codec: it does no I/O. Decoders check every length, count and
// offset against the input before they allocate, and fail with errors that
// match [ErrTruncated], [ErrMalformed] or [ErrTooLarge]. A decoded value
// aliases the input slice where its documentation says so ("aliases b").
//
// The names of classes, services, status codes, data types, device types and
// vendors come from cip/catalog.json and cip/vendors.json (CATALOG.md), each
// with the public source it is taken from.
package cip
