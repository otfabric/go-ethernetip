// SPDX-License-Identifier: MIT

// Command interopnode is go-ethernetip behind the container contract of
// otfabric/ethernetip-interop: an adapter ("server") that serves a fixture,
// and an originator ("client") that runs one operation and prints one JSON
// result. The interop tests (package interop) run it in a container on the
// Docker network of the reference implementations, so that it reaches them
// without NAT, as I/O connections need.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/scanner"
	"github.com/otfabric/go-ethernetip/server"
)

const schemaVersion = "1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: interopnode server|client <op>|print-capabilities|version")
		return 2
	}
	switch args[0] {
	case "server":
		return serve(args[1:], stdout, stderr)
	case "client":
		if len(args) < 2 {
			_, _ = fmt.Fprintln(stderr, "client needs an operation")
			return 2
		}
		return clientOp(args[1], args[2:], stdout, stderr)
	case "print-capabilities":
		_ = json.NewEncoder(stdout).Encode(capabilities())
		return 0
	case "version":
		_, _ = fmt.Fprintf(stdout, "{\"adapter\":\"go-ethernetip\",\"contract\":\"1.0\"}\n")
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		return 2
	}
}

// Fixture is the fixture document of ethernetip-interop.
type Fixture struct {
	Name     string `json:"name"`
	Identity struct {
		VendorID     uint16 `json:"vendorId"`
		DeviceType   uint16 `json:"deviceType"`
		ProductCode  uint16 `json:"productCode"`
		Revision     string `json:"revision"`
		SerialNumber uint32 `json:"serialNumber"`
		ProductName  string `json:"productName"`
	} `json:"identity"`
	Assemblies []struct {
		Instance uint32 `json:"instance"`
		Kind     string `json:"kind"`
		Size     int    `json:"size"`
	} `json:"assemblies"`
	EchoOutputToInput bool              `json:"echoOutputToInput"`
	Slot              int               `json:"slot"`
	Templates         []FixtureTemplate `json:"templates"`
	Tags              []FixtureTag      `json:"tags"`
}

// FixtureTag is a tag of the logix fixture.
type FixtureTag struct {
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Count   int       `json:"count"`
	Values  []float64 `json:"values"`
	Pattern *struct {
		Multiplier float64 `json:"multiplier"`
		Offset     float64 `json:"offset"`
	} `json:"pattern"`
	// Strings and Fields are the initial values of a STRING and of a
	// structure tag.
	Strings []string         `json:"strings"`
	Fields  []map[string]any `json:"fields"`
	// Access is the external access: read-write (or empty) or read-only.
	Access string `json:"access"`
}

// Value returns element i of the tag's initial value.
func (t FixtureTag) Value(i int) float64 {
	if t.Pattern != nil {
		return float64(i)*t.Pattern.Multiplier + t.Pattern.Offset
	}
	if i < len(t.Values) {
		return t.Values[i]
	}
	return 0
}

// loadFixture reads the fixture at path through a root of its
// directory: a fixture name that is a symbolic link out of the directory
// is refused.
func loadFixture(path string) (*Fixture, error) {
	dir, name := filepath.Split(filepath.Clean(path))
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("fixture %s: %w", path, err)
	}
	return &f, nil
}

// revision parses a "major.minor" revision; each part is 0 to 255.
func revision(s string) (cip.Revision, error) {
	a, b, _ := strings.Cut(s, ".")
	ma, err := strconv.ParseUint(a, 10, 8)
	if err != nil {
		return cip.Revision{}, fmt.Errorf("revision %q: major: %w", s, err)
	}
	mi, err := strconv.ParseUint(b, 10, 8)
	if err != nil {
		return cip.Revision{}, fmt.Errorf("revision %q: minor: %w", s, err)
	}
	if ma > math.MaxUint8 || mi > math.MaxUint8 {
		return cip.Revision{}, fmt.Errorf("revision %q: above 255", s)
	}
	return cip.Revision{Major: uint8(ma), Minor: uint8(mi)}, nil
}

func event(w io.Writer, fields map[string]any) {
	b, _ := json.Marshal(fields)
	_, _ = fmt.Fprintf(w, "%s\n", b)
}

func serve(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fixture := fs.String("fixture", "/fixtures/adapter/fixture.json", "fixture to serve")
	port := fs.Int("port", 44818, "TCP and UDP explicit port")
	ioPort := fs.Int("io-port", 2222, "UDP I/O port")
	ready := fs.String("ready-file", "/run/ethernetip-interop/ready", "readiness file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	f, err := loadFixture(*fixture)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 4
	}
	rev, err := revision(f.Identity.Revision)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "fixture %s: %v\n", *fixture, err)
		return 4
	}
	id := cip.Identity{
		VendorID: f.Identity.VendorID, DeviceType: cip.DeviceType(f.Identity.DeviceType), ProductCode: f.Identity.ProductCode,
		Revision: rev, SerialNumber: f.Identity.SerialNumber, ProductName: f.Identity.ProductName, State: 3,
	}
	srv, err := server.New(server.WithIdentity(id), server.WithSlot(f.Slot),
		server.WithIOAddress(net.JoinHostPort("0.0.0.0", strconv.Itoa(*ioPort))),
		server.WithMaxPacket(65535))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 4
	}
	asms := map[uint32]*server.Assembly{}
	kinds := map[string]server.AssemblyKind{"input": server.AssemblyInput, "output": server.AssemblyOutput, "config": server.AssemblyConfig,
		"input-only": server.AssemblyInputOnly, "listen-only": server.AssemblyListenOnly, "explicit": server.AssemblyOutput}
	for _, a := range f.Assemblies {
		k, ok := kinds[a.Kind]
		if !ok {
			_, _ = fmt.Fprintf(stderr, "assembly kind %q\n", a.Kind)
			return 4
		}
		asm, err := srv.AddAssembly(a.Instance, k, a.Size)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 4
		}
		asms[a.Instance] = asm
	}
	if f.EchoOutputToInput && asms[150] != nil && asms[100] != nil {
		in := asms[100]
		asms[150].OnWrite(func(data []byte, _ bool) { _ = in.SetData(data) })
	}
	if len(f.Tags) > 0 {
		ts := logix.NewTagServer(logix.WithProgramName(f.Name))
		byName, err := addTemplates(ts, f.Templates)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 4
		}
		for _, t := range f.Tags {
			add := addTag
			// STRING is a Logix structure here, not CIP's elementary STRING.
			if _, ok := cip.ParseDataType(t.Type); !ok || strings.EqualFold(t.Type, "STRING") {
				add = func(ts *logix.TagServer, t FixtureTag) error { return addStructTag(ts, byName, t) }
			}
			err := add(ts, t)
			switch t.Access {
			case "", "read-write":
			case "read-only":
				if err == nil {
					err = ts.SetAccess(t.Name, logix.AccessReadOnly)
				}
			default:
				err = fmt.Errorf("tag %s: access %q", t.Name, t.Access)
			}
			if err != nil {
				_, _ = fmt.Fprintln(stderr, err)
				return 4
			}
		}
		ts.Attach(srv)
	}
	if err := srv.Listen(net.JoinHostPort("0.0.0.0", strconv.Itoa(*port))); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	if *ready != "" {
		_ = os.WriteFile(*ready, nil, 0o600)
	}
	event(stdout, map[string]any{"event": "ready", "adapter": "go-ethernetip", "address": srv.Addr().String(), "fixture": f.Name})
	select {
	case <-ctx.Done():
		if *ready != "" {
			_ = os.Remove(*ready)
		}
		_ = srv.Close()
		event(stdout, map[string]any{"event": "stopped", "adapter": "go-ethernetip"})
		return 0
	case err := <-done:
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
}

func addTag(ts *logix.TagServer, t FixtureTag) error {
	typ, ok := cip.ParseDataType(t.Type)
	if !ok {
		return fmt.Errorf("tag %s: type %q", t.Name, t.Type)
	}
	n := t.Count
	var dims []int
	if n > 0 {
		dims = []int{n}
	} else {
		n = 1
	}
	if err := ts.AddTag(t.Name, typ, dims...); err != nil {
		return err
	}
	var v logix.Value
	var err error
	if typ == cip.TypeBOOL && len(dims) > 0 {
		// Logix stores BOOL arrays as DWORDs, bit i of the array in bit
		// i%32 of DWORD i/32.
		words := make([]int64, (n+31)/32)
		for i := 0; i < n; i++ {
			if t.Value(i) != 0 {
				words[i/32] |= 1 << (i % 32)
			}
		}
		for i := range words {
			// DINT is signed: bit 31 set is a negative word.
			if words[i] >= 1<<31 {
				words[i] -= 1 << 32
			}
		}
		v, err = logix.Ints(cip.TypeDWORD, words...)
		if err != nil {
			return err
		}
		return ts.Set(t.Name, v)
	}
	if typ.IsFloat() {
		fs := make([]float64, n)
		for i := range fs {
			fs[i] = t.Value(i)
		}
		v, err = logix.Floats(typ, fs...)
	} else {
		is := make([]int64, n)
		for i := range is {
			is[i] = int64(math.Round(t.Value(i)))
		}
		v, err = logix.Ints(typ, is...)
	}
	if err != nil {
		return err
	}
	if typ == cip.TypeBOOL && len(dims) == 0 {
		// Logix BOOL tags hold 0 or 1.
		for i := range v.Data {
			if v.Data[i] != 0 {
				v.Data[i] = 1
			}
		}
	}
	return ts.Set(t.Name, v)
}

func capabilities() map[string]any {
	return map[string]any{
		"schemaVersion": schemaVersion,
		"adapter":       "go-ethernetip",
		"roles":         map[string]bool{"server": true, "client": true},
		"fixtures":      []string{"adapter", "logix", "logix-structures", "logix-engineering"},
		"clientOperations": []string{"list-identity", "list-services", "get-attribute", "set-attribute",
			"get-attributes-all", "multiple-get", "io", "read-tag", "write-tag", "write-bit", "tag-list"},
	}
}

// result is the client result document.
type result map[string]any

type opError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func classify(err error) opError {
	switch {
	case errors.Is(err, ethernetip.ErrTimeout):
		return opError{"timeout", err.Error()}
	case errors.Is(err, ethernetip.ErrConnectFailed):
		return opError{"connect-failed", err.Error()}
	case errors.Is(err, ethernetip.ErrConnectionLost):
		return opError{"connection-lost", err.Error()}
	case errors.Is(err, ethernetip.ErrProtocol):
		return opError{"protocol", err.Error()}
	default:
		return opError{"failed", err.Error()}
	}
}

func clientOp(op string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "target host")
	port := fs.Int("port", 44818, "target port")
	timeout := fs.Int("timeout-ms", 5000, "request timeout")
	transport := fs.String("transport", "tcp", "list-identity transport: tcp or udp")
	var class, attribute u16Flag
	var instance, cfgInst, outInst, inInst, listenOnly u32Flag
	fs.Var(&class, "class", "class")
	fs.Var(&instance, "instance", "instance")
	fs.Var(&attribute, "attribute", "attribute")
	data := fs.String("data", "", "hex data")
	connected := fs.Bool("connected", false, "use a Class 3 connection")
	route := fs.String("route", "", "route path, for example 1/0")
	var paths multiFlag
	fs.Var(&paths, "path", "@class/instance/attribute (repeatable)")
	fs.Var(&cfgInst, "config", "configuration assembly")
	fs.Var(&outInst, "output", "O->T assembly")
	fs.Var(&inInst, "input", "T->O assembly")
	outSize := fs.Int("output-size", 0, "O->T data size")
	inSize := fs.Int("input-size", 0, "T->O data size")
	rpi := fs.Int("rpi-ms", 10, "RPI in ms")
	dur := fs.Int("duration-ms", 1000, "I/O exchange duration")
	outData := fs.String("output-data", "", "hex output data")
	large := fs.Bool("large", false, "Large_Forward_Open")
	multicast := fs.Bool("multicast", false, "T->O multicast")
	cfgData := fs.String("config-data", "", "hex configuration data of the Forward_Open")
	fs.Var(&listenOnly, "listen-only", "listen-only connection point opened next to the (multicast) owner")
	tag := fs.String("tag", "", "tag name")
	count := fs.Int("count", 1, "elements")
	typ := fs.String("type", "", "tag type")
	values := fs.String("values", "", "comma-separated values")
	if err := fs.Parse(args); err != nil || *host == "" {
		if *host == "" {
			_, _ = fmt.Fprintln(stderr, "--host is required")
		}
		return 2
	}
	res := result{"schemaVersion": schemaVersion, "adapter": "go-ethernetip", "operation": op, "ok": false, "error": nil}
	write := func(code int) int {
		_ = json.NewEncoder(stdout).Encode(res)
		return code
	}
	fail := func(err error) int {
		e := classify(err)
		res["error"] = e
		return write(1)
	}
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Millisecond+time.Duration(*dur)*time.Millisecond+10*time.Second)
	defer cancel()

	if op == "list-identity" && *transport == "udp" {
		dev, err := client.ListIdentity(ctx, addr)
		if err != nil {
			return fail(err)
		}
		res["identity"] = identityDoc(dev.Identity.Identity, dev.Identity.Socket.AddrPort().String())
		res["ok"] = true
		return write(0)
	}
	opts := []client.Option{client.WithTimeout(time.Duration(*timeout) * time.Millisecond)}
	if *route != "" {
		r, err := cip.ParseRoute(*route)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 2
		}
		opts = append(opts, client.WithRoute(r))
	}
	c, err := client.Dial(ctx, addr, opts...)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = c.Close() }()
	var d client.Doer = c
	if *connected {
		cn, err := c.OpenConnection(ctx, client.ConnectionOptions{Large: *large})
		if err != nil {
			return fail(err)
		}
		defer func() { _ = cn.Shutdown(ctx) }()
		d = cn
	}
	status := func(resp cip.Response, err error) (bool, int) {
		var ce *ethernetip.CIPError
		if err != nil && !errors.As(err, &ce) {
			return false, fail(err)
		}
		res["status"] = int(resp.Status)
		ext := []int{}
		for _, x := range resp.Extended {
			ext = append(ext, int(x))
		}
		res["extendedStatus"] = ext
		res["data"] = hex.EncodeToString(resp.Data)
		res["ok"] = true
		return true, 0
	}
	switch op {
	case "list-identity":
		it, err := c.ListIdentity(ctx)
		if err != nil {
			return fail(err)
		}
		res["identity"] = identityDoc(it.Identity, it.Socket.AddrPort().String())
		res["ok"] = true
	case "list-services":
		svcs, err := c.ListServices(ctx)
		if err != nil {
			return fail(err)
		}
		var out []map[string]any
		for _, s := range svcs {
			out = append(out, map[string]any{"name": s.Name, "version": s.Version, "capabilities": s.Capabilities})
		}
		res["services"] = out
		res["ok"] = true
	case "get-attribute", "get-attributes-all", "set-attribute":
		req := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.Class(class), uint32(instance), uint16(attribute))}
		switch op {
		case "get-attributes-all":
			req = cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.Class(class), uint32(instance))}
		case "set-attribute":
			b, err := hex.DecodeString(*data)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, "--data:", err)
				return 2
			}
			req.Service, req.Data = cip.ServiceSetAttributeSingle, b
		}
		resp, err := d.Do(ctx, req)
		if ok, code := status(resp, err); !ok {
			return code
		}
	case "multiple-get":
		var reqs []cip.Request
		for _, p := range paths {
			path, err := cip.ParsePath(p)
			if err != nil {
				_, _ = fmt.Fprintln(stderr, err)
				return 2
			}
			reqs = append(reqs, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: path})
		}
		type multi interface {
			MultipleService(context.Context, []cip.Request) ([]cip.Response, error)
		}
		resps, err := d.(multi).MultipleService(ctx, reqs)
		if err != nil {
			if ce, ok := errors.AsType[*ethernetip.CIPError](err); ok {
				res["status"], res["ok"] = int(ce.Status), true
				break
			}
			return fail(err)
		}
		var out []map[string]any
		for _, r := range resps {
			out = append(out, map[string]any{"status": int(r.Status), "data": hex.EncodeToString(r.Data)})
		}
		res["status"], res["replies"], res["ok"] = 0, out, true
	case "io":
		cd, err := hex.DecodeString(*cfgData)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "--config-data:", err)
			return 2
		}
		return ioOp(ctx, c, res, write, fail, scanner.IOConfig{
			ConfigInstance: uint32(cfgInst), OutputInstance: uint32(outInst), InputInstance: uint32(inInst),
			OutputSize: *outSize, InputSize: *inSize, RPI: time.Duration(*rpi) * time.Millisecond,
			Large: *large, Multicast: *multicast, ConfigData: cd,
		}, *outData, uint32(listenOnly), time.Duration(*dur)*time.Millisecond)
	case "read-tag":
		lc, err := logix.New(d, logix.WithMaxData(maxData(*connected, *large)))
		if err != nil {
			return fail(err)
		}
		v, err := lc.Read(ctx, *tag, *count)
		var ce *ethernetip.CIPError
		if err != nil && !errors.As(err, &ce) {
			return fail(err)
		}
		if ce != nil {
			res["status"], res["ok"] = int(ce.Status), true
			break
		}
		res["status"], res["type"], res["values"], res["ok"] = 0, v.Type.String(), valuesOf(v), true
	case "write-tag":
		t, ok := cip.ParseDataType(*typ)
		if !ok {
			_, _ = fmt.Fprintln(stderr, "--type")
			return 2
		}
		v, err := parseValues(t, *values)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 2
		}
		lc, err := logix.New(d, logix.WithMaxData(maxData(*connected, *large)))
		if err != nil {
			return fail(err)
		}
		err = lc.Write(ctx, *tag, v)
		var ce *ethernetip.CIPError
		if err != nil && !errors.As(err, &ce) {
			return fail(err)
		}
		res["status"], res["ok"] = 0, true
		if ce != nil {
			res["status"] = int(ce.Status)
		}
	case "write-bit":
		t, ok := cip.ParseDataType(*typ)
		if !ok || t.Size() == 0 || t.IsFloat() {
			_, _ = fmt.Fprintln(stderr, "--type: an integer type")
			return 2
		}
		set := *values == "1" || strings.EqualFold(*values, "true")
		lc, err := logix.New(d)
		if err != nil {
			return fail(err)
		}
		err = lc.WriteBit(ctx, *tag, t.Size(), set)
		var ce *ethernetip.CIPError
		if err != nil && !errors.As(err, &ce) {
			return fail(err)
		}
		res["status"], res["ok"] = 0, true
		if ce != nil {
			res["status"] = int(ce.Status)
		}
	case "tag-list":
		lc, err := logix.New(d)
		if err != nil {
			return fail(err)
		}
		tags, err := lc.ListTags(ctx, "")
		if err != nil {
			return fail(err)
		}
		// The type is the element type: an elementary type's name, or a
		// structure's template name from the Template object.
		names := map[uint16]string{}
		var out []map[string]any
		for _, t := range tags {
			typ := t.Type.Atomic().String()
			if t.Type.IsStruct() {
				id := t.Type.Template()
				name, ok := names[id]
				if !ok {
					tm, err := lc.Template(ctx, id)
					if err != nil {
						return fail(fmt.Errorf("template %d of %s: %w", id, t.Name, err))
					}
					name, names[id] = tm.Name, tm.Name
				}
				typ = name
			}
			out = append(out, map[string]any{"name": t.Name, "type": typ, "dims": t.Dims[:t.Type.Dims()]})
		}
		res["tags"], res["ok"] = out, true
	default:
		_, _ = fmt.Fprintf(stderr, "unknown operation %q\n", op)
		return 2
	}
	return write(0)
}

func maxData(connected, large bool) int {
	switch {
	case connected && large:
		return 3900
	case connected:
		return 450
	}
	return 480
}

// ioOp opens an I/O connection and exchanges data for dur. With listenOnly
// it opens, after the owner, a listen-only connection to that connection
// point and the owner's configuration and input points, which shares the owner's multicast T->O
// data, and reports it under "listenOnly".
func ioOp(ctx context.Context, c *client.Client, res result, write func(int) int, fail func(error) int, cfg scanner.IOConfig, outHex string, listenOnly uint32, dur time.Duration) int {
	out, err := hex.DecodeString(outHex)
	if err != nil || (len(out) != 0 && len(out) != cfg.OutputSize) {
		res["error"] = opError{"usage", "--output-data must be output-size octets of hex"}
		return write(2)
	}
	s, err := scanner.New(c, scanner.WithLocalAddr(":2222"))
	if err != nil {
		return fail(err)
	}
	defer func() { _ = s.Shutdown(ctx) }()
	var first []byte
	received := 0
	cfg.OnInput = func(data []byte, _ bool, _ uint64) {
		if first == nil {
			first = append([]byte(nil), data...)
		}
		received++
	}
	io, err := s.Open(ctx, cfg)
	fo := map[string]any{"status": 0, "extendedStatus": []int{}}
	if err != nil {
		var ce *ethernetip.CIPError
		if !errors.As(err, &ce) {
			return fail(err)
		}
		ext := []int{}
		for _, x := range ce.Extended {
			ext = append(ext, int(x))
		}
		fo["status"], fo["extendedStatus"] = int(ce.Status), ext
		res["forwardOpen"], res["ok"] = fo, true
		return write(0)
	}
	info := io.Info()
	fo["otConnectionId"], fo["toConnectionId"] = info.OTConnID, info.TOConnID
	fo["otApiUs"], fo["toApiUs"] = info.OTRPI.Microseconds(), info.TORPI.Microseconds()
	if info.Group.IsValid() {
		fo["multicastGroup"] = info.Group.String()
	}
	res["forwardOpen"] = fo
	if len(out) > 0 {
		_ = io.SetOutput(out)
	}
	var lio *scanner.IO
	var lreceived atomic.Int64
	if listenOnly != 0 {
		lcfg := cfg
		// The listen-only path names the owner's configuration point (OpENer
		// matches all three points), without configuration data.
		lcfg.ConfigData = nil
		lcfg.OutputInstance, lcfg.OutputSize = listenOnly, 0
		lcfg.OnInput = func([]byte, bool, uint64) { lreceived.Add(1) }
		lfo := map[string]any{"status": 0, "extendedStatus": []int{}}
		lio, err = s.Open(ctx, lcfg)
		if err != nil {
			var ce *ethernetip.CIPError
			if !errors.As(err, &ce) {
				return fail(err)
			}
			ext := []int{}
			for _, x := range ce.Extended {
				ext = append(ext, int(x))
			}
			lfo["status"], lfo["extendedStatus"] = int(ce.Status), ext
		} else {
			li := lio.Info()
			lfo["otConnectionId"], lfo["toConnectionId"] = li.OTConnID, li.TOConnID
			if li.Group.IsValid() {
				lfo["multicastGroup"] = li.Group.String()
			}
		}
		res["listenOnly"] = map[string]any{"forwardOpen": lfo}
	}
	select {
	case <-time.After(dur):
	case <-io.Done():
	}

	st := io.Stats()
	last, _, _ := io.Input()
	res["sent"], res["received"] = st.Sent, received
	res["firstInput"], res["lastInput"] = hex.EncodeToString(first), hex.EncodeToString(last)
	res["timedOut"] = io.State() == ethernetip.StateTimedOut
	fc := map[string]any{"status": 0}
	if err := io.Shutdown(ctx); err != nil {
		if ce, ok := errors.AsType[*ethernetip.CIPError](err); ok {
			ext := []int{}
			for _, x := range ce.Extended {
				ext = append(ext, int(x))
			}
			fc["status"], fc["extendedStatus"] = int(ce.Status), ext
		} else {
			fc["error"] = err.Error()
		}
	}
	res["forwardClose"], res["ok"] = fc, true
	if lio != nil {
		// Closed after its owner: the target closes listen-only connections
		// with their owner, so this Forward_Close may find none (0x0107).
		// (OpENer drops the owner when one of its listen-only connections
		// closes first.)
		last, _, _ := lio.Input()
		lr := res["listenOnly"].(map[string]any)
		lr["received"], lr["lastInput"] = lreceived.Load(), hex.EncodeToString(last)
		lr["timedOut"] = lio.State() == ethernetip.StateTimedOut
		lfc := map[string]any{"status": 0}
		if err := lio.Shutdown(ctx); err != nil {
			if ce, ok := errors.AsType[*ethernetip.CIPError](err); ok {
				ext := []int{}
				for _, x := range ce.Extended {
					ext = append(ext, int(x))
				}
				lfc["status"], lfc["extendedStatus"] = int(ce.Status), ext
			} else {
				lfc["error"] = err.Error()
			}
		}
		lr["forwardClose"] = lfc
	}
	return write(0)
}

func identityDoc(id cip.Identity, socket string) map[string]any {
	return map[string]any{
		"vendorId": id.VendorID, "deviceType": uint16(id.DeviceType), "productCode": id.ProductCode,
		"revision": id.Revision.String(), "status": uint16(id.Status), "serialNumber": id.SerialNumber,
		"productName": id.ProductName, "state": id.State, "socketAddress": socket,
	}
}

func valuesOf(v logix.Value) []any {
	out := []any{}
	for i := 0; i < v.Count; i++ {
		switch {
		case v.Type.IsFloat():
			f, _ := v.Float(i)
			out = append(out, f)
		case v.Type == cip.TypeBOOL:
			b, _ := v.Bool(i)
			out = append(out, b)
		default:
			n, err := v.Int(i)
			if err != nil {
				return out
			}
			out = append(out, n)
		}
	}
	return out
}

func parseValues(t cip.DataType, s string) (logix.Value, error) {
	parts := strings.Split(s, ",")
	if t.IsFloat() {
		fs := make([]float64, len(parts))
		for i, p := range parts {
			f, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
			if err != nil {
				return logix.Value{}, err
			}
			fs[i] = f
		}
		return logix.Floats(t, fs...)
	}
	is := make([]int64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseInt(strings.TrimSpace(p), 0, 64)
		if err != nil {
			return logix.Value{}, err
		}
		is[i] = n
	}
	return logix.Ints(t, is...)
}

type multiFlag []string

// u16Flag and u32Flag are unsigned flags of a CIP field's width: a value
// that does not fit is a usage error, not truncated.
type u16Flag uint16

func (f *u16Flag) String() string { return strconv.FormatUint(uint64(*f), 10) }

func (f *u16Flag) Set(s string) error {
	v, err := strconv.ParseUint(s, 0, 16)
	if err != nil {
		return err
	}
	if v > math.MaxUint16 {
		return fmt.Errorf("%s is above %d", s, math.MaxUint16)
	}
	*f = u16Flag(v)
	return nil
}

type u32Flag uint32

func (f *u32Flag) String() string { return strconv.FormatUint(uint64(*f), 10) }

func (f *u32Flag) Set(s string) error {
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return err
	}
	if v > math.MaxUint32 {
		return fmt.Errorf("%s is above %d", s, uint64(math.MaxUint32))
	}
	*f = u32Flag(v)
	return nil
}

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }
