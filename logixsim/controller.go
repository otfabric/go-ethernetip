// SPDX-License-Identifier: MIT

package logixsim

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/l5x"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

// FoundKind says what a [Finding] is about.
type FoundKind uint8

// Kinds of findings.
const (
	FoundTag FoundKind = iota
	FoundType
	FoundProgram
)

// String returns "tag", "type" or "program".
func (k FoundKind) String() string {
	switch k {
	case FoundType:
		return "type"
	case FoundProgram:
		return "program"
	default:
		return "tag"
	}
}

// Codes of a [Finding]; [FindingCodes] has them all.
const (
	// CodeLayout: the type has a member, or the tag a type, that no rule of the
	// simulated layout covers.
	CodeLayout = "no-layout"
	// CodeType: a tag of an atomic type that is not known.
	CodeType = "type"
	// CodeDimensions: an array that the emulation does not have.
	CodeDimensions = "dimensions"
	// CodeAlias: an alias of storage that the project does not describe or the
	// simulated controller does not have.
	CodeAlias = "alias"
	// CodeStorage: a parameter that is passed by reference, or a usage with no
	// known meaning: such a tag has no storage of its own, or none that is
	// known.
	CodeStorage = "no-storage"
	// CodeExcluded: the project reader left it out, a safety tag for one.
	CodeExcluded = "excluded"
	// CodeName: the emulation does not take the name.
	CodeName = "name"
	// CodeSize: a tag above 16 MiB, or one that brings all tags together above
	// 64 MiB. A few lines of a file can declare more memory than there is.
	CodeSize = "size"

	// CodeValue: the tag is served, and its start value is not known in whole.
	// What is not known starts as zero, which is of the simulation and not of
	// the project.
	CodeValue = "value"
	// CodeAccess: the tag is served, and the file does not say who may access
	// it, or a member: nobody may.
	CodeAccess = "access"
	// CodeConstant: the tag is served, and the file does not say whether it is
	// a constant: no client may write it.
	CodeConstant = "constant"
)

// FindingCodes returns all codes of a [Finding], sorted.
func FindingCodes() []string {
	return []string{CodeAccess, CodeAlias, CodeConstant, CodeDimensions, CodeExcluded, CodeName, CodeLayout, CodeStorage, CodeSize, CodeType, CodeValue}
}

// Finding is something of the project that the simulated controller does not
// have, or has in another way than the project tells.
type Finding struct {
	// Code is one of the Code constants.
	Code string
	Kind FoundKind
	// Name is the full name, "Program:Main.Speed" for a tag of a program.
	Name string
	Msg  string
	// Line is the line of the L5X file.
	Line int
	// LeftOut says that a client does not find it.
	LeftOut bool
}

// Report says what of a project a simulated controller has.
type Report struct {
	// Source is the file of the project, and Complete says whether that is the
	// export of a whole controller.
	Source   l5x.Source
	Complete bool
	// Layouts are the simulated layouts of the data types.
	Layouts []Layout
	// Served are the full names of the tags, those without external access
	// included, in the order of the file.
	Served []string
	// Findings are the data types, then the tags, in the order of the file,
	// and what the reader of the project left out.
	Findings []Finding
}

// Controller is a simulated controller.
type Controller struct {
	tags *logix.TagServer

	mu     sync.Mutex
	report Report
	faults []*Injected
}

// New makes a simulated controller of a project. What it cannot have is left
// out and reported, as an incomplete start value is ([Controller.Report]). It
// fails without a project, and when the emulation refuses a type or an access of
// it: a controller that permits more than the project is not returned.
//
// Tags of programs are served under "Program:Main.Speed", as the independent
// implementations read them, although 1756-PM020H (page 12) says that a client does not
// reach them.
func New(p *l5x.Project) (*Controller, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: no project", ethernetip.ErrInvalidOption)
	}
	ts, r, err := build(p)
	if err != nil {
		return nil, err
	}
	c := &Controller{tags: ts, report: r}
	ts.Intercept(c.serve)
	return c, nil
}

// Load replaces the project by another one in one step, as a download gives a
// controller other tags: with the project it was made of, the tags have their
// start values again. The connections, faults and the checks of Tags stay. When
// it fails, nothing has changed.
//
// A player sets nothing in the new project: it checks and sets in one step
// ([Controller.Play]). A client cannot do that. It sees another change mark when
// it asks for one, and a logix.Binding asks before and after a write, in
// requests of their own: a replacement between them can leave the write in the
// new project when it has a tag of the same name and type, and the binding then
// reports logix.ErrOutcomeUnknown. A request that waits in a fault meanwhile is
// refused with 0x10 and writes into neither project.
//
// What a controller does with its connections in a download is not documented.
func (c *Controller) Load(p *l5x.Project) error {
	if p == nil {
		return fmt.Errorf("%w: no project", ethernetip.ErrInvalidOption)
	}
	ts, r, err := build(p)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.tags.Replace(ts); err != nil {
		return err
	}
	c.report = r
	return nil
}

// Report says what the controller has of its project and what it left out. The
// caller does not change it.
func (c *Controller) Report() Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.report
}

// Tags returns the emulation with the tags of the project: to read and set
// values, to observe or refuse the requests of clients. Its Intercept is taken
// by the faults ([Controller.Inject]).
func (c *Controller) Tags() *logix.TagServer { return c.tags }

// Attach serves the tags on s. Make s with [Controller.Identity], and with the
// checks that say who may use it (server.WithAuthorizer): here everybody may.
//
// It can be called again with another server. A restart, as a client sees it, is
// to close the server and to attach a new one that listens on the same address:
// the connections end, new ones are refused meanwhile, and what the client knew
// of its session is gone. The tags keep their values and their change mark; with
// [Controller.Load] they have the start values of a project. Which of the two a
// controller does is not claimed.
func (c *Controller) Attach(s *server.Server) { c.tags.Attach(s) }

// Identity returns an identity for the server (server.WithIdentity) that says
// that it is a simulation. It has neither the vendor nor the product code of a
// real controller.
func (c *Controller) Identity() cip.Identity {
	id := server.DefaultIdentity()
	id.ProductName = "Simulated Logix controller"
	return id
}

// build makes the tags of a project and says what is left out.
func build(p *l5x.Project) (*logix.TagServer, Report, error) {
	l := newLayouter(p)
	b := &builder{
		project: p, l: l, ts: logix.NewTagServer(logix.WithProgramName(p.Controller.Name)),
		report: Report{Source: p.Source, Complete: p.Complete(), Findings: l.all()},
	}
	b.addTemplates()
	b.scope("", p.Tags)
	for i := range p.Programs {
		b.scope(p.Programs[i].Name, p.Programs[i].Tags)
	}
	// Aliases last: their target may stand after them.
	for _, a := range b.aliases {
		b.alias(a)
	}
	b.order()
	for _, x := range p.Excluded {
		kind := FoundTag
		if strings.HasPrefix(strings.ToLower(x.Name), "program:") && !strings.Contains(x.Name, ".") {
			kind = FoundProgram
		}
		b.add(Finding{Code: CodeExcluded, Kind: kind, Name: x.Name, Msg: x.Reason, Line: x.Line, LeftOut: true})
	}
	b.report.Layouts = l.out
	return b.ts, b.report, errors.Join(b.errs...)
}

type builder struct {
	project   *l5x.Project
	report    Report
	ts        *logix.TagServer
	l         *layouter
	templates int // of l.out that ts has
	octets    int // of the tags so far
	aliases   []named
	served    []named
	errs      []error
}

// check keeps an error that no project should cause.
func (b *builder) check(err error) {
	if err != nil {
		b.errs = append(b.errs, err)
	}
}

func (b *builder) add(f Finding) { b.report.Findings = append(b.report.Findings, f) }

type named struct {
	full, program string
	tag           *l5x.Tag
}

func (b *builder) scope(program string, tags []l5x.Tag) {
	for i := range tags {
		t := &tags[i]
		n := named{full: t.Name, program: program, tag: t}
		if program != "" {
			n.full = "Program:" + program + "." + t.Name
		}
		switch {
		case !stored(t.Usage):
			b.leave(n, CodeStorage, fmt.Sprintf("a parameter with the usage %q has no storage that is known", t.Usage))
		case t.Kind == l5x.TagAlias:
			b.aliases = append(b.aliases, n)
		default:
			b.base(n)
		}
	}
}

// stored reports whether a tag with this usage has storage of its own (ADR
// 0002, point 10).
func stored(u l5x.Usage) bool {
	switch u {
	case l5x.UsageNone, l5x.UsageLocal, l5x.UsageInput, l5x.UsageOutput, l5x.UsagePublic:
		return true
	default:
		return false
	}
}

func (b *builder) leave(n named, code, msg string) {
	b.add(Finding{Code: code, Name: n.full, Msg: msg, Line: n.tag.Line, LeftOut: true})
}

func (b *builder) note(n named, code, msg string) {
	b.add(Finding{Code: code, Name: n.full, Msg: msg, Line: n.tag.Line})
}

func (b *builder) base(n named) {
	t := n.tag
	enc := encoder{l: b.l, dims: t.Dims}
	var err error
	if b.project.TypeKind(t.Type) == l5x.TypeAtomic {
		enc.code = codes[strings.ToUpper(t.Type)]
		switch {
		case enc.code == 0:
			b.leave(n, CodeType, fmt.Sprintf("no evidence for how a controller serves the type %s", t.Type))
			return
		case enc.code == cip.TypeBOOL && len(t.Dims) > 0 && (len(t.Dims) > 1 || t.Dims[0]%32 != 0):
			b.leave(n, CodeDimensions, "an array of BOOL has one dimension, a multiple of 32")
			return
		}
		if !b.fits(n, enc.code.Size()) {
			return
		}
		err = b.ts.AddTag(n.full, enc.code, t.Dims...)
	} else {
		r := b.l.of(t.Type)
		if r.layout == nil {
			b.leave(n, CodeLayout, fmt.Sprintf("the type %s has no layout: %s", t.Type, r.why))
			return
		}
		if !b.fits(n, int(r.layout.Template.Size)) {
			return
		}
		b.addTemplates()
		enc.layout = r.layout
		err = b.ts.AddStructTag(n.full, r.layout.Template.ID, t.Dims...)
	}
	if err != nil {
		b.leave(n, CodeName, err.Error())
		return
	}
	access := t.Access
	if r, err := b.project.Lookup(n.program, t.Name); err == nil {
		access = r.Access
	}
	b.admit(n, access, t.Constant)
	b.start(n, enc)
}

const maxData = 64 << 20

// fits counts the octets of a tag, and leaves it out when there are too many or
// a dimension is too large.
func (b *builder) fits(n named, size int) bool {
	octets := int64(size)
	for _, d := range n.tag.Dims {
		if d > math.MaxUint16 {
			b.leave(n, CodeDimensions, "the emulation has at most 65535 elements in a dimension")
			return false
		}
		octets = min(octets*int64(d), maxSize+1)
	}
	if octets > maxSize || int64(b.octets)+octets > maxData {
		b.leave(n, CodeSize, "the tag is above 16 MiB, or all tags together above 64 MiB")
		return false
	}
	b.octets += int(octets)
	return true
}

// admit sets who may do what. What the file does not say permits nothing (ADR
// 0002, point 10).
func (b *builder) admit(n named, a l5x.Access, constant l5x.Flag) {
	b.check(b.ts.SetAccess(n.full, accessOf(a)))
	if a == l5x.AccessUnknown {
		b.note(n, CodeAccess, "the external access is not known: no client may access it")
	}
	if constant != l5x.No {
		b.check(b.ts.SetConstant(n.full, true))
	}
	if constant == l5x.Unknown {
		b.note(n, CodeConstant, "whether it is a constant is not known: no client may write it")
	}
	b.served = append(b.served, n)
}

func accessOf(a l5x.Access) logix.ExternalAccess {
	switch a {
	case l5x.AccessReadWrite:
		return logix.AccessReadWrite
	case l5x.AccessReadOnly:
		return logix.AccessReadOnly
	default:
		return logix.AccessNone
	}
}

// addTemplates gives the emulation the types that were placed since.
func (b *builder) addTemplates() {
	for ; b.templates < len(b.l.out); b.templates++ {
		t := b.l.out[b.templates]
		b.check(b.ts.AddTemplate(t.Template))
		d, ok := b.project.Type(t.Type)
		if !ok {
			continue
		}
		access := make(map[string]logix.ExternalAccess, len(d.Members))
		for i := range d.Members {
			m := &d.Members[i]
			access[m.Name] = accessOf(m.Access)
			if m.Access == l5x.AccessUnknown {
				b.add(Finding{Code: CodeAccess, Kind: FoundType, Name: d.Name + "." + m.Name, Msg: "the external access is not known: no client may access it", Line: m.Line})
			}
		}
		b.check(b.ts.SetAllMemberAccess(t.Template.ID, access))
	}
}

func (b *builder) start(n named, enc encoder) {
	v := &n.tag.Value
	if v.State == l5x.Given || v.State == l5x.Partial {
		// The value of the emulation, zeros, with what the file has.
		now, err := b.ts.Get(n.full)
		if err == nil {
			enc.data = now.Data
			enc.tag(v)
			err = b.ts.Set(n.full, now)
		}
		if err != nil {
			enc.fail(err.Error())
		}
	}
	if v.State == l5x.Given && enc.fault == "" {
		return
	}
	msg := "the start value is " + v.State.String()
	if v.Reason != "" {
		msg += ": " + v.Reason
	}
	if enc.fault != "" {
		msg += "; it does not fit: " + enc.fault
	}
	b.note(n, CodeValue, msg)
}

func (b *builder) alias(n named) {
	r := n.tag.Target
	if r == nil {
		b.leave(n, CodeAlias, fmt.Sprintf("the project does not describe %s", n.tag.AliasFor))
		return
	}
	if r.Hidden {
		b.leave(n, CodeAlias, fmt.Sprintf("%s is hidden", r.Name()))
		return
	}
	target := r.Name()
	if i := strings.LastIndexByte(target, '['); i >= 0 && strings.EqualFold(r.Type, "BOOL") && strings.HasSuffix(target, "]") {
		// An element of an array of BOOL: the emulation counts DWORDs, as a
		// controller does.
		if at, err := strconv.Atoi(target[i+1 : len(target)-1]); err == nil {
			target = fmt.Sprintf("%s[%d].%d", target[:i], at/32, at%32)
		}
	}
	if err := b.ts.AddAlias(n.full, target); err != nil {
		b.leave(n, CodeAlias, fmt.Sprintf("the simulated controller does not have %s", r.Name()))
		return
	}
	// The access and the constant of the target hold through the alias too.
	b.admit(n, r.Access, r.Constant)
}

// order puts the served tags and the findings about tags in the order of the
// file. The types come first.
func (b *builder) order() {
	slices.SortStableFunc(b.served, func(x, y named) int { return x.tag.Line - y.tag.Line })
	for _, n := range b.served {
		b.report.Served = append(b.report.Served, n.full)
	}
	slices.SortStableFunc(b.report.Findings, func(x, y Finding) int {
		if x.Kind == y.Kind {
			return x.Line - y.Line
		}
		if x.Kind == FoundType {
			return -1
		}
		return 1
	})
}
