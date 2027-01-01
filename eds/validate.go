// SPDX-License-Identifier: MIT

package eds

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/number"
)

// Severity is the weight of an [Issue].
type Severity uint8

// Severities.
const (
	// Warning: the file is usable but deviates from the format or from
	// common practice.
	Warning Severity = iota + 1
	// Error: a tool cannot rely on the file.
	Error
)

// String returns "warning" or "error".
func (s Severity) String() string {
	if s == Error {
		return "error"
	}
	return "warning"
}

// Issue is a finding of [Validate].
type Issue struct {
	Severity Severity
	Line     int
	Section  string
	Message  string
}

// String returns for example "error: line 4 [Device]: VendCode missing".
func (i Issue) String() string {
	return fmt.Sprintf("%s: line %d [%s]: %s", i.Severity, i.Line, i.Section, i.Message)
}

var (
	reDate = regexp.MustCompile(`^(\d{2})-(\d{2})-(\d{4})$`)
	reTime = regexp.MustCompile(`^(\d{2}):(\d{2}):(\d{2})$`)
	reRef  = regexp.MustCompile(`^(?i)(Param|Assem|Enum|Connection|ProxyAssem)(\d+)$`)
)

// Validate checks a file and returns its issues, errors first. A file with
// no Error issue can be used by the typed views and the generator.
//
// It checks: [File] and [Device] come first, with their required entries;
// dates, times and revisions are well formed; numbers are numbers (one that
// C's notation would take for another, octal value gets a warning); data
// types of parameters are elementary types whose size matches; minimum,
// maximum and default are ordered; ParamN and AssemN references resolve;
// EPATHs decode; assembly members fill their size; sections are not
// repeated (the typed views read the first one of a name); keywords are not
// repeated within a section, and no two ParamN, EnumN, AssemN or
// ConnectionN keywords name the same number (Param1 and Param01).
func Validate(f *File) []Issue {
	v := &validator{f: f}
	v.order()
	v.file()
	v.device()
	v.duplicates()
	v.octalLooking()
	v.params()
	v.assemblies()
	v.connections()
	out := append(v.errs, v.warns...)
	return out
}

type validator struct {
	f     *File
	errs  []Issue
	warns []Issue
	// idx maps a section to its entries by lower-cased keyword (the first
	// entry of each keyword, as Section.Entry finds it), built on first use.
	idx map[*Section]map[string]Entry
}

// numberedPrefixes are the keyword prefixes that the typed views read as
// numbered entries; two keywords of one prefix naming the same number
// (Param1, Param01) are the same entry.
var numberedPrefixes = []string{"Param", "Enum", "Assem", "Connection"}

// entry is Section.Entry through an index of the section, so that lookups
// inside loops stay linear in the size of the file.
func (v *validator) entry(s *Section, kw string) (Entry, bool) {
	m, ok := v.idx[s]
	if !ok {
		m = make(map[string]Entry, len(s.Entries))
		for _, e := range s.Entries {
			k := strings.ToLower(e.Keyword)
			if _, dup := m[k]; !dup {
				m[k] = e
			}
		}
		if v.idx == nil {
			v.idx = map[*Section]map[string]Entry{}
		}
		v.idx[s] = m
		indexBuilds.Add(1)
	}
	e, ok := m[strings.ToLower(kw)]
	return e, ok
}

// indexBuilds counts the section indexes built by validators, for tests.
var indexBuilds atomic.Int64

func (v *validator) add(sev Severity, line int, sec, format string, a ...any) {
	is := Issue{Severity: sev, Line: line, Section: sec, Message: fmt.Sprintf(format, a...)}
	if sev == Error {
		v.errs = append(v.errs, is)
	} else {
		v.warns = append(v.warns, is)
	}
}

func (v *validator) order() {
	if len(v.f.Sections) == 0 {
		v.add(Error, 0, "", "no sections")
		return
	}
	if !strings.EqualFold(v.f.Sections[0].Name, "File") {
		v.add(Error, v.f.Sections[0].Line, v.f.Sections[0].Name, "the first section must be [File]")
	}
	if len(v.f.Sections) < 2 || !strings.EqualFold(v.f.Sections[1].Name, "Device") {
		v.add(Warning, 0, "", "the second section should be [Device]")
	}
}

func (v *validator) require(s *Section, kws ...string) {
	for _, kw := range kws {
		if _, ok := s.Entry(kw); !ok {
			v.add(Error, s.Line, s.Name, "%s missing", kw)
		}
	}
}

func (v *validator) file() {
	s := v.f.Section("File")
	if s == nil {
		v.add(Error, 0, "File", "no [File] section")
		return
	}
	v.require(s, "DescText", "CreateDate", "CreateTime", "Revision")
	for _, kw := range []string{"CreateDate", "ModDate"} {
		if e, ok := s.Entry(kw); ok && !validDate(e.Field(0).Value) {
			v.add(Error, e.Line, s.Name, "%s %q is not a date (mm-dd-yyyy)", kw, e.Field(0).Value)
		}
	}
	for _, kw := range []string{"CreateTime", "ModTime"} {
		if e, ok := s.Entry(kw); ok && !validTime(e.Field(0).Value) {
			v.add(Error, e.Line, s.Name, "%s %q is not a time (hh:mm:ss)", kw, e.Field(0).Value)
		}
	}
	if e, ok := s.Entry("Revision"); ok {
		major, minor, found := strings.Cut(e.Field(0).Value, ".")
		_, e1 := strconv.ParseUint(major, 10, 8)
		_, e2 := strconv.ParseUint(minor, 10, 8)
		if !found || e1 != nil || e2 != nil {
			v.add(Error, e.Line, s.Name, "Revision %q is not major.minor", e.Field(0).Value)
		}
	}
}

func validDate(s string) bool {
	m := reDate.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	_, err := time.Parse("01-02-2006", s)
	return err == nil
}

func validTime(s string) bool {
	if !reTime.MatchString(s) {
		return false
	}
	_, err := time.Parse("15:04:05", s)
	return err == nil
}

func (v *validator) device() {
	s := v.f.Section("Device")
	if s == nil {
		v.add(Error, 0, "Device", "no [Device] section")
		return
	}
	v.require(s, "VendCode", "ProdType", "ProdCode", "MajRev", "MinRev", "ProdName")
	for kw, bits := range map[string]int{"VendCode": 16, "ProdType": 16, "ProdCode": 16, "MajRev": 8, "MinRev": 8} {
		if e, ok := s.Entry(kw); ok {
			if _, err := parseUint(e.Field(0), bits); err != nil {
				v.add(Error, e.Line, s.Name, "%s: %v", kw, err)
			}
		}
	}
	if e, ok := s.Entry("ProdName"); ok && len(e.Field(0).Value) > 32 {
		v.add(Warning, e.Line, s.Name, "ProdName longer than 32 characters")
	}
	if dc := v.f.Section("Device Classification"); dc == nil {
		v.add(Warning, 0, "Device Classification", "no [Device Classification] section (EtherNetIP)")
	} else {
		found := false
		for _, e := range dc.Entries {
			if strings.EqualFold(e.Field(0).Value, "EtherNetIP") {
				found = true
			}
		}
		if !found {
			v.add(Warning, dc.Line, dc.Name, "no class EtherNetIP")
		}
	}
}

func (v *validator) duplicates() {
	sections := map[string]int{}
	for _, s := range v.f.Sections {
		k := strings.ToLower(s.Name)
		if l, ok := sections[k]; ok {
			v.add(Error, s.Line, s.Name, "the section repeats that of line %d: its entries are not read", l)
		} else {
			sections[k] = s.Line
		}
		seen := map[string]int{}
		for _, e := range s.Entries {
			k := strings.ToLower(e.Keyword)
			for _, p := range numberedPrefixes {
				if n, ok := keywordNumber(e.Keyword, p); ok {
					k = strings.ToLower(p) + strconv.Itoa(n)
					break
				}
			}
			if l, ok := seen[k]; ok {
				v.add(Error, e.Line, s.Name, "%s repeats the entry of line %d", e.Keyword, l)
			}
			seen[k] = e.Line
		}
	}
}

// octalLooking warns of the numbers that a reader with C's notation, as this
// package until v0.25.0, takes for another value than their decimal one.
func (v *validator) octalLooking() {
	for _, name := range []string{"Device", "Params", "Assembly", "Connection Manager"} {
		s := v.f.Section(name)
		if s == nil {
			continue
		}
		for _, e := range s.Entries {
			for _, f := range e.Fields {
				n := strings.TrimSpace(f.Value)
				if f.Kind != FieldToken || len(n) < 2 || n[0] != '0' || !number.Ambiguous(n) {
					continue
				}
				octal, err := strconv.ParseUint(n, 0, 64)
				if dec, derr := number.ParseUint(n, 64); err == nil && derr == nil && octal != dec {
					v.add(Warning, e.Line, s.Name, "%s: %s is read as the decimal %d, not as the octal %d", e.Keyword, n, dec, octal)
				}
			}
		}
	}
}

// exists reports whether a reference such as Param3 names an entry.
func (v *validator) exists(ref string) bool {
	m := reRef.FindStringSubmatch(ref)
	if m == nil {
		return false
	}
	sec := map[string]string{"param": "Params", "enum": "Params", "assem": "Assembly", "proxyassem": "Assembly", "connection": "Connection Manager"}[strings.ToLower(m[1])]
	s := v.f.Section(sec)
	if s == nil {
		return false
	}
	_, ok := v.entry(s, ref)
	return ok
}

// numberedEntries maps N to the entry of keyword prefix N, as the typed
// views read it.
func numberedEntries(s *Section, prefix string) map[int]Entry {
	out := map[int]Entry{}
	for _, ne := range numbered(s, prefix) {
		out[ne.n] = ne.e
	}
	return out
}

func (v *validator) params() {
	s := v.f.Section("Params")
	if s == nil {
		return
	}
	ps, err := v.f.Params()
	if err != nil {
		v.add(Error, s.Line, s.Name, "%v", err)
		return
	}
	lines := map[int]int{}
	for _, ne := range numbered(s, "Param") {
		lines[ne.n] = ne.e.Line
	}
	for _, p := range ps {
		line := lines[p.Number]
		if !p.Type.Known() {
			v.add(Error, line, s.Name, "Param%d: data type 0x%02X is not an elementary type", p.Number, uint8(p.Type))
			continue
		}
		if n := p.Type.Size(); n > 0 && p.Size != n {
			v.add(Error, line, s.Name, "Param%d: data size %d, %s has %d", p.Number, p.Size, p.Type, n)
		}
		if p.Name == "" {
			v.add(Warning, line, s.Name, "Param%d has no name", p.Number)
		}
		if !p.Type.IsInteger() && !p.Type.IsFloat() {
			continue
		}
		lim := map[string]float64{}
		for k, val := range map[string]string{"minimum": p.Min, "maximum": p.Max, "default": p.Default} {
			if strings.TrimSpace(val) == "" {
				continue
			}
			x, err := limitValue(val, p.Type)
			if err != nil {
				v.add(Error, line, s.Name, "Param%d: %s %q is not a number", p.Number, k, val)
				continue
			}
			lim[k] = x
		}
		mn, okMin := lim["minimum"]
		mx, okMax := lim["maximum"]
		df, okDef := lim["default"]
		if okMin && okMax && mn > mx {
			v.add(Error, line, s.Name, "Param%d: minimum above maximum", p.Number)
		}
		if okDef && (okMin && df < mn || okMax && df > mx) {
			v.add(Error, line, s.Name, "Param%d: default outside minimum and maximum", p.Number)
		}
	}
}

func parseNumber(s string) (float64, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		u, err := strconv.ParseUint(s[2:], 16, 64)
		return float64(u), err
	}
	x, err := strconv.ParseFloat(s, 64)
	if err == nil && (math.IsNaN(x) || math.IsInf(x, 0)) {
		return 0, fmt.Errorf("not a number: %s", s)
	}
	return x, err
}

// limitValue returns the value of a minimum, maximum or default of a
// parameter of type t. A hex number of a signed type is its two's
// complement, as GenerateGo reads it: 0xFFFF of an INT is -1.
func limitValue(s string, t cip.DataType) (float64, error) {
	x, err := parseNumber(s)
	if err != nil || !t.IsSigned() || base(strings.TrimSpace(s)) != 16 {
		return x, err
	}
	bits := 8 * t.Size()
	u, _ := strconv.ParseUint(strings.TrimSpace(s)[2:], 16, 64)
	if bits < 64 && u >= 1<<bits {
		return x, nil
	}
	return float64(signExtend(u, bits)), nil
}

func (v *validator) assemblies() {
	s := v.f.Section("Assembly")
	if s == nil {
		return
	}
	as, err := v.f.Assemblies()
	if err != nil {
		v.add(Error, s.Line, s.Name, "%v", err)
		return
	}
	entries := numberedEntries(s, "Assem")
	for _, a := range as {
		e := entries[a.Number]
		bits := 0
		for _, m := range a.Members {
			bits += m.Bits
			if m.Ref != "" && !v.exists(m.Ref) {
				v.add(Error, e.Line, s.Name, "Assem%d: member %s does not exist", a.Number, m.Ref)
			}
		}
		if a.Size > 0 && len(a.Members) > 0 && bits != 8*a.Size {
			v.add(Error, e.Line, s.Name, "Assem%d: members of %d bits for %d octets", a.Number, bits, a.Size)
		}
		if raw := e.Field(1).Value; strings.TrimSpace(raw) != "" && a.Path == nil {
			v.add(Error, e.Line, s.Name, "Assem%d: path %q", a.Number, raw)
		}
	}
}

func (v *validator) connections() {
	s := v.f.Section("Connection Manager")
	if s == nil {
		return
	}
	cs, err := v.f.Connections()
	if err != nil {
		v.add(Error, s.Line, s.Name, "%v", err)
		return
	}
	entries := numberedEntries(s, "Connection")
	for _, c := range cs {
		e := entries[c.Number]
		for _, ref := range []string{c.OTRPI, c.OTSize, c.OTFormat, c.TORPI, c.TOSize, c.TOFormat, c.ConfigSize, c.ConfigFormat} {
			if reRef.MatchString(ref) && !v.exists(ref) {
				v.add(Error, e.Line, s.Name, "Connection%d: %s does not exist", c.Number, ref)
			}
		}
		if c.Path == nil && !strings.Contains(c.PathText, "[") {
			v.add(Error, e.Line, s.Name, "Connection%d: path %q", c.Number, c.PathText)
		}
		if len(c.Classes()) == 0 {
			v.add(Warning, e.Line, s.Name, "Connection%d: no transport class", c.Number)
		}
	}
}
