// SPDX-License-Identifier: MIT

package l5x

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const (
	demo      = "../testdata/l5x/otfabric_demo_controller.L5X"
	export34  = "../testdata/l5x/acd_controller_v34.L5X"
	export35  = "../testdata/l5x/gologix_program_v35.L5X"
	export36  = "../testdata/l5x/ra_logix_cicd_controller_v36.L5X"
	fileStart = `<RSLogix5000Content SchemaRevision="1.0" SoftwareRevision="35.00" TargetType="Controller" ContainsContext="false">` +
		`<Controller Use="Target" Name="C">`
	fileEnd = `</Controller></RSLogix5000Content>`
)

func readFile(t testing.TB, name string) *Project {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	p, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// project parses a controller export with this content.
func project(t testing.TB, content string, opts ...Option) *Project {
	t.Helper()
	p, err := Parse(strings.NewReader(fileStart+content+fileEnd), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fails parses the text of a file and wants this error with this message.
func fails(t *testing.T, file string, want error, msg string, opts ...Option) {
	t.Helper()
	p, err := Parse(strings.NewReader(file), opts...)
	if !errors.Is(err, want) || !strings.Contains(err.Error(), msg) {
		t.Errorf("Parse(%.300s) = %v, %v; want %v with %q", file, p, err, want, msg)
	}
}

func tag(t testing.TB, p *Project, program, name string) *Tag {
	t.Helper()
	tg, ok := p.Tag(program, name)
	if !ok {
		t.Fatalf("no tag %s", scoped(program, name))
	}
	return tg
}

func dataType(name, members string) string {
	return `<DataType Name="` + name + `" Family="NoFamily" Class="User"><Members>` + members + `</Members></DataType>`
}

func memberOf(name, typ, more string) string {
	return `<Member Name="` + name + `" DataType="` + typ + `" ExternalAccess="Read/Write" ` + more + `/>`
}

func tags(s string) string  { return "<Tags>" + s + "</Tags>" }
func types(s string) string { return "<DataTypes>" + s + "</DataTypes>" }

func baseTag(name, typ, more, content string) string {
	return `<Tag Name="` + name + `" TagType="Base" DataType="` + typ + `" Constant="false" ExternalAccess="Read/Write" ` + more + `>` + content + `</Tag>`
}

func aliasTag(name, target string) string {
	return `<Tag Name="` + name + `" TagType="Alias" AliasFor="` + target + `" ExternalAccess="Read/Write"/>`
}

func decorated(s string) string { return `<Data Format="Decorated">` + s + `</Data>` }

func single(typ, value string) string {
	return `<DataValue DataType="` + typ + `" Value="` + value + `"/>`
}

// problems returns "severity code where: message" of all problems.
func problems(p *Project) []string {
	var out []string
	for _, x := range p.Problems {
		out = append(out, x.Severity.String()+" "+x.Code+" "+x.Where+": "+x.Msg)
	}
	return out
}
