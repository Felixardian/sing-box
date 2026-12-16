package httpdebug

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/itchyny/gojq"
)

func TestProcessingConfigurationHasNoFormerCountOrSizeCaps(t *testing.T) {
	ports := make([]uint16, 33)
	for i := range ports {
		ports[i] = uint16(i + 1)
	}
	packages, hosts := make([]string, 257), make([]string, 257)
	resources := make(map[string]RewriteResource)
	for i := range packages {
		packages[i] = fmt.Sprintf("com.example.app%d", i)
		hosts[i] = fmt.Sprintf("host%d.example", i)
		resources[fmt.Sprint(i)] = RewriteResource{DataType: "text", Data: "$done();"}
	}
	rewrite := RewriteConfig{Ports: ports, Packages: packages, Resources: resources, MaxRequestBodyBytes: 1 << 40, MaxResponseBodyBytes: -1}
	for range 257 {
		rewrite.MapLocal = append(rewrite.MapLocal, MapLocal{RewriteMatch: RewriteMatch{Pattern: "."}, Data: "ok"})
	}
	program, err := CompileRewrite(&rewrite)
	if err != nil || program.requestLimit != 1<<40 || program.limit != 0 {
		t.Fatal("rewrite count or explicit limits changed", err)
	}
	scripts := ScriptsConfig{Resources: resources, MaxBodyBytes: -1}
	for range 257 {
		scripts.HTTP = append(scripts.HTTP, HTTPScript{RewriteMatch: RewriteMatch{Pattern: "."}, Phase: "request", Source: "$done();", TimeoutMS: -1})
	}
	compiled, err := CompileScripts(&scripts, time.UTC)
	if err != nil || compiled.limit != 0 || len(compiled.http) != 257 || compiled.http[0].options.TimeoutMS != -1 {
		t.Fatal("script count or unlimited options changed", err)
	}
	mitm := MITMConfig{Hosts: hosts, Ports: ports, Packages: packages}
	if err := mitm.validate(); err != nil {
		t.Fatal("large MITM scope rejected", err)
	}
	for _, config := range []any{&rewrite, &scripts} {
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		data = append(bytes.Repeat([]byte(" "), 2*1024*1024+1), data...)
		if err = json.Unmarshal(data, config); err != nil {
			t.Fatal("large valid configuration rejected", err)
		}
	}
}

func TestRewriteRegexAcceptsLongPatternsAndManyGroups(t *testing.T) {
	for _, test := range []struct{ pattern, input, replacement, want string }{
		{strings.Repeat("a", 4097), strings.Repeat("a", 4097), "matched", "matched"},
		{strings.Repeat("(a)", 40) + "(?=!)", strings.Repeat("a", 40) + "!", "$40", "a!"},
		{`(?<head>h)` + strings.Repeat("(a)", 38) + `(?<tail>z)(?=!)`, "h" + strings.Repeat("a", 38) + "z!", "${head}:$1:${tail}:$40", "h:h:z:z!"},
	} {
		re, err := compileRewritePattern(test.pattern)
		if err != nil {
			t.Fatal(err)
		}
		got, err := boundedReplace(re, test.input, test.replacement, 0)
		if err != nil || got != test.want {
			t.Fatal("pattern/group was limited or incorrectly expanded", err)
		}
	}
}

func TestJQHasNoOutputCountDepthOrImplicitDeadline(t *testing.T) {
	compile := func(source string) *gojq.Code {
		query, err := gojq.Parse(source)
		if err != nil {
			t.Fatal(err)
		}
		code, err := gojq.Compile(query)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	data, err := rewriteJSONBody(context.Background(), compile("range(8193)"), []byte("0"), 0)
	if err != nil || len(bytes.Split(data, []byte{'\n'})) != 8193 {
		t.Fatal("jq output count was capped", err)
	}
	data, err = rewriteJSONBody(context.Background(), compile("reduce range(257) as $i (0; [.])"), []byte("0"), 0)
	if err != nil || string(data) != strings.Repeat("[", 257)+"0"+strings.Repeat("]", 257) {
		t.Fatal("jq nesting was capped", err)
	}
	if _, err = rewriteJSONBody(context.Background(), compile(`"expanded"`), []byte("0"), 4); !errors.Is(err, errRewriteSize) {
		t.Fatal("explicit jq output limit lost", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err = rewriteJSONBody(ctx, compile("def f: f; f"), []byte("0"), 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("jq did not observe caller cancellation", err)
	}
}
