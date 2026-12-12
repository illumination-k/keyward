package secret

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const canary = "CANARY-7f3a"

type holder struct {
	Token Value `json:"token" yaml:"token"`
	Name  string
}

func TestDecodeKeepsOnlyPresence(t *testing.T) {
	cases := []struct {
		name    string
		decode  func(*holder) error
		present bool
	}{
		{"json string", func(h *holder) error { return json.Unmarshal([]byte(`{"token":"`+canary+`"}`), h) }, true},
		{"json object", func(h *holder) error { return json.Unmarshal([]byte(`{"token":{"secret":"`+canary+`"}}`), h) }, true},
		{"json empty", func(h *holder) error { return json.Unmarshal([]byte(`{"token":""}`), h) }, false},
		{"json null", func(h *holder) error { return json.Unmarshal([]byte(`{"token":null}`), h) }, false},
		{"json missing", func(h *holder) error { return json.Unmarshal([]byte(`{}`), h) }, false},
		{"yaml string", func(h *holder) error { return yaml.Unmarshal([]byte("token: "+canary), h) }, true},
		{"yaml empty", func(h *holder) error { return yaml.Unmarshal([]byte(`token: ""`), h) }, false},
		{"yaml null", func(h *holder) error { return yaml.Unmarshal([]byte("token: ~"), h) }, false},
		{"string", func(h *holder) error { h.Token = FromString(canary); return nil }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var h holder
			if err := tc.decode(&h); err != nil {
				t.Fatal(err)
			}
			if h.Token.Present() != tc.present {
				t.Errorf("Present() = %v, want %v", h.Token.Present(), tc.present)
			}
			assertNoLeak(t, h)
		})
	}
}

func assertNoLeak(t *testing.T, h holder) {
	t.Helper()
	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, h), fmt.Sprintf(verb, h.Token))
	}
	j, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	y, err := yaml.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "token", h.Token, "holder", h)
	outputs = append(outputs, string(j), string(y), logs.String())

	for _, out := range outputs {
		if strings.Contains(out, canary) {
			t.Errorf("value leaked: %s", out)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	if got := fmt.Sprint(FromString("x")); got != "[REDACTED]" {
		t.Errorf("present: %q", got)
	}
	if got := fmt.Sprint(Value{}); got != "[EMPTY]" {
		t.Errorf("absent: %q", got)
	}
	if got := fmt.Sprintf("%#v", FromString("x")); got != "secret.Value([REDACTED])" {
		t.Errorf("GoString: %q", got)
	}
}
