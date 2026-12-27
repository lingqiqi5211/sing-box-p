package option

import (
	"strings"
	"testing"

	"github.com/sagernet/sing/common/json"
)

func TestResolveMatchOnlyCompatibility(t *testing.T) {
	for _, fields := range []string{`"match_only":true`, `"route_only":true`, `"match_only":true,"route_only":true`} {
		var action RuleAction
		if err := json.UnmarshalContext(t.Context(), []byte(`{"action":"resolve","server":"test",`+fields+`}`), &action); err != nil {
			t.Fatal(err)
		}
		if !action.ResolveOptions.RouteOnly || action.ResolveOptions.Server != "test" {
			t.Fatalf("lost resolve settings: %+v", action.ResolveOptions)
		}
		encoded, err := json.Marshal(action)
		if err != nil || strings.Contains(string(encoded), "match_only") || !strings.Contains(string(encoded), `"route_only":true`) {
			t.Fatalf("unexpected round trip: %s, %v", encoded, err)
		}
	}
	for _, fields := range []string{`"match_only":true,"route_only":false`, `"unknown":true`} {
		var action RuleAction
		if err := json.UnmarshalContext(t.Context(), []byte(`{"action":"resolve",`+fields+`}`), &action); err == nil {
			t.Fatalf("accepted invalid resolve options: %s", fields)
		}
	}
}
