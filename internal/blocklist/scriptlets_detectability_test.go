package blocklist

import (
	"strings"
	"testing"
)

// SEC-09: scriptlet code runs in the page, so neither its source nor the
// errors it throws may name ublproxy.
func TestScriptletsDoNotIdentifyUblproxy(t *testing.T) {
	for name := range scriptletLibrary {
		src := ScriptletSource(name, []string{"a", "b", "c"})
		if strings.Contains(strings.ToLower(src), "ublproxy") {
			t.Errorf("scriptlet %q identifies ublproxy:\n%s", name, src)
		}
	}
}
