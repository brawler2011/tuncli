package system

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/brawler2011/tuncli/internal/render"
)

// The guard hardcodes values the mihomo config defines; keep them in sync.
func TestGuardMatchesRender(t *testing.T) {
	if !strings.Contains(GuardRules, fmt.Sprintf("dnat ip to ip saddr : %d", render.RedirPort)) ||
		!strings.Contains(GuardRules, fmt.Sprintf("tcp dport %d ", render.RedirPort)) {
		t.Fatalf("guard does not use redir port %d", render.RedirPort)
	}
	fake := netip.MustParsePrefix(render.FakeIPRange).Masked().String()
	if !strings.Contains(GuardRules, "ip daddr "+fake+" ") {
		t.Fatalf("guard does not match fake-ip range %s", fake)
	}
	if !strings.Contains(GuardRules, `"`+render.TunDevice+`"`) {
		t.Fatalf("guard does not name %s", render.TunDevice)
	}
}
