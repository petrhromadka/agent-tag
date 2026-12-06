package hostid

import (
	"strings"
	"testing"
)

func TestTheOperatorsIDWinsOverTheEnvironmentOverTheMachine(t *testing.T) {
	t.Setenv(EnvVar, "from-env")
	if id, src, err := Local(" from-flag\n"); id != "from-flag" || src != SourceFlag || err != nil {
		t.Errorf("flag: %q %q %v", id, src, err)
	}
	if id, src, _ := Local(""); id != "from-env" || src != SourceEnv {
		t.Errorf("env: %q %q", id, src)
	}
	t.Setenv(EnvVar, "")
	id, src, err := Local("")
	if err != nil {
		t.Skip("no machine id here:", err)
	}
	if src != SourceMachine || !strings.HasPrefix(id, Prefix) || len(id) != len(Prefix)+32 {
		t.Errorf("machine: %q %q", id, src)
	}
	if again, _, _ := Local(""); again != id {
		t.Errorf("the id changed between two reads: %q then %q", id, again)
	}
}

func TestTheRawMachineIDIsNeverShown(t *testing.T) {
	raw := "0123456789abcdef0123456789abcdef"
	if got := Hash(raw); strings.Contains(got, raw[:8]) || Hash(" "+strings.ToUpper(raw)+"\n") != got {
		t.Errorf("Hash(%q) = %q", raw, got)
	}
}
