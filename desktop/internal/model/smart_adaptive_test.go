package model

import (
	"encoding/json"
	"testing"
)

func TestSmartAdaptiveDefaultsAndLegacyJSON(t *testing.T) {
	if !DefaultWhiteVPNSettings().SmartAdaptive {
		t.Fatal("new installs must start with SmartAdaptive enabled")
	}

	var legacy WhiteVPNSettings
	if err := json.Unmarshal([]byte(`{"tlsIntegrityEnabled":false}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if !legacy.SmartAdaptive {
		t.Fatal("settings written before smartAdaptive must load with it enabled")
	}

	off := DefaultWhiteVPNSettings()
	off.SmartAdaptive = false
	raw, err := json.Marshal(off)
	if err != nil {
		t.Fatal(err)
	}
	var decoded WhiteVPNSettings
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SmartAdaptive {
		t.Fatal("explicit smartAdaptive=false must be preserved")
	}

	rawPub, err := json.Marshal(PublicWhiteVPNSettings(off))
	if err != nil {
		t.Fatal(err)
	}
	var edited WhiteVPNSettings
	if err := json.Unmarshal(rawPub, &edited); err != nil {
		t.Fatal(err)
	}
	if edited.SmartAdaptive {
		t.Fatal("public editor copy lost explicit smartAdaptive=false")
	}
}
