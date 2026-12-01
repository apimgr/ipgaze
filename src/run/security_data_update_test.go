package run

import "testing"

func TestNeedsInitialSecurityDataUpdate(t *testing.T) {
	tests := []struct {
		name          string
		cveStatus     string
		trivyStatus   string
		trivyEnabled  bool
		want          bool
	}{
		{name: "missing CVE data", cveStatus: "degraded", trivyStatus: "ok", want: true},
		{name: "missing enabled Trivy data", cveStatus: "ok", trivyStatus: "degraded", trivyEnabled: true, want: true},
		{name: "disabled Trivy does not trigger", cveStatus: "ok", trivyStatus: "degraded", want: false},
		{name: "fresh databases", cveStatus: "ok", trivyStatus: "ok", trivyEnabled: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := needsInitialSecurityDataUpdate(tt.cveStatus, tt.trivyStatus, tt.trivyEnabled); got != tt.want {
				t.Fatalf("needsInitialSecurityDataUpdate() = %v, want %v", got, tt.want)
			}
		})
	}
}
