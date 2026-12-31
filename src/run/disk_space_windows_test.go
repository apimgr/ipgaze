//go:build windows

package run

import "testing"

func TestWindowsDiskSpaceQueriesBackupVolume(t *testing.T) {
	path := t.TempDir()
	capacity, err := diskVolumeCapacity(path)
	if err != nil {
		t.Fatalf("diskVolumeCapacity: %v", err)
	}
	if capacity == 0 {
		t.Fatal("diskVolumeCapacity returned zero for a writable temporary directory")
	}
	free, usedPercent, err := diskFreeAndUsedPercent(path)
	if err != nil {
		t.Fatalf("diskFreeAndUsedPercent: %v", err)
	}
	if free > capacity {
		t.Errorf("available bytes %d exceed volume capacity %d", free, capacity)
	}
	if usedPercent < 0 || usedPercent > 100 {
		t.Errorf("used percentage = %d, want a value from 0 through 100", usedPercent)
	}
	if volumeID, err := diskVolumeID(path); err != nil || volumeID == "" {
		t.Errorf("diskVolumeID = %q, error = %v; want a non-empty volume identity", volumeID, err)
	}
}
