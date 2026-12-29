package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestRemoveServiceDataStopsBeforePIDAfterDirectoryFailure(t *testing.T) {
	boom := errors.New("permission denied")
	var removed []string
	err := removeServiceData([]string{"/config", "/data"}, "/run/ipgaze.pid", func(path string) error {
		removed = append(removed, path)
		if path == "/data" {
			return boom
		}
		return nil
	}, func(path string) error {
		removed = append(removed, path)
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want wrapped permission error", err)
	}
	if want := []string{"/config", "/data"}; !reflect.DeepEqual(removed, want) {
		t.Fatalf("removed = %v, want %v", removed, want)
	}
}

func TestRemoveServiceDataRemovesPIDAfterDirectories(t *testing.T) {
	var removed []string
	err := removeServiceData([]string{"/config", "/data"}, "/run/ipgaze.pid", func(path string) error {
		removed = append(removed, path)
		return nil
	}, func(path string) error {
		removed = append(removed, path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/config", "/data", "/run/ipgaze.pid"}; !reflect.DeepEqual(removed, want) {
		t.Fatalf("removed = %v, want %v", removed, want)
	}
}

func TestRemoveServiceDataPropagatesPIDFailure(t *testing.T) {
	boom := errors.New("permission denied")
	err := removeServiceData(nil, "/run/ipgaze.pid", func(string) error {
		return nil
	}, func(string) error {
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want wrapped PID removal error", err)
	}
}
