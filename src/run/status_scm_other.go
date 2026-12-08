//go:build !windows

package run

func addPlatformServiceStatus(body []byte) ([]byte, error) {
	return body, nil
}
