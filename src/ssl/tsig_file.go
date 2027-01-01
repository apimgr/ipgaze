package ssl

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	bindTSIGKeyRE    = regexp.MustCompile(`(?s)\bkey\s+"([^"]+)"\s*\{(.*?)\}`)
	bindTSIGAlgRE    = regexp.MustCompile(`(?i)\balgorithm\s+([^;\s]+)\s*;`)
	bindTSIGSecretRE = regexp.MustCompile(`(?i)\bsecret\s+"([^"]+)"\s*;`)
)

// ReadRFC2136TSIGFile parses the BIND tsig-keygen or certbot dns-rfc2136
// file formats and returns only the supported RFC 2136 settings.
func ReadRFC2136TSIGFile(configDir, configuredPath string) (map[string]string, error) {
	configuredPath = strings.TrimSpace(configuredPath)
	if configuredPath == "" || strings.ContainsRune(configuredPath, 0) {
		return nil, errors.New("missing path")
	}
	path := configuredPath
	if !filepath.IsAbs(path) {
		basePath, err := filepath.Abs(filepath.Join(configDir, "ssl"))
		if err != nil {
			return nil, errors.New("invalid config directory")
		}
		basePath, err = filepath.EvalSymlinks(basePath)
		if err != nil {
			return nil, errors.New("invalid config directory")
		}
		path = filepath.Clean(filepath.Join(basePath, path))
		resolvedPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		relative, err := filepath.Rel(basePath, resolvedPath)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil, errors.New("relative path escapes config ssl directory")
		}
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) || opened.Size() > 1<<20 {
		return nil, errors.New("invalid file size or type")
	}
	if opened.Mode().Perm()&0o044 != 0 {
		log.Printf("WARN: DNSUPDATE_TSIG_FILE %s is readable by group or others", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("file too large")
	}
	if len(data) == 0 {
		return nil, errors.New("empty file")
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "key ") {
		return parseBINDTSIGKey(string(data))
	}
	return parseCertbotRFC2136(string(data))
}

func parseBINDTSIGKey(contents string) (map[string]string, error) {
	match := bindTSIGKeyRE.FindStringSubmatch(contents)
	if len(match) != 3 {
		return nil, errors.New("invalid BIND key format")
	}
	algorithm := bindTSIGAlgRE.FindStringSubmatch(match[2])
	secret := bindTSIGSecretRE.FindStringSubmatch(match[2])
	if len(algorithm) != 2 || len(secret) != 2 {
		return nil, errors.New("incomplete BIND key")
	}
	algorithmValue, err := normalizeTSIGAlgorithm(algorithm[1])
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"DNSUPDATE_TSIG_KEY":       match[1],
		"DNSUPDATE_TSIG_SECRET":    secret[1],
		"DNSUPDATE_TSIG_ALGORITHM": algorithmValue,
	}, nil
}

func parseCertbotRFC2136(contents string) (map[string]string, error) {
	values := make(map[string]string)
	recognized := false
	scanner := bufio.NewScanner(strings.NewReader(contents))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("unknown certbot key file format")
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(key, "dns_rfc2136_") {
			continue
		}
		recognized = true
		if key == "dns_rfc2136_sign_query" {
			continue
		}
		if _, exists := values[key]; exists {
			return nil, errors.New("duplicate certbot setting")
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !recognized {
		return nil, errors.New("unknown key file format")
	}
	name, nameOK := values["dns_rfc2136_name"]
	secret, secretOK := values["dns_rfc2136_secret"]
	server, serverOK := values["dns_rfc2136_server"]
	if !nameOK || name == "" || !secretOK || secret == "" || !serverOK || server == "" {
		return nil, errors.New("incomplete certbot key file")
	}
	algorithm, exists := values["dns_rfc2136_algorithm"]
	if !exists || strings.TrimSpace(algorithm) == "" {
		return nil, errors.New("unsupported certbot default algorithm")
	}
	algorithmValue, err := normalizeTSIGAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	port := strings.TrimSpace(values["dns_rfc2136_port"])
	if port == "" {
		port = "53"
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("invalid nameserver port")
	}
	nameserver := strings.TrimSpace(server)
	if _, _, splitErr := net.SplitHostPort(nameserver); splitErr != nil {
		if strings.HasPrefix(nameserver, "[") && strings.HasSuffix(nameserver, "]") {
			nameserver = strings.Trim(nameserver, "[]")
		}
		if strings.Contains(nameserver, ":") && net.ParseIP(nameserver) == nil {
			return nil, errors.New("invalid nameserver")
		}
		nameserver = net.JoinHostPort(nameserver, port)
	}
	return map[string]string{
		"DNSUPDATE_TSIG_KEY":       name,
		"DNSUPDATE_TSIG_SECRET":    secret,
		"DNSUPDATE_TSIG_ALGORITHM": algorithmValue,
		"DNSUPDATE_NAMESERVER":     nameserver,
	}, nil
}

func normalizeTSIGAlgorithm(value string) (string, error) {
	algorithm := strings.ToLower(strings.TrimSpace(value))
	algorithm = strings.TrimSuffix(algorithm, ".")
	if !strings.HasPrefix(algorithm, "hmac-") {
		return "", fmt.Errorf("unsupported TSIG algorithm")
	}
	switch algorithm {
	case "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512":
		return algorithm + ".", nil
	default:
		return "", errors.New("unsupported TSIG algorithm")
	}
}
