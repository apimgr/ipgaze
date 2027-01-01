package db

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/paths"
	mysqlDriver "github.com/go-sql-driver/mysql"
	mssqlDriver "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

var registeredMySQLTLS sync.Map

func remoteSQLDriverName(driver string) (string, error) {
	switch driver {
	case "postgres":
		return "pgx+logged", nil
	case "mysql":
		return "mysql+logged", nil
	case "mssql":
		return "sqlserver+logged", nil
	default:
		return "", fmt.Errorf("db: unsupported remote driver %q", driver)
	}
}

func openRemoteDatabase(cfg *config.DatabaseConfig) (*sql.DB, error) {
	if cfg == nil {
		return nil, errors.New("db: missing database configuration")
	}
	driver := cfg.NormalizedDriver()
	driverName, err := remoteSQLDriverName(driver)
	if err != nil {
		return nil, err
	}
	dsn, err := remoteDatabaseDSN(cfg)
	if err != nil {
		return nil, err
	}
	registerLoggingDrivers()
	if driver == "mssql" && (cfg.SSLCA != "" || cfg.SSLCert != "" || cfg.SSLKey != "") {
		parameters, parseErr := msdsn.Parse(dsn)
		if parseErr != nil {
			return nil, fmt.Errorf("db: parse SQL Server connection settings")
		}
		mode := cfg.SSLMode
		if mode == "" {
			mode = "require"
			if cfg.SSLCA != "" {
				mode = "verify-full"
			}
		}
		tlsSettings, tlsErr := databaseTLSConfig(cfg, parameters.Host, mode)
		if tlsErr != nil {
			return nil, tlsErr
		}
		parameters.TLSConfig = tlsSettings
		connector := mssqlDriver.NewConnectorConfig(parameters)
		logged := &loggingDriver{inner: &mssqlDriver.Driver{}, remote: true, dialect: "mssql"}
		return sql.OpenDB(&loggingConnector{inner: connector, driver: logged, dialect: "mssql"}), nil
	}
	return sql.Open(driverName, dsn)
}

func remoteDatabaseDSN(cfg *config.DatabaseConfig) (string, error) {
	driver := cfg.NormalizedDriver()
	if cfg.URL != "" {
		return remoteURLDSN(driver, cfg.URL)
	}
	if cfg.Host == "" {
		return "", fmt.Errorf("db.host is required for %s when db.url is empty", driver)
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		switch driver {
		case "postgres":
			port = "5432"
		case "mysql":
			port = "3306"
		case "mssql":
			port = "1433"
		}
	}
	if driver == "mysql" {
		return mysqlDatabaseDSN(cfg, port)
	}
	scheme := "postgres"
	if driver == "mssql" {
		scheme = "sqlserver"
	}
	return buildDatabaseURL(scheme, cfg.Host, port, cfg.Name, cfg.Username, cfg.Password, cfg.SSLMode, cfg.SSLCA, cfg.SSLCert, cfg.SSLKey)
}

func remoteURLDSN(driver, raw string) (string, error) {
	lowerRaw := strings.ToLower(strings.TrimSpace(raw))
	if driver == "postgres" {
		if strings.Contains(lowerRaw, "host=") && !strings.Contains(lowerRaw, "://") {
			return validateNativePostgresTLSPaths(raw)
		}
	}
	if driver == "mssql" && !strings.Contains(lowerRaw, "://") && (strings.Contains(lowerRaw, "server=") || strings.Contains(lowerRaw, "data source=")) {
		normalized, err := validateNativeMSSQLTLSPath(raw)
		if err != nil {
			return "", err
		}
		return normalized, nil
	}
	raw = encodeRawLibSQLUserinfo(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return "", fmt.Errorf("db.url is not a valid %s connection string", driver)
	}
	schemeConfig := &config.DatabaseConfig{URL: raw, Driver: parsed.Scheme}
	schemeDriver := schemeConfig.NormalizedDriver()
	if schemeDriver != driver {
		return "", fmt.Errorf("db.url scheme does not match db.driver")
	}
	if driver == "postgres" {
		query := parsed.Query()
		if strings.EqualFold(query.Get("sslmode"), "allow") {
			query.Set("sslmode", "prefer")
		}
		for _, key := range []string{"sslrootcert", "sslcert", "sslkey"} {
			if value := query.Get(key); value != "" {
				resolved, pathErr := databaseTLSPath(value)
				if pathErr != nil {
					return "", pathErr
				}
				query.Set(key, resolved)
			}
		}
		parsed.RawQuery = query.Encode()
		return parsed.String(), nil
	}
	if driver == "mssql" {
		query := parsed.Query()
		if value := query.Get("certificate"); value != "" {
			resolved, pathErr := databaseTLSPath(value)
			if pathErr != nil {
				return "", pathErr
			}
			query.Set("certificate", resolved)
			parsed.RawQuery = query.Encode()
		}
	}
	if driver == "mysql" {
		return mysqlURLToDSN(parsed)
	}
	return raw, nil
}

func validateNativePostgresTLSPaths(raw string) (string, error) {
	for _, key := range []string{"sslrootcert", "sslcert", "sslkey"} {
		quoted := regexp.MustCompile(`(?i)(\b` + key + `\s*=\s*)'((?:[^']|'')*)'`)
		var pathErr error
		raw = quoted.ReplaceAllStringFunc(raw, func(matched string) string {
			parts := quoted.FindStringSubmatch(matched)
			resolved, err := databaseTLSPath(strings.ReplaceAll(parts[2], "''", "'"))
			if err != nil {
				pathErr = err
				return matched
			}
			return parts[1] + "'" + strings.ReplaceAll(resolved, "'", "''") + "'"
		})
		if pathErr != nil {
			return "", pathErr
		}
		unquoted := regexp.MustCompile(`(?i)(\b` + key + `\s*=\s*)([^\s']+)`)
		raw = unquoted.ReplaceAllStringFunc(raw, func(matched string) string {
			parts := unquoted.FindStringSubmatch(matched)
			resolved, err := databaseTLSPath(parts[2])
			if err != nil {
				pathErr = err
				return matched
			}
			return parts[1] + resolved
		})
		if pathErr != nil {
			return "", pathErr
		}
	}
	return raw, nil
}

func validateNativeMSSQLTLSPath(raw string) (string, error) {
	pattern := regexp.MustCompile(`(?i)((?:^|;)\s*certificate\s*=\s*)(?:\{([^}]*)\}|([^;]*))`)
	var pathErr error
	updated := pattern.ReplaceAllStringFunc(raw, func(matched string) string {
		parts := pattern.FindStringSubmatch(matched)
		value := strings.TrimSpace(parts[2])
		braced := value != ""
		if value == "" {
			value = strings.TrimSpace(parts[3])
		}
		if value == "" {
			return matched
		}
		resolved, err := databaseTLSPath(value)
		if err != nil {
			pathErr = err
			return matched
		}
		if braced {
			return parts[1] + "{" + resolved + "}"
		}
		return parts[1] + resolved
	})
	return updated, pathErr
}

func mysqlDatabaseDSN(cfg *config.DatabaseConfig, port string, queryParams ...url.Values) (string, error) {
	mysqlCfg := mysqlDriver.NewConfig()
	mysqlCfg.User = cfg.Username
	mysqlCfg.Passwd = cfg.Password
	mysqlCfg.DBName = cfg.Name
	mysqlCfg.ParseTime = true
	if strings.HasPrefix(cfg.Host, "unix://") {
		mysqlCfg.Net = "unix"
		mysqlCfg.Addr = strings.TrimPrefix(cfg.Host, "unix://")
	} else {
		mysqlCfg.Net = "tcp"
		mysqlCfg.Addr = net.JoinHostPort(cfg.Host, port)
	}
	mode := cfg.SSLMode
	if mode == "" {
		mode = "disable"
		if cfg.SSLCA != "" {
			mode = "verify-full"
		} else if cfg.SSLCert != "" || cfg.SSLKey != "" {
			mode = "require"
		}
	}
	if mode == "disable" {
		mysqlCfg.TLSConfig = "false"
	} else if mode != "require" && mode != "prefer" && mode != "verify-ca" && mode != "verify-full" {
		return "", fmt.Errorf("db.tls.mode %q is not supported by MySQL/MariaDB", mode)
	} else if mode == "prefer" && cfg.SSLCA == "" && cfg.SSLCert == "" && cfg.SSLKey == "" {
		mysqlCfg.TLSConfig = "preferred"
	} else if mode == "require" && cfg.SSLCA == "" && cfg.SSLCert == "" && cfg.SSLKey == "" {
		mysqlCfg.TLSConfig = "skip-verify"
	} else {
		tlsConfig, tlsErr := databaseTLSConfig(cfg, cfg.Host, mode)
		if tlsErr != nil {
			return "", tlsErr
		}
		configHash := sha256.Sum256([]byte(cfg.Host + "\x00" + mode + "\x00" + cfg.SSLCA + "\x00" + cfg.SSLCert + "\x00" + cfg.SSLKey))
		name := "ipgaze-" + hex.EncodeToString(configHash[:8])
		if _, loaded := registeredMySQLTLS.LoadOrStore(name, struct{}{}); !loaded {
			if registerErr := mysqlDriver.RegisterTLSConfig(name, tlsConfig); registerErr != nil {
				registeredMySQLTLS.Delete(name)
				return "", fmt.Errorf("db: register MySQL TLS settings: %w", registerErr)
			}
		}
		mysqlCfg.TLSConfig = name
		mysqlCfg.AllowFallbackToPlaintext = mode == "prefer"
	}
	if len(queryParams) > 0 {
		if mysqlCfg.Params == nil {
			mysqlCfg.Params = make(map[string]string)
		}
		for key, values := range queryParams[0] {
			if len(values) == 0 || strings.EqualFold(key, "tls") || strings.EqualFold(key, "ssl") ||
				strings.EqualFold(key, "sslrootcert") || strings.EqualFold(key, "sslcert") || strings.EqualFold(key, "sslkey") {
				continue
			}
			mysqlCfg.Params[key] = values[len(values)-1]
		}
	}
	return mysqlCfg.FormatDSN(), nil
}

func mysqlURLToDSN(parsed *url.URL) (string, error) {
	username := ""
	password := ""
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	port := parsed.Port()
	if port == "" {
		port = "3306"
	}
	cfg := &config.DatabaseConfig{
		Driver: "mysql", Host: parsed.Hostname(), Port: port,
		Name: strings.TrimPrefix(parsed.Path, "/"), Username: username, Password: password,
		SSLMode: mysqlURLTLSMode(parsed.Query()),
	}
	cfg.SSLCA = parsed.Query().Get("sslrootcert")
	cfg.SSLCert = parsed.Query().Get("sslcert")
	cfg.SSLKey = parsed.Query().Get("sslkey")
	return mysqlDatabaseDSN(cfg, port, parsed.Query())
}

func mysqlURLTLSMode(query url.Values) string {
	if mode := strings.ToLower(query.Get("tls")); mode != "" {
		switch mode {
		case "true", "required":
			return "require"
		case "false", "disabled":
			return "disable"
		case "preferred", "optional":
			return "prefer"
		case "skip-verify":
			return "require"
		default:
			return mode
		}
	}
	if mode := strings.ToLower(query.Get("ssl")); mode != "" {
		switch mode {
		case "true", "required":
			return "require"
		case "false", "disabled":
			return "disable"
		case "preferred", "optional":
			return "prefer"
		default:
			return mode
		}
	}
	return ""
}

func databaseTLSConfig(cfg *config.DatabaseConfig, serverName, mode string) (*tls.Config, error) {
	result := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if mode == "require" || mode == "verify-ca" {
		// AI.md PART 8/PART 10 defines require as encryption without certificate verification.
		//nolint:gosec
		result.InsecureSkipVerify = true
	}
	if cfg.SSLCA != "" {
		caPath, err := databaseTLSPath(cfg.SSLCA)
		if err != nil {
			return nil, err
		}
		caBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("db.tls.ca: cannot read configured certificate file")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(caBytes) {
			return nil, errors.New("db.tls.ca: configured file contains no CA certificates")
		}
		result.RootCAs = roots
	}
	if mode == "verify-ca" {
		result.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("database TLS peer sent no certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: result.RootCAs, Intermediates: intermediates,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		}
	}
	if cfg.SSLCert != "" || cfg.SSLKey != "" {
		if cfg.SSLCert == "" || cfg.SSLKey == "" {
			return nil, errors.New("db.tls.cert and db.tls.key must be configured together")
		}
		certPath, err := databaseTLSPath(cfg.SSLCert)
		if err != nil {
			return nil, err
		}
		keyPath, err := databaseTLSPath(cfg.SSLKey)
		if err != nil {
			return nil, err
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("db.tls.cert/db.tls.key: cannot load configured client certificate")
		}
		result.Certificates = []tls.Certificate{certificate}
	}
	return result, nil
}

func databaseTLSPath(path string) (string, error) {
	root, err := filepath.Abs(paths.GetDirectories().SSL)
	if err != nil {
		return "", fmt.Errorf("resolve db SSL directory: %w", err)
	}
	candidate := path
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve database TLS path")
	}
	if err := ensureWithinDatabaseTLSDirectory(root, candidate); err != nil {
		return "", err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(candidate); resolveErr == nil {
		if err := ensureWithinDatabaseTLSDirectory(root, resolved); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(resolveErr) {
		return "", fmt.Errorf("resolve database TLS file")
	}
	return candidate, nil
}

func ensureWithinDatabaseTLSDirectory(root, path string) error {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return errors.New("database TLS files must stay inside the configured ssl directory")
	}
	return nil
}

func buildDatabaseURL(scheme, host, port, name, username, password, sslMode, ca, cert, key string) (string, error) {
	if strings.HasPrefix(host, "unix://") {
		host = strings.TrimPrefix(host, "unix://")
		if scheme == "postgres" {
			u := &url.URL{Scheme: scheme, Path: filepath.ToSlash(name)}
			q := u.Query()
			q.Set("host", host)
			if port != "" {
				q.Set("port", port)
			}
			u.RawQuery = q.Encode()
			return u.String(), nil
		}
		return "", fmt.Errorf("unix sockets are not supported for %s", scheme)
	}
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
	if scheme == "postgres" {
		u.Path = "/" + name
	}
	if username != "" || password != "" {
		u.User = url.UserPassword(username, password)
	}
	q := u.Query()
	if scheme == "postgres" {
		mode := sslMode
		if mode == "" {
			mode = "disable"
			if ca != "" {
				mode = "verify-full"
			} else if cert != "" || key != "" {
				mode = "require"
			}
		}
		q.Set("sslmode", mode)
		if ca != "" {
			caPath, err := databaseTLSPath(ca)
			if err != nil {
				return "", err
			}
			q.Set("sslrootcert", caPath)
		}
		if cert != "" {
			certPath, err := databaseTLSPath(cert)
			if err != nil {
				return "", err
			}
			q.Set("sslcert", certPath)
		}
		if key != "" {
			keyPath, err := databaseTLSPath(key)
			if err != nil {
				return "", err
			}
			q.Set("sslkey", keyPath)
		}
	} else {
		if (cert == "") != (key == "") {
			return "", errors.New("db.tls.cert and db.tls.key must be configured together")
		}
		if cert != "" {
			if _, err := databaseTLSPath(cert); err != nil {
				return "", err
			}
			if _, err := databaseTLSPath(key); err != nil {
				return "", err
			}
		}
		if scheme == "sqlserver" && name != "" {
			q.Set("database", name)
		}
		mode := sslMode
		if mode == "" {
			mode = "disable"
			if ca != "" {
				mode = "verify-full"
			} else if cert != "" || key != "" {
				mode = "require"
			}
		}
		switch mode {
		case "disable":
			q.Set("encrypt", "disable")
		case "require":
			q.Set("encrypt", "true")
			q.Set("trustservercertificate", "true")
		case "prefer":
			q.Set("encrypt", "optional")
			q.Set("trustservercertificate", "true")
		case "verify-ca", "verify-full":
			q.Set("encrypt", "true")
			q.Set("trustservercertificate", "false")
		default:
			return "", fmt.Errorf("unsupported db.tls.mode %q", mode)
		}
		if ca != "" {
			caPath, err := databaseTLSPath(ca)
			if err != nil {
				return "", err
			}
			q.Set("certificate", caPath)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
