package geo

import (
	"errors"
	"math"
	"net"

	maxminddb "github.com/oschwald/maxminddb-golang"
)

// Reader is the GeoIP lookup surface used by the server: country, city, and
// ASN records for a single address, plus a check for whether any database is
// loaded at all.
type Reader interface {
	Country(net.IP) (Country, error)
	City(net.IP) (City, error)
	ASN(net.IP) (ASN, error)
	IsEmpty() bool
	HasCountryDatabase() bool
}

// Country holds the country-level GeoIP record for an address.
type Country struct {
	Name string
	ISO  string
	IsEU *bool
}

// City holds the city-level GeoIP record for an address, including
// coordinates, postal/metro codes, region, and IANA timezone.
type City struct {
	Name                 string
	CoordinatesAvailable bool
	Latitude             float64
	Longitude            float64
	PostalCode           string
	Timezone             string
	MetroCode            uint
	RegionName           string
	RegionCode           string
}

// ASN holds the autonomous-system GeoIP record for an address.
type ASN struct {
	AutonomousSystemNumber       uint
	AutonomousSystemOrganization string
}

// sapics/ip-location-db MMDB struct definitions.
// Field tags match the actual MMDB field names from sapics/ip-location-db.
// Do NOT use geoip2-golang — it rejects the compatibility database_type
// metadata published by these sapics/ip-location-db assets.

type asnRecord struct {
	ASN uint32 `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type cityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Postcode    string  `maxminddb:"postcode"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Timezone    string  `maxminddb:"timezone"`
}

type geoip struct {
	country *maxminddb.Reader
	cityV4  *maxminddb.Reader
	cityV6  *maxminddb.Reader
	asn     *maxminddb.Reader
}

// Open opens the GeoIP databases at the given paths.
// Empty string paths are skipped (no error). Any opened DB is valid for use.
// Per AI.md PART 19, city is two separate databases (IPv4 and IPv6) —
// City() picks cityV4DB or cityV6DB based on the looked-up IP's family.
func Open(countryDB, cityV4DB, cityV6DB, asnDB string) (Reader, error) {
	g := &geoip{}
	if countryDB != "" {
		r, err := maxminddb.Open(countryDB)
		if err != nil {
			return nil, errors.Join(err, g.Close())
		}
		g.country = r
	}
	if cityV4DB != "" {
		r, err := maxminddb.Open(cityV4DB)
		if err != nil {
			return nil, errors.Join(err, g.Close())
		}
		g.cityV4 = r
	}
	if cityV6DB != "" {
		r, err := maxminddb.Open(cityV6DB)
		if err != nil {
			return nil, errors.Join(err, g.Close())
		}
		g.cityV6 = r
	}
	if asnDB != "" {
		r, err := maxminddb.Open(asnDB)
		if err != nil {
			return nil, errors.Join(err, g.Close())
		}
		g.asn = r
	}
	return g, nil
}

// euMembers is the set of ISO 3166-1 alpha-2 codes for EU member states.
// EU membership is stable; changes are rare and announced well in advance.
// Current members: 27 countries (as of 2024).
// Source: https://european-union.europa.eu/principles-countries-history/country-profiles_en
var euMembers = map[string]bool{
	// Austria
	"AT": true,
	// Belgium
	"BE": true,
	// Bulgaria
	"BG": true,
	// Cyprus
	"CY": true,
	// Czech Republic
	"CZ": true,
	// Germany
	"DE": true,
	// Denmark
	"DK": true,
	// Estonia
	"EE": true,
	// Spain
	"ES": true,
	// Finland
	"FI": true,
	// France
	"FR": true,
	// Greece
	"GR": true,
	// Croatia
	"HR": true,
	// Hungary
	"HU": true,
	// Ireland
	"IE": true,
	// Italy
	"IT": true,
	// Lithuania
	"LT": true,
	// Luxembourg
	"LU": true,
	// Latvia
	"LV": true,
	// Malta
	"MT": true,
	// Netherlands
	"NL": true,
	// Poland
	"PL": true,
	// Portugal
	"PT": true,
	// Romania
	"RO": true,
	// Sweden
	"SE": true,
	// Slovenia
	"SI": true,
	// Slovakia
	"SK": true,
}

// IsEUMember reports whether the given ISO 3166-1 alpha-2 country code is an EU member.
func IsEUMember(iso string) bool {
	return euMembers[iso]
}

func (g *geoip) Country(ip net.IP) (Country, error) {
	country := Country{}
	if g.country == nil {
		return country, nil
	}
	var record countryRecord
	if err := g.country.Lookup(ip, &record); err != nil {
		return country, err
	}
	country.ISO = record.Country.ISOCode
	// Resolve the full country name from a static ISO 3166-1 alpha-2 table;
	// the MMDB source exposes the canonical country.iso_code field.
	if country.ISO != "" {
		country.Name = iso3166Names[country.ISO]
		isEU := IsEUMember(country.ISO)
		country.IsEU = &isEU
	}
	return country, nil
}

func (g *geoip) City(ip net.IP) (City, error) {
	city := City{}
	reader := g.cityV6
	if ip.To4() != nil {
		reader = g.cityV4
	}
	if reader == nil {
		return city, nil
	}
	var record cityRecord
	if err := reader.Lookup(ip, &record); err != nil {
		return city, err
	}
	city.Name = record.City
	city.CoordinatesAvailable = record.City != "" || record.CountryCode != "" || record.State1 != "" || record.State2 != "" || record.Postcode != "" || record.Timezone != "" || record.Latitude != 0 || record.Longitude != 0
	city.RegionName = record.State1
	city.RegionCode = record.State2
	if !math.IsNaN(record.Latitude) {
		city.Latitude = record.Latitude
	}
	if !math.IsNaN(record.Longitude) {
		city.Longitude = record.Longitude
	}
	city.PostalCode = record.Postcode
	city.Timezone = record.Timezone
	return city, nil
}

func (g *geoip) ASN(ip net.IP) (ASN, error) {
	asn := ASN{}
	if g.asn == nil {
		return asn, nil
	}
	var record asnRecord
	if err := g.asn.Lookup(ip, &record); err != nil {
		return asn, err
	}
	if record.ASN > 0 {
		asn.AutonomousSystemNumber = uint(record.ASN)
	}
	asn.AutonomousSystemOrganization = record.Org
	return asn, nil
}

func (g *geoip) IsEmpty() bool {
	return g.country == nil && g.cityV4 == nil && g.cityV6 == nil && g.asn == nil
}

func (g *geoip) HasCountryDatabase() bool {
	return g.country != nil
}

func (g *geoip) Close() error {
	var errs []error
	for _, reader := range []*maxminddb.Reader{g.country, g.cityV4, g.cityV6, g.asn} {
		if reader != nil {
			if err := reader.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
