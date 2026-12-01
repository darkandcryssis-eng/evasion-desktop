package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

type location struct {
	ASN                uint
	ISP, City, Country string
}

func (g location) provider() string {
	if g.ASN == 0 {
		return g.ISP
	}
	if g.ISP == "" {
		return fmt.Sprintf("AS%d", g.ASN)
	}
	return fmt.Sprintf("%s (AS%d)", g.ISP, g.ASN)
}

type geoDB struct {
	asn, city *maxminddb.Reader
}

func verifyGeoIP(asnPath, cityPath string) error {
	geo, err := openGeo(asnPath, cityPath)
	if err != nil {
		return err
	}
	defer geo.close()
	for kind, db := range map[string]*maxminddb.Reader{"asn": geo.asn, "city": geo.city} {
		if !strings.Contains(strings.ToLower(db.Metadata.DatabaseType), kind) {
			return fmt.Errorf("wrong %s GeoIP database type: %s", kind, db.Metadata.DatabaseType)
		}
		if err := db.Verify(); err != nil {
			return fmt.Errorf("invalid %s GeoIP database: %w", kind, err)
		}
	}
	return nil
}

func openGeo(asnPath, cityPath string) (*geoDB, error) {
	asn, err := maxminddb.Open(asnPath)
	if err != nil {
		return nil, err
	}
	city, err := maxminddb.Open(cityPath)
	if err != nil {
		asn.Close()
		return nil, err
	}
	return &geoDB{asn, city}, nil
}

func (g *geoDB) close() {
	g.asn.Close()
	g.city.Close()
}

func (g *geoDB) lookup(ip net.IP) location {
	var asn struct {
		Number uint   `maxminddb:"autonomous_system_number"`
		Org    string `maxminddb:"autonomous_system_organization"`
	}
	var city struct {
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Country struct {
			Code string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return location{}
	}
	_ = g.asn.Lookup(ip, &asn)
	_ = g.city.Lookup(ip, &city)
	name := city.City.Names["ru"]
	if name == "" {
		name = city.City.Names["en"]
	}
	return location{asn.Number, asn.Org, name, city.Country.Code}
}
