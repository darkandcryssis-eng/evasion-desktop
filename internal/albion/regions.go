// Package albion знает адреса и протокол входа Albion Online и проверяет,
// какие регионы игры доступны из текущей сети.
package albion

// Region — игровой регион со своим сервером входа.
type Region struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	LoginHost string `json:"loginHost"`
	// KnownIP — адрес сервера входа на момент написания; запасной вариант,
	// когда DNS провайдера не отвечает.
	KnownIP string `json:"knownIP"`
}

const (
	// LoginPort — UDP-порт сервера входа (Photon).
	LoginPort = 5055
	// GamePort — UDP-порт игровых серверов.
	GamePort = 5056
	// FallbackTCPPort — TCP-порт, на который клиент уходит без UDP.
	FallbackTCPPort = 4535
)

// Regions — все регионы; первый служит контрольным при сравнении.
func Regions() []Region {
	return []Region{
		{ID: "americas", Name: "Americas", LoginHost: "loginserver.live.albion.zone", KnownIP: "5.188.125.14"},
		{ID: "asia", Name: "Asia", LoginHost: "loginserver.live02.albion.zone", KnownIP: "5.45.187.107"},
		{ID: "europe", Name: "Europe", LoginHost: "live03-loginserver.ams.albion.zone", KnownIP: "193.169.238.210"},
	}
}
