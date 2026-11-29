package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 20 * time.Second}

func getJSON(url string, v any) (int, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "F_ckCensor")
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, json.NewDecoder(resp.Body).Decode(v)
}

type trackMeta struct {
	Title, Artist, Cover string
	AlbumID              string
}

// fetchTrack берёт название, исполнителей и обложку из публичного API Яндекс Музыки.
func fetchTrack(id string) (trackMeta, error) {
	var resp struct {
		Result []struct {
			Title    string  `json:"title"`
			Version  *string `json:"version"`
			CoverURI string  `json:"coverUri"`
			Artists  []struct {
				Name string `json:"name"`
			} `json:"artists"`
			Albums []struct {
				ID json.Number `json:"id"`
			} `json:"albums"`
		} `json:"result"`
	}
	if _, err := getJSON("https://api.music.yandex.net/tracks/"+id, &resp); err != nil {
		return trackMeta{}, err
	}
	if len(resp.Result) == 0 {
		return trackMeta{}, fmt.Errorf("трек %s не найден", id)
	}
	t := resp.Result[0]
	m := trackMeta{Title: t.Title}
	if t.Version != nil && *t.Version != "" {
		m.Title += " (" + *t.Version + ")"
	}
	names := make([]string, len(t.Artists))
	for i, a := range t.Artists {
		names[i] = a.Name
	}
	m.Artist = strings.Join(names, ", ")
	m.Cover = coverURL(t.CoverURI)
	if len(t.Albums) > 0 {
		m.AlbumID = t.Albums[0].ID.String()
	}
	return m, nil
}

// fetchAlbum — название, исполнители и обложка альбома из публичного API Яндекс Музыки.
func fetchAlbum(id string) (trackMeta, error) {
	var resp struct {
		Result struct {
			Title    string `json:"title"`
			CoverURI string `json:"coverUri"`
			Artists  []struct {
				Name string `json:"name"`
			} `json:"artists"`
		} `json:"result"`
	}
	if _, err := getJSON("https://api.music.yandex.net/albums/"+id, &resp); err != nil {
		return trackMeta{}, err
	}
	names := make([]string, len(resp.Result.Artists))
	for i, a := range resp.Result.Artists {
		names[i] = a.Name
	}
	return trackMeta{Title: resp.Result.Title, Artist: strings.Join(names, ", "), Cover: coverURL(resp.Result.CoverURI)}, nil
}

// coverURL превращает coverUri Яндекс Музыки («host/path/%%») в ссылку на картинку 200×200.
func coverURL(uri string) string {
	if uri == "" {
		return ""
	}
	if !strings.Contains(uri, "://") {
		uri = "https://" + uri
	}
	return strings.Replace(uri, "%%", "200x200", 1)
}
