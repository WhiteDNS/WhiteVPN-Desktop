package filternetdiag

import (
	"fmt"
	"strings"

	"github.com/v7lthronyx1/filternet/pkg/filternet"
	"github.com/v7lthronyx1/filternet/regions"
)

type RegionInfo struct {
	ID      string `json:"id"`
	LabelEN string `json:"labelEn"`
	LabelFA string `json:"labelFa"`
}

var orderedRegions = []RegionInfo{
	{ID: "ir", LabelEN: "Iran (IR)", LabelFA: "ایران (IR)"},
	{ID: "global", LabelEN: "Global", LabelFA: "جهانی"},
	{ID: "ru", LabelEN: "Russia (RU)", LabelFA: "روسیه (RU)"},
	{ID: "cn", LabelEN: "China (CN)", LabelFA: "چین (CN)"},
	{ID: "tr", LabelEN: "Turkey (TR)", LabelFA: "ترکیه (TR)"},
	{ID: "af", LabelEN: "Afghanistan (AF)", LabelFA: "افغانستان (AF)"},
	{ID: "id", LabelEN: "Indonesia (ID)", LabelFA: "اندونزی (ID)"},
	{ID: "br", LabelEN: "Brazil (BR)", LabelFA: "برزیل (BR)"},
}

func AvailableRegions() []RegionInfo {
	out := make([]RegionInfo, len(orderedRegions))
	copy(out, orderedRegions)
	return out
}

func NormalizeRegionID(id string) string {
	trimmed := strings.ToLower(strings.TrimSpace(id))
	for _, r := range orderedRegions {
		if r.ID == trimmed {
			return r.ID
		}
	}
	return "ir"
}

func LoadRegionJSON(id string) ([]byte, string, error) {
	norm := NormalizeRegionID(id)
	data, err := regions.FS.ReadFile(norm + ".json")
	if err == nil {
		if _, parseErr := filternet.ParseRegionConfig(data); parseErr == nil {
			return data, norm, nil
		}
	}
	if norm != "global" {
		if gData, gErr := regions.FS.ReadFile("global.json"); gErr == nil {
			if _, parseErr := filternet.ParseRegionConfig(gData); parseErr == nil {
				return gData, "global", nil
			}
		}
	}
	return nil, norm, fmt.Errorf("embedded region config %q is unavailable", norm)
}
