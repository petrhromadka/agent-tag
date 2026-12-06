// Package all names every connector type 'agent-tag reconcile --from' and
// '--push' know.
package all

import (
	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
	"github.com/petrhromadka/agent-tag/internal/connector/elastic"
	"github.com/petrhromadka/agent-tag/internal/connector/falcon"
	"github.com/petrhromadka/agent-tag/internal/connector/httpcsv"
	"github.com/petrhromadka/agent-tag/internal/connector/osquery"
	"github.com/petrhromadka/agent-tag/internal/connector/sentinel"
	"github.com/petrhromadka/agent-tag/internal/connector/wazuh"
)

// Registry returns the connector types.
func Registry() connector.Registry {
	return connector.Registry{
		Sources: map[string]connector.SourceFactory{
			"defender":   defender.NewSource,
			elastic.Type: elastic.NewSource,
			"falcon":     falcon.NewSource,
			osquery.Type: osquery.NewSource,
			"wazuh":      wazuh.NewSource,
		},
		Inventories: map[string]connector.InventoryFactory{
			defender.InventoryType: defender.NewInventorySource,
		},
		Targets: map[string]connector.TargetFactory{
			"defender-detections": defender.NewDetectionsTarget,
			elastic.LookupType:    elastic.NewLookupTarget,
			"falcon-lookup":       falcon.NewLookupTarget,
			"https-csv":           httpcsv.NewTarget,
			"sentinel-watchlist":  sentinel.NewWatchlistTarget,
			"wazuh-cdb":           wazuh.NewCDBTarget,
		},
	}
}
