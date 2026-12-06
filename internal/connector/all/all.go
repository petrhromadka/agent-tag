// Package all names every connector type 'agent-tag reconcile --from' and
// '--push' know, the event targets of 'agent-tag forward' and the signal targets of
// 'agent-tag revoke'.
package all

import (
	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
	"github.com/petrhromadka/agent-tag/internal/connector/elastic"
	"github.com/petrhromadka/agent-tag/internal/connector/falcon"
	"github.com/petrhromadka/agent-tag/internal/connector/httpcsv"
	"github.com/petrhromadka/agent-tag/internal/connector/osquery"
	"github.com/petrhromadka/agent-tag/internal/connector/otlp"
	"github.com/petrhromadka/agent-tag/internal/connector/sentinel"
	"github.com/petrhromadka/agent-tag/internal/connector/splunk"
	"github.com/petrhromadka/agent-tag/internal/connector/ssfpush"
	"github.com/petrhromadka/agent-tag/internal/connector/syslog"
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
		Events: map[string]connector.EventFactory{
			otlp.Type:         otlp.NewTarget,
			sentinel.LogsType: sentinel.NewLogsTarget,
			splunk.Type:       splunk.NewTarget,
			syslog.Type:       syslog.NewTarget,
		},
		Signals: map[string]connector.SignalFactory{
			ssfpush.Type: ssfpush.NewTarget,
		},
	}
}
