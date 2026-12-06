// Package wazuhdash builds the saved objects of the agent-tag dashboard for the Wazuh dashboard (OpenSearch
// Dashboards): the file deploy/wazuh/dashboard/agent-tag.ndjson, which an administrator imports under
// Dashboard management, Saved objects. The objects read the index pattern wazuh-alerts-* that every Wazuh
// dashboard has, and the fields the agent-tag rules put into an alert: the members of the agent-tag
// records under data (data.verdict, data.host, ...), the rule's id, level, groups and MITRE technique ids.
//
// The file is generated so that nobody edits JSON inside JSON by hand; the test of this package keeps the
// committed file equal to what Build returns (WAZUHDASH_UPDATE=1 go test ./internal/wazuhdash rewrites it).
package wazuhdash

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// IndexPattern is the id of the index pattern of the Wazuh alerts, which exists in every Wazuh dashboard.
const IndexPattern = "wazuh-alerts-*"

// stamp is the update time written into every object (fixed, so that the file does not change when it is
// generated again).
const stamp = "2026-12-06T00:00:00.000Z"

// dashboardVersion is the version of OpenSearch Dashboards the objects are written for: the one of Wazuh 4.14.
const dashboardVersion = "2.19.3"

type obj = map[string]any

func js(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimRight(b.String(), "\n")
}

func searchSource(query string) string {
	return js(obj{"query": obj{"query": query, "language": "kuery"}, "filter": []any{}, "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})
}

func indexRef() []obj {
	return []obj{{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IndexPattern}}
}

// agg is one aggregation of a visualization.
func count() obj {
	return obj{"id": "1", "enabled": true, "type": "count", "params": obj{}, "schema": "metric"}
}

func terms(id, field, schema string, size int) obj {
	return obj{"id": id, "enabled": true, "type": "terms", "schema": schema, "params": obj{
		"field": field, "orderBy": "1", "order": "desc", "size": size, "otherBucket": false, "otherBucketLabel": "Other",
		"missingBucket": false, "missingBucketLabel": "Missing",
	}}
}

func vis(id, title, query string, state obj) obj {
	state["title"] = title
	return obj{
		"id": id, "type": "visualization", "updated_at": stamp, "version": "WzEsMV0=",
		"migrationVersion": obj{"visualization": "7.10.0"},
		"attributes": obj{
			"title": title, "description": "", "version": 1, "uiStateJSON": "{}", "visState": js(state),
			"kibanaSavedObjectMeta": obj{"searchSourceJSON": searchSource(query)},
		},
		"references": indexRef(),
	}
}

func metric(id, title, query string) obj {
	return vis(id, title, query, obj{"type": "metric", "aggs": []obj{count()}, "params": obj{
		"addTooltip": true, "addLegend": false, "type": "metric",
		"metric": obj{
			"percentageMode": false, "useRanges": false, "colorSchema": "Green to Red", "metricColorMode": "None",
			"colorsRange": []obj{{"from": 0, "to": 10000}}, "labels": obj{"show": true}, "invertColors": false,
			"style": obj{"bgFill": "#000", "bgColor": false, "labelColor": false, "subText": "", "fontSize": 48},
		},
	}})
}

func pie(id, title, query, field string) obj {
	return vis(id, title, query, obj{"type": "pie", "aggs": []obj{count(), terms("2", field, "segment", 10)}, "params": obj{
		"type": "pie", "addTooltip": true, "addLegend": true, "legendPosition": "right", "isDonut": true,
		"labels": obj{"show": false, "values": true, "last_level": true, "truncate": 100},
	}})
}

func histogram(id, title, query, splitField string) obj {
	return vis(id, title, query, obj{"type": "histogram", "aggs": []obj{count(),
		{"id": "2", "enabled": true, "type": "date_histogram", "schema": "segment", "params": obj{
			"field": "timestamp", "useNormalizedEsInterval": true, "scaleMetricValues": false, "interval": "auto",
			"drop_partials": false, "min_doc_count": 1, "extended_bounds": obj{},
		}},
		terms("3", splitField, "group", 10),
	}, "params": obj{
		"type": "histogram", "grid": obj{"categoryLines": false},
		"categoryAxes": []obj{{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": true, "style": obj{},
			"scale": obj{"type": "linear"}, "labels": obj{"show": true, "filter": true, "truncate": 100}, "title": obj{}}},
		"valueAxes": []obj{{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": true, "style": obj{},
			"scale": obj{"type": "linear", "mode": "normal"}, "labels": obj{"show": true, "rotate": 0, "filter": false, "truncate": 100},
			"title": obj{"text": "Alerts"}}},
		"seriesParams": []obj{{"show": true, "type": "histogram", "mode": "stacked", "data": obj{"label": "Alerts", "id": "1"},
			"valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": true, "lineWidth": 2, "showCircles": true}},
		"addTooltip": true, "addLegend": true, "legendPosition": "right", "times": []any{}, "addTimeMarker": false,
		"labels": obj{"show": false}, "thresholdLine": obj{"show": false, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
	}})
}

// table counts the alerts per combination of the fields, in the order given.
func table(id, title, query string, fields ...string) obj {
	aggs := []obj{count()}
	for i, f := range fields {
		aggs = append(aggs, terms(strconv.Itoa(i+2), f, "bucket", 20))
	}
	return vis(id, title, query, obj{"type": "table", "aggs": aggs, "params": obj{
		"perPage": 10, "showPartialRows": false, "showMetricsAtAllLevels": false,
		"sort": obj{"columnIndex": nil, "direction": nil}, "showTotal": false, "totalFunc": "sum", "percentageCol": "",
	}})
}

func search(id, title, query string, columns ...string) obj {
	return obj{
		"id": id, "type": "search", "updated_at": stamp, "version": "WzEsMV0=",
		"migrationVersion": obj{"search": "7.9.3"},
		"attributes": obj{
			"title": title, "description": "", "hits": 0, "columns": columns, "sort": [][]string{{"timestamp", "desc"}}, "version": 1,
			"kibanaSavedObjectMeta": obj{"searchSourceJSON": searchSource(query)},
		},
		"references": indexRef(),
	}
}

type panel struct {
	id   string // the saved object
	kind string // visualization or search
	x, y int
	w, h int
}

func dashboard(id, title string, panels []panel) obj {
	var gp []obj
	var refs []obj
	for i, p := range panels {
		name := "panel_" + strconv.Itoa(i)
		gp = append(gp, obj{
			"version": dashboardVersion, "gridData": obj{"x": p.x, "y": p.y, "w": p.w, "h": p.h, "i": strconv.Itoa(i + 1)},
			"panelIndex": strconv.Itoa(i + 1), "embeddableConfig": obj{}, "panelRefName": name,
		})
		refs = append(refs, obj{"name": name, "type": p.kind, "id": p.id})
	}
	return obj{
		"id": id, "type": "dashboard", "updated_at": stamp, "version": "WzEsMV0=",
		"migrationVersion": obj{"dashboard": "7.9.3"},
		"attributes": obj{
			"title": title, "description": "Agents without a tag, foreign agents, revoked and forged tags, and gateway proofs that fail, from the alerts of the agent-tag rules.",
			"hits": 0, "version": 1, "timeRestore": true, "timeFrom": "now-7d", "timeTo": "now",
			"refreshInterval":       obj{"pause": true, "value": 0},
			"optionsJSON":           js(obj{"hidePanelTitles": false, "useMargins": true}),
			"panelsJSON":            js(gp),
			"kibanaSavedObjectMeta": obj{"searchSourceJSON": js(obj{"query": obj{"language": "kuery", "query": ""}, "filter": []any{}})},
		},
		"references": refs,
	}
}

// Objects returns the saved objects: the visualizations, the saved search and the dashboard.
func Objects() []obj {
	const (
		all       = "rule.groups:agent_tag"
		untagged  = "rule.groups:agent_tag_untagged"
		foreign   = "rule.groups:agent_tag_foreign"
		forged    = "rule.groups:agent_tag_forged or rule.groups:agent_tag_revoked"
		invalid   = "rule.groups:agent_tag_claim_invalid"
		gateway   = "rule.groups:agent_tag_gateway and rule.level >= 5"
		responses = "rule.groups:agent_tag_response"
	)
	return []obj{
		metric("agent-tag-alerts", "agent-tag alerts", all),
		metric("agent-tag-untagged-count", "Agents without a tag", untagged),
		metric("agent-tag-foreign-count", "Foreign agents", foreign),
		metric("agent-tag-forged-count", "Forged, stolen or revoked tags", forged),
		histogram("agent-tag-over-time", "agent-tag alerts over time, by level", all, "rule.level"),
		pie("agent-tag-verdicts", "Verdicts", all+" and data.verdict:*", "data.verdict"),
		pie("agent-tag-mitre", "MITRE ATT&CK techniques", all+" and rule.mitre.id:*", "rule.mitre.id"),
		table("agent-tag-untagged-agents", "Agents without a tag, by host", untagged, "data.host", "data.catalog_agent"),
		table("agent-tag-claims", "Claims that do not hold, by reason", invalid, "data.reason", "data.host", "data.tag_id"),
		table("agent-tag-foreign-owners", "Foreign agents, by owner", foreign, "data.owner", "data.agent", "data.host"),
		table("agent-tag-gateway", "Gateway requests that fail or lack a proof", gateway, "data.reason", "data.decision", "data.route", "data.remote"),
		table("agent-tag-responses", "Active response results", responses, "data.ar_result", "data.ar_action", "data.host"),
		search("agent-tag-search", "agent-tag alerts", all, "data.host", "rule.level", "rule.description", "data.verdict", "data.reason", "data.agent", "data.owner"),
		dashboard("agent-tag-overview", "agent-tag", []panel{
			{"agent-tag-alerts", "visualization", 0, 0, 12, 8},
			{"agent-tag-untagged-count", "visualization", 12, 0, 12, 8},
			{"agent-tag-foreign-count", "visualization", 24, 0, 12, 8},
			{"agent-tag-forged-count", "visualization", 36, 0, 12, 8},
			{"agent-tag-over-time", "visualization", 0, 8, 28, 14},
			{"agent-tag-verdicts", "visualization", 28, 8, 10, 14},
			{"agent-tag-mitre", "visualization", 38, 8, 10, 14},
			{"agent-tag-untagged-agents", "visualization", 0, 22, 24, 14},
			{"agent-tag-claims", "visualization", 24, 22, 24, 14},
			{"agent-tag-foreign-owners", "visualization", 0, 36, 24, 14},
			{"agent-tag-gateway", "visualization", 24, 36, 24, 14},
			{"agent-tag-responses", "visualization", 0, 50, 48, 10},
			{"agent-tag-search", "search", 0, 60, 48, 18},
		}),
	}
}

// Build returns the NDJSON file: one saved object per line, and the summary line the export of the saved
// objects ends with.
func Build() []byte {
	var b bytes.Buffer
	objs := Objects()
	for _, o := range objs {
		b.WriteString(js(o))
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, `{"exportedCount":%d,"missingRefCount":0,"missingReferences":[]}`+"\n", len(objs))
	return b.Bytes()
}
