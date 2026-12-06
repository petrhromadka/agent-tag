package splunk

import (
	"fmt"
	"sort"
	"strings"
)

// AddonName is the name of the add-on's directory (the Splunk app id).
const AddonName = "TA-agent-tag"

// Sourcetypes lists the sourcetypes the target writes: one per kind of event.
var Sourcetypes = []string{
	"agent-tag:verdict", "agent-tag:finding", "agent-tag:enforcement",
	"agent-tag:action", "agent-tag:approval", "agent-tag:gateway",
}

// AlertSearch is the eventtype search that selects the events that are alerts
// in the sense of the CIM Alerts data model: a verdict that is not verified, a
// finding, an enforcement record, a refused tool call, a refused or rejected
// gateway request.
const AlertSearch = `(sourcetype="agent-tag:finding") OR (sourcetype="agent-tag:enforcement") OR ` +
	`(sourcetype="agent-tag:verdict" verdict!="verified") OR ` +
	`(sourcetype="agent-tag:action" (decision="deny" OR decision="denied*")) OR ` +
	`(sourcetype="agent-tag:gateway" (gw_decision="rejected" OR gw_decision="denied"))`

// File is a file of the add-on.
type File struct {
	Path    string
	Content string
}

// Addon returns the files of a minimal Splunk add-on for the sourcetypes the
// "splunk-hec" target writes: JSON field extraction at search time, field
// aliases and calculated fields for the Common Information Model's Alerts data
// model (app, dest, id, severity, severity_id, signature, signature_id, src,
// type, user, description), an eventtype that selects the events that are
// alerts and the tag alert on it. version is agent-tag's version.
//
// The field names follow the Alerts data model of the Splunk Common
// Information Model (https://docs.splunk.com/Documentation/CIM/latest/User/Alerts,
// read 2026-12-06): the constraint is the tag alert, severity is one of
// critical, high, medium, low, informational, unknown, and type is one of
// alarm, alert, event, task, warning, unknown. Paths use forward slashes.
func Addon(version string) []File {
	if version == "" {
		version = "0.0.0"
	}
	var props strings.Builder
	props.WriteString("# agent-tag events sent by 'agent-tag forward' to a Splunk HTTP Event Collector\n")
	props.WriteString("# (target type splunk-hec). The event is the JSON record; the time, host and\n")
	props.WriteString("# sourcetype come from the HEC envelope. docs/connectors/splunk.md.\n")
	for _, st := range Sourcetypes {
		fmt.Fprintf(&props, `
[%s]
description = agent-tag %s events (JSON)
category = Security
SHOULD_LINEMERGE = false
KV_MODE = json
TRUNCATE = 0
# CIM: Alerts
EVAL-app = "agent-tag"
EVAL-type = "alert"
EVAL-vendor_product = "agent-tag"
FIELDALIAS-agent_tag_dest = device AS dest
FIELDALIAS-agent_tag_id = event_id AS id
FIELDALIAS-agent_tag_signature = event_title AS signature
FIELDALIAS-agent_tag_description = message AS description
FIELDALIAS-agent_tag_user = owner AS user
EVAL-severity = lower(coalesce(severity, "unknown"))
EVAL-signature_id = kind . ":" . coalesce(finding, verdict, enforce_action, tool_class, approval, gw_decision, "event")
EVAL-src = coalesce(agent, process_name, tag_id)
EVAL-dest_type = "endpoint"
`, st, strings.TrimPrefix(st, "agent-tag:"))
	}
	var evt strings.Builder
	evt.WriteString("# The events of agent-tag that are alerts in the CIM sense.\n")
	fmt.Fprintf(&evt, "\n[agent_tag_alert]\nsearch = %s\ndescription = agent-tag verdict, finding, enforcement, refused tool call or refused gateway request\n", AlertSearch)
	tags := "[eventtype=agent_tag_alert]\nalert = enabled\n"
	app := fmt.Sprintf(`[install]
state = enabled
build = 1

[launcher]
author = agent-tag
description = Field extraction and CIM Alerts mapping for the events 'agent-tag forward' sends to a Splunk HTTP Event Collector.
version = %s

[ui]
is_visible = false
label = agent-tag add-on

[package]
id = %s
`, version, AddonName)
	meta := "[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n"
	readme := fmt.Sprintf(`%s - agent-tag add-on for Splunk

Written by 'agent-tag rules --format splunk'. It is the search-time knowledge for the sourcetypes
the "splunk-hec" target of 'agent-tag forward' writes:

%s

Install: copy this directory to $SPLUNK_HOME/etc/apps/ on the search head (and the indexers, for
props.conf) and restart, or package it as a .tgz and use Apps > Install app from file.

What it does: reads the JSON of each event (KV_MODE = json), aliases the fields to the CIM Alerts
data model (app, dest, id, severity, severity_id, signature, signature_id, src, type, user,
description) and tags the events that are alerts with the tag alert (eventtype agent_tag_alert),
so they show up in the Alerts data model and in Splunk Enterprise Security's correlation searches.

It does not create an index or an HEC token: create them in Splunk and name them in the target
(index, token). docs/connectors/splunk.md has the whole setup.
`, AddonName, "  "+strings.Join(Sourcetypes, "\n  "))
	files := []File{
		{AddonName + "/README.txt", readme},
		{AddonName + "/default/app.conf", app},
		{AddonName + "/default/props.conf", props.String()},
		{AddonName + "/default/eventtypes.conf", evt.String()},
		{AddonName + "/default/tags.conf", tags},
		{AddonName + "/metadata/default.meta", meta},
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files
}
