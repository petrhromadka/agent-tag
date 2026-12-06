package sentinel

import (
	"bytes"
	"encoding/json"

	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// MonitoringMetricsPublisher is the id of the built-in role that lets an
// identity send data through a data collection rule (Azure built-in roles for
// Monitor).
const MonitoringMetricsPublisher = "3913510d-42f4-4e42-8a64-420c390055eb"

// templateColumn is a column of the table and the stream.
type templateColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// tableType and streamType say a siemfmt column type the way the table's
// schema (dateTime) and the stream declaration (datetime) spell it.
func tableType(t string) string {
	if t == "datetime" {
		return "dateTime"
	}
	return t
}

// Columns returns the columns of AgentTag_CL and of its stream in the order
// the template declares them: TimeGenerated first, then the members of the
// flat record of an event.
func Columns() []siemfmt.Column {
	cols := []siemfmt.Column{{Name: "TimeGenerated", Type: "datetime"}}
	for _, c := range siemfmt.Columns {
		if c.Name == "time" {
			continue
		}
		cols = append(cols, c)
	}
	return cols
}

// DCRTemplate returns an Azure Resource Manager template (JSON) that creates
// the custom table AgentTag_CL in an existing Log Analytics workspace, a data
// collection endpoint, and the data collection rule with the stream
// Custom-AgentTag_CL that passes the records into the table unchanged; with
// the parameter principalId it also gives that identity (the app registration's
// service principal, as the object id) the role Monitoring Metrics Publisher
// on the rule. Its outputs are what the "sentinel-logs" target needs:
// endpoint and dcr_id.
func DCRTemplate() ([]byte, error) {
	var tableCols, streamCols []templateColumn
	for _, c := range Columns() {
		tableCols = append(tableCols, templateColumn{c.Name, tableType(c.Type)})
		streamCols = append(streamCols, templateColumn{c.Name, c.Type})
	}
	type obj = map[string]any
	param := func(typ, desc string, def any) obj {
		p := obj{"type": typ, "metadata": obj{"description": desc}}
		if def != nil {
			p["defaultValue"] = def
		}
		return p
	}
	t := obj{
		"$schema":        "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
		"contentVersion": "1.0.0.0",
		"metadata": obj{
			"description": "agent-tag: the table AgentTag_CL, a data collection endpoint and a data collection rule for 'agent-tag forward' (target type sentinel-logs). Written by 'agent-tag sentinel dcr'.",
		},
		"parameters": obj{
			"workspaceName": param("string", "Name of the existing Log Analytics workspace (the Sentinel workspace). It must be in the resource group the template is deployed to.", nil),
			"location":      param("string", "Region of the rule and the endpoint: the workspace's region.", "[resourceGroup().location]"),
			"dcrName":       param("string", "Name of the data collection rule.", "agent-tag-dcr"),
			"dceName":       param("string", "Name of the data collection endpoint.", "agent-tag-dce"),
			"principalId":   param("string", "Object id of the service principal of the app registration that sends events; empty to assign the role yourself.", ""),
		},
		"variables": obj{
			"tableName":  TableName,
			"streamName": StreamName,
		},
		"resources": []any{
			obj{
				"type":       "Microsoft.OperationalInsights/workspaces/tables",
				"apiVersion": "2022-10-01",
				"name":       "[format('{0}/{1}', parameters('workspaceName'), variables('tableName'))]",
				"properties": obj{
					"schema": obj{"name": "[variables('tableName')]", "columns": tableCols},
				},
			},
			obj{
				"type":       "Microsoft.Insights/dataCollectionEndpoints",
				"apiVersion": "2023-03-11",
				"name":       "[parameters('dceName')]",
				"location":   "[parameters('location')]",
				"properties": obj{"networkAcls": obj{"publicNetworkAccess": "Enabled"}},
			},
			obj{
				"type":       "Microsoft.Insights/dataCollectionRules",
				"apiVersion": "2023-03-11",
				"name":       "[parameters('dcrName')]",
				"location":   "[parameters('location')]",
				"dependsOn": []any{
					"[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), variables('tableName'))]",
					"[resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName'))]",
				},
				"properties": obj{
					"dataCollectionEndpointId": "[resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName'))]",
					"streamDeclarations": obj{
						StreamName: obj{"columns": streamCols},
					},
					"destinations": obj{
						"logAnalytics": []any{obj{
							"workspaceResourceId": "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
							"name":                "agentTagWorkspace",
						}},
					},
					"dataFlows": []any{obj{
						"streams":      []any{"[variables('streamName')]"},
						"destinations": []any{"agentTagWorkspace"},
						"transformKql": "source",
						"outputStream": "[format('Custom-{0}', variables('tableName'))]",
					}},
				},
			},
			obj{
				"condition":  "[not(empty(parameters('principalId')))]",
				"type":       "Microsoft.Authorization/roleAssignments",
				"apiVersion": "2022-04-01",
				"scope":      "[format('Microsoft.Insights/dataCollectionRules/{0}', parameters('dcrName'))]",
				"name":       "[guid(resourceId('Microsoft.Insights/dataCollectionRules', parameters('dcrName')), parameters('principalId'), '" + MonitoringMetricsPublisher + "')]",
				"dependsOn":  []any{"[resourceId('Microsoft.Insights/dataCollectionRules', parameters('dcrName'))]"},
				"properties": obj{
					"roleDefinitionId": "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '" + MonitoringMetricsPublisher + "')]",
					"principalId":      "[parameters('principalId')]",
					"principalType":    "ServicePrincipal",
				},
			},
		},
		"outputs": obj{
			"endpoint": obj{"type": "string", "value": "[reference(resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName')), '2023-03-11').logsIngestion.endpoint]"},
			"dcr_id":   obj{"type": "string", "value": "[reference(resourceId('Microsoft.Insights/dataCollectionRules', parameters('dcrName')), '2023-03-11').immutableId]"},
			"stream":   obj{"type": "string", "value": "[variables('streamName')]"},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(t); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
