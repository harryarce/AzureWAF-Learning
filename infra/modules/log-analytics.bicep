// ============================================================
// Module: Log Analytics Workspace
// Deploys workspace + diagnostic settings for WAF logging
// ============================================================

@description('Azure region for deployment')
param location string

@description('Resource name prefix')
param prefix string = 'waf-workshop'

@description('Application Gateway resource ID')
param appgwId string

@description('Front Door profile resource ID')
param frontDoorId string

var workspaceName = '${prefix}-law'

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

// --- Diagnostic Settings: Application Gateway ---
resource appgw 'Microsoft.Network/applicationGateways@2024-01-01' existing = {
  name: last(split(appgwId, '/'))
}

resource appgwDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'appgw-waf-diag'
  scope: appgw
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'ApplicationGatewayAccessLog'
        enabled: true
      }
      {
        category: 'ApplicationGatewayFirewallLog'
        enabled: true
      }
      {
        category: 'ApplicationGatewayPerformanceLog'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

// --- Diagnostic Settings: Front Door ---
resource frontDoor 'Microsoft.Cdn/profiles@2024-02-01' existing = {
  name: last(split(frontDoorId, '/'))
}

resource fdDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'fd-waf-diag'
  scope: frontDoor
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'FrontDoorAccessLog'
        enabled: true
      }
      {
        category: 'FrontDoorWebApplicationFirewallLog'
        enabled: true
      }
      {
        category: 'FrontDoorHealthProbeLog'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

output workspaceId string = logAnalytics.id
output workspaceName string = logAnalytics.name
