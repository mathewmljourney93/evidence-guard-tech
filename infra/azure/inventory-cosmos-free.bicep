@description('Dedicated account name for the synthetic inventory graph.')
param accountName string
param location string = resourceGroup().location
@description('Single approved client IP address. Do not use a public wildcard range.')
param clientIp string

resource graphAccount 'Microsoft.DocumentDB/databaseAccounts@2024-11-15' = {
  name: accountName
  location: location
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    enableFreeTier: true
    capacity: { totalThroughputLimit: 1000 }
    capabilities: [ { name: 'EnableGremlin' } ]
    locations: [ {
      locationName: location
      failoverPriority: 0
    } ]
    consistencyPolicy: { defaultConsistencyLevel: 'Session' }
    publicNetworkAccess: 'Enabled'
    ipRules: [ { ipAddressOrRange: clientIp } ]
    minimalTlsVersion: 'Tls12'
  }
}
resource database 'Microsoft.DocumentDB/databaseAccounts/gremlinDatabases@2024-11-15' = {
  parent: graphAccount
  name: 'evidenceguard'
  properties: { resource: { id: 'evidenceguard' } }
}
resource graph 'Microsoft.DocumentDB/databaseAccounts/gremlinDatabases/graphs@2024-11-15' = {
  parent: database
  name: 'dependencies'
  properties: {
    resource: {
      id: 'dependencies'
      partitionKey: {
        paths: [ '/tenantId' ]
        kind: 'Hash'
        version: 2
      }
    }
    options: { throughput: 400 }
  }
}
output accountId string = graphAccount.id
output graphName string = graph.name
