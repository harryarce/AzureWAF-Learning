# Architecture Diagram

These diagrams describe the resources and relationships declared by `infra/main.bicep` and its modules. They represent the template configuration, not a verified deployment.

## Application Architecture

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart TD
    User1["Client"]
    subgraph Edge1["Global edge"]
        FrontDoor1["Azure Front Door Premium"]
        FrontDoorWaf1["Front Door WAF policy - Detection"]
    end
    subgraph Regional1["Regional resources"]
        PublicIp1["Application Gateway public IP"]
        subgraph Vnet1["Virtual network 10.0.0.0/16"]
            Gateway1["Application Gateway WAF v2"]
            BackendSubnet1["Backend subnet"]
            AgcSubnet1["AGC subnet"]
        end
        GatewayWaf1["Application Gateway WAF policy - Detection"]
        App1["Web App 1"]
        App2["Web App 2"]
        Plan1["Linux App Service plan"]
        Agc1["Application Gateway for Containers"]
        AgcWaf1["AGC WAF policy - Prevention"]
        Workspace1[("Log Analytics workspace")]
        Sentinel1["Microsoft Sentinel - optional"]
    end

    User1 -->|"HTTP or HTTPS"| FrontDoor1
    User1 -->|"HTTP port 80"| PublicIp1
    PublicIp1 --> Gateway1
    FrontDoorWaf1 -.->|"associated"| FrontDoor1
    GatewayWaf1 -.->|"associated"| Gateway1
    FrontDoor1 -->|"HTTPS origins"| App1
    FrontDoor1 -->|"HTTPS origins"| App2
    Gateway1 -->|"HTTPS backends"| App1
    Gateway1 -->|"HTTPS backends"| App2
    Plan1 -.->|"hosts"| App1
    Plan1 -.->|"hosts"| App2
    App1 -.->|"VNet integration"| BackendSubnet1
    App2 -.->|"VNet integration"| BackendSubnet1
    Agc1 -.->|"subnet association"| AgcSubnet1
    Gateway1 -.->|"diagnostics"| Workspace1
    FrontDoor1 -.->|"diagnostics"| Workspace1
    Sentinel1 -.->|"onboards workspace"| Workspace1
```

### Technology Stack Summary

| Layer | Technology | Version or SKU | Purpose |
|---|---|---|---|
| Edge | Azure Front Door | Premium | Global endpoint, WAF and HTTPS origin routing |
| Regional ingress | Application Gateway | WAF v2 | HTTP listener and HTTPS routing to both web apps |
| Container ingress | Application Gateway for Containers | Traffic controller | Frontend and subnet association |
| Compute | Azure App Service | Linux B1, Node.js 20 LTS | Two web apps sharing an App Service plan |
| Network | Azure Virtual Network | `10.0.0.0/16` | Dedicated Application Gateway, backend and AGC subnets |
| Monitoring | Log Analytics | 30-day retention | Application Gateway and Front Door diagnostics |
| Security operations | Microsoft Sentinel | Optional | Onboards the Log Analytics workspace |

### Data Storage & External Services

Log Analytics receives the configured access, firewall, and other diagnostic logs and metrics from Application Gateway and Front Door. The templates do not declare an application database, cache, or message broker.

### Key Architectural Decisions

- Front Door and Application Gateway are **independent** entry points to the same web apps; Front Door does not route through Application Gateway.
- Web app VNet integration uses the backend subnet. It is not a private inbound endpoint; the configured ingress backends use the apps' default hostnames.
- AGC has a frontend and subnet association, but its separately deployed WAF policy is not associated in these templates. No container backend, AKS cluster, or routing configuration is declared.

## Component Relationships

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    subgraph cEdge["Front Door"]
        cEndpoint["Endpoint"]
        cRoute["Default route"]
        cOriginGroup["Origin group"]
        cOrigin1["Web App 1 origin"]
        cOrigin2["Web App 2 origin"]
        cSecurity["Security policy"]
        cFrontDoorWaf["Front Door WAF policy"]
    end
    subgraph cGateway["Application Gateway"]
        cPublicIp["Public IP"]
        cListener["HTTP listener"]
        cRule["Basic routing rule"]
        cPool["Backend pool"]
        cGatewayWaf["Application Gateway WAF policy"]
    end
    subgraph cApps["App Service"]
        cPlan["Linux App Service plan"]
        cApp1["Web App 1"]
        cApp2["Web App 2"]
        cBackendSubnet["Backend subnet"]
    end
    subgraph cContainers["Application Gateway for Containers"]
        cAgc["Traffic controller"]
        cFrontend["Frontend"]
        cAssociation["Subnet association"]
        cAgcSubnet["AGC subnet"]
        cAgcWaf["AGC WAF policy"]
    end
    subgraph cMonitoring["Monitoring"]
        cGatewayDiag["Application Gateway diagnostics"]
        cFrontDoorDiag["Front Door diagnostics"]
        cWorkspace[("Log Analytics workspace")]
        cSentinel["Sentinel onboarding - optional"]
    end

    cEndpoint --> cRoute --> cOriginGroup
    cOriginGroup --> cOrigin1 --> cApp1
    cOriginGroup --> cOrigin2 --> cApp2
    cFrontDoorWaf --> cSecurity
    cSecurity -.->|"protects"| cEndpoint
    cPublicIp --> cListener --> cRule --> cPool
    cGatewayWaf -.->|"protects gateway"| cListener
    cPool -->|"HTTPS"| cApp1
    cPool -->|"HTTPS"| cApp2
    cPlan -.->|"hosts"| cApp1
    cPlan -.->|"hosts"| cApp2
    cApp1 -.->|"VNet integration"| cBackendSubnet
    cApp2 -.->|"VNet integration"| cBackendSubnet
    cAgc --> cFrontend
    cAgc --> cAssociation --> cAgcSubnet
    cGatewayDiag --> cWorkspace
    cFrontDoorDiag --> cWorkspace
    cSentinel -.->|"onboards"| cWorkspace
```

### Component Inventory

| Component | Layer | Type | Responsibility |
|---|---|---|---|
| Endpoint, route, origin group and origins | Edge | Front Door profile children | Redirect HTTP to HTTPS and forward to both app hostnames |
| Front Door WAF and security policies | Edge | WAF policy and profile child | Apply a Detection-mode policy to the endpoint |
| Public IP, listener, routing rule and pool | Regional ingress | Application Gateway configuration | Accept HTTP on port 80 and forward HTTPS to the apps |
| Application Gateway WAF policy | Regional ingress | WAF policy | Apply Detection-mode protection to the gateway |
| App Service plan and web apps | Compute | Server farm and sites | Run two Linux Node.js web apps |
| Virtual network and subnets | Network | VNet with three subnets | Provide gateway, backend integration and AGC subnets |
| Traffic controller, frontend and association | Container ingress | AGC resources | Create an AGC frontend and associate the AGC subnet |
| AGC WAF policy | Container ingress | WAF policy | Define a Prevention-mode policy; no association is declared |
| Diagnostic settings and workspace | Monitoring | Diagnostic settings and Log Analytics | Collect configured gateway and Front Door telemetry |
| Sentinel onboarding | Security operations | Workspace onboarding state | Enable Sentinel when `deploySentinel` is true; default is false |

The diagram is based on `infra/main.bicep` and the modules in `infra/modules/`. The diagnostics shown reflect the current working-tree version of `log-analytics.bicep`.
