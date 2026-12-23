# Azure WAF Workshop 2026

Modern, hands-on workshop covering Azure Web Application Firewall from fundamentals to advanced operations.

## 🌐 Access the Workshop

**👉 [https://lcarli.github.io/AzureWAF-Learning](https://lcarli.github.io/AzureWAF-Learning)**

## What's Included

- **15 modules** — Zero Trust, WAF Policies, Managed Rules, Bot Protection, Front Door, AGC, Copilot for Security
- **12 hands-on labs** — Step-by-step with Deploy to Azure buttons
- **Bicep templates** — One-click infrastructure deployment
- **[Infrastructure diagram](.github/modernize/assessment/engines/facts/architecture-diagram.md)** — Resources and connections declared by the Bicep templates
- **Attack simulation scripts** — 50+ OWASP Top 10 payloads
- **KQL query library** — 20+ reusable queries
- **WAF Triage Workbooks** — AppGW + Front Door

## Quick Start

```powershell
az login
cd infra/
.\deploy.ps1 -ResourceGroupName "rg-waf-workshop" -Location "eastus2"
```

## License

This project is for educational purposes.
