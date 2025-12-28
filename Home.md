# MLVScan.Core Wiki

Welcome to the **MLVScan.Core** wiki! This is the comprehensive documentation for the cross-platform scanning engine that powers the MLVScan ecosystem.

## 📚 Table of Contents

- [Home](Home)
- [Getting Started](Getting-Started)
- [Detection Rules](Detection-Rules)
- [API Reference](API-Reference)
- [Contributing](Contributing)

## 🔍 What is MLVScan.Core?

MLVScan.Core is a **platform-agnostic NuGet package** that provides deep IL (Intermediate Language) analysis and malware detection capabilities for Unity mod assemblies. It's the shared scanning engine used across:

- **[MLVScan](https://github.com/ifBars/MLVScan)** - MelonLoader plugin
- **[MLVScanWeb](https://github.com/ifBars/MLVScanWeb)** - Blazor WebAssembly web application

## ✨ Key Features

- **Platform Agnostic**: Works with any .NET platform
- **17+ Detection Rules**: Identifies various malicious patterns
- **Multi-Signal Detection**: Reduces false positives through contextual analysis
- **Stream-Based Scanning**: Scan from files or memory streams
- **Extensible Rule System**: Easy to add custom detection rules
- **Zero Dependencies on Game Frameworks**: Pure IL analysis with Mono.Cecil

## 🚀 Quick Usage

```csharp
var rules = RuleFactory.CreateDefaultRules();
var scanner = new AssemblyScanner(rules);
var findings = scanner.Scan("path/to/mod.dll");
```

## 🏗️ Architecture

```mermaid
classDiagram
    class AssemblyScanner {
        +Scan(file)
        +Scan(stream)
    }
    class IScanRule {
        <<interface>>
        +IsSuspicious(Method)
        +Severity
        +Description
    }
    class SignalTracker {
        +AddSignal()
        +GetRiskScore()
    }
    class MonoCecil {
        <<External Lib>>
    }

    AssemblyScanner --> IScanRule : Uses 17+ Rules
    AssemblyScanner --> SignalTracker : Tracks Context
    AssemblyScanner ..> MonoCecil : Reads IL
    
    class Shell32Rule
    class ProcessStartRule
    class Base64Rule

    IScanRule <|-- Shell32Rule
    IScanRule <|-- ProcessStartRule
    IScanRule <|-- Base64Rule
```

## 📦 What's Included

### Detection Rules (17+)

| Rule | Severity | Description |
|------|----------|-------------|
| Shell32Rule | Critical | Windows shell execution |
| LoadFromStreamRule | Critical | Dynamic assembly loading |
| DataExfiltrationRule | Critical | Network data exfiltration |
| PersistenceRule | Critical | Auto-run mechanisms |
| COMReflectionAttackRule | Critical | COM-based attacks |
| ...and more | | See [Detection Rules](Detection-Rules) |

## 🔗 NuGet Package

- **Package Name**: `MLVScan.Core`
- **Repository**: [github.com/ifBars/MLVScan.Core](https://github.com/ifBars/MLVScan.Core)
- **NuGet**: [nuget.org/packages/MLVScan.Core](https://www.nuget.org/packages/MLVScan.Core)

## 📄 License

GPL-3.0-or-later
