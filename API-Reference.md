# API Reference

Refence for the `MLVScan.Core` NuGet package.

## Core Classes

### `AssemblyScanner`

The main entry point for scanning operations.

```csharp
public class AssemblyScanner
{
    // Constructor
    public AssemblyScanner(IEnumerable<IScanRule> rules, ScanConfig config = null);

    // Methods
    public IEnumerable<ScanFinding> Scan(string filePath);
    public IEnumerable<ScanFinding> Scan(Stream assemblyStream, string fileName);
}
```

### `RuleFactory`

Helper for creating rule sets.

```csharp
public static class RuleFactory
{
    public static List<IScanRule> CreateDefaultRules();
}
```

### `ScanFinding`

Represents a single detection.

```csharp
public class ScanFinding
{
    public string Description { get; set; }
    public Severity Severity { get; set; } // Low, Medium, High, Critical
    public string Location { get; set; }   // e.g., "MyClass::MyMethod"
    public string CodeSnippet { get; set; } // The actual IL instructions
}
```

## Interfaces

### `IScanRule`

Implement this to create custom detection logic.

```csharp
public interface IScanRule
{
    string Description { get; }
    Severity Severity { get; }
    
    // Return true if the method contains the pattern
    bool IsSuspicious(MethodDefinition method); 
}
```

See [Contributing](Contributing) for a guide on implementing this interface.
