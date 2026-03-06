# Vulnerability Catalog - Vulnerable .NET/C# Application

**⚠️ WARNING: This application is intentionally vulnerable. Do NOT use in production!**

## Overview

This application contains **200+ vulnerabilities** across NuGet dependencies and source code for testing security remediation tools and processes.

---

## Code Vulnerabilities (SAST)

### Summary: 20 Code-Level Vulnerabilities

| # | Vulnerability | CWE | Location | Severity |
|---|---------------|-----|----------|----------|
| 1 | SQL Injection | CWE-89 | Program.cs:120 | Critical |
| 2 | Command Injection | CWE-78 | Program.cs:131-137 | Critical |
| 3 | Path Traversal | CWE-22 | Program.cs:151 | High |
| 4 | Cross-Site Scripting (XSS) | CWE-79 | Program.cs:167 | High |
| 5 | SSRF | CWE-918 | Program.cs:181 | High |
| 6 | Insecure Deserialization (BinaryFormatter) | CWE-502 | Program.cs:204 | Critical |
| 7 | XXE Injection | CWE-611 | Program.cs:224 | High |
| 8 | Mass Assignment | CWE-915 | Program.cs:248 | High |
| 9 | IDOR | CWE-639 | Program.cs:262 | High |
| 10 | Missing Authentication | CWE-306 | Program.cs:273 | Critical |
| 11 | Sensitive Data Exposure | CWE-200 | Program.cs:281-288 | Critical |
| 12 | Open Redirect | CWE-601 | Program.cs:298 | Medium |
| 13 | Weak Cryptography (MD5) | CWE-327 | Program.cs:310-313 | Medium |
| 14 | Insecure Randomness | CWE-330 | Program.cs:323-324 | Medium |
| 15 | Hardcoded Credentials | CWE-798 | Program.cs:27-32 | Critical |
| 16 | Information Exposure via Error Messages | CWE-209 | Program.cs:354-358 | Medium |
| 17 | Missing Rate Limiting | CWE-770 | Program.cs:371 | Medium |
| 18 | Sensitive Data in GET Parameters | CWE-598 | Program.cs:389 | Medium |
| 19 | Debug Mode in Production | CWE-11 | Program.cs:73 | Medium |
| 20 | Exposed Secrets in .env | Multiple CWEs | .env:1-95 | Critical |

---

## Detailed Vulnerability Descriptions

### 1. SQL Injection (CWE-89) - CRITICAL
**Location**: `Program.cs:120`
```csharp
string query = $"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'";
```
**Attack**: `username: admin' OR '1'='1'--`
**Remediation**: Use parameterized queries with SqlCommand.Parameters

### 2. Command Injection (CWE-78) - CRITICAL
**Location**: `Program.cs:131-137`
```csharp
process.StartInfo.FileName = "/bin/bash";
process.StartInfo.Arguments = $"-c \"{cmd}\"";
```
**Attack**: `cmd=whoami; rm -rf /`
**Remediation**: Avoid Process.Start with user input; validate commands

### 6. Insecure Deserialization - BinaryFormatter (CWE-502) - CRITICAL
**Location**: `Program.cs:204`
```csharp
var formatter = new BinaryFormatter();
object obj = formatter.Deserialize(stream);
```
**Attack**: Craft malicious serialized payload for RCE
**Remediation**: Never use BinaryFormatter with untrusted data; use JSON.NET

### 7. XXE Injection (CWE-611) - HIGH
**Location**: `Program.cs:224`
```csharp
doc.XmlResolver = new XmlUrlResolver(); // Enables XXE
doc.LoadXml(body);
```
**Attack**: Embed DTD to read files or SSRF
**Remediation**: Set `doc.XmlResolver = null;`

### 15. Hardcoded Secrets (CWE-798) - CRITICAL
**Location**: `Program.cs:27-32`
```csharp
public const string JwtSecret = "super_secret_jwt_key_12345";
public const string AdminPassword = "admin123";
```
**Remediation**: Use Azure Key Vault, environment variables, User Secrets

---

## Dependency Vulnerabilities (SCA)

### Expected: 200+ Vulnerabilities

#### Critical NuGet Packages with Known Vulnerabilities

1. **Microsoft.AspNetCore.App 2.2.0** (2019)
   - CVE-2019-0564 (Denial of Service)
   - CVE-2019-0980 (CORS bypass)
   - CVE-2019-0982 (Information disclosure)
   - Multiple security advisories
   - Expected: 30-50 vulnerabilities

2. **Newtonsoft.Json 12.0.2** (2019)
   - CVE-2020-5234 (Insecure deserialization)
   - CVE-2021-42309 (DoS via large depth)
   - CVE-2021-42855 (Stack overflow)

3. **System.Data.SqlClient 4.6.1** (2019)
   - CVE-2020-0618 (Remote code execution)
   - CVE-2020-0603 (Remote code execution)

4. **Microsoft.EntityFrameworkCore 2.2.4** (2019)
   - SQL injection vulnerabilities
   - Multiple security issues

5. **IdentityServer4 2.5.0** (2019)
   - Multiple authentication bypass vulnerabilities
   - Session fixation issues

6. **NLog 4.6.5** (2019)
   - CVE-2021-43798 (Path traversal)
   - Log injection vulnerabilities

7. **System.IdentityModel.Tokens.Jwt 5.4.0** (2019)
   - Algorithm confusion vulnerabilities
   - Weak validation

8. **AWSSDK.S3 3.3.104.39** (2019)
   - Multiple transitive vulnerabilities
   - Outdated AWS SDK components

9. **MongoDB.Driver 2.8.1** (2019)
   - Query injection vulnerabilities
   - Authentication bypass

10. **Elasticsearch.Net 6.8.1** (2019)
    - Multiple security issues
    - Vulnerable transitive dependencies

#### Transitive Dependency Vulnerabilities

- **Microsoft.AspNetCore.* components**: 40+ vulnerabilities
- **System.* packages**: 50+ vulnerabilities
- **Microsoft.Extensions.* packages**: 30+ vulnerabilities
- **AWS SDK transitive deps**: 20+ vulnerabilities
- **Development dependencies**: 20+ vulnerabilities

### Remediation Scenarios

#### Scenario 1: Simple Direct Upgrades (30-40 vulnerabilities)
```bash
# Update individual packages
dotnet add package Newtonsoft.Json --version 13.0.3
dotnet add package NLog --version 5.0.0
```

#### Scenario 2: Framework Major Version Upgrade (100+ vulnerabilities)
```bash
# ASP.NET Core 2.2 → 8.0 (Breaking changes)
# Update .csproj TargetFramework
<TargetFramework>net8.0</TargetFramework>
# Update packages
dotnet add package Microsoft.AspNetCore.App
# Requires code refactoring for API changes
```

#### Scenario 3: Package Migration (10-20 vulnerabilities)
```csharp
// System.Data.SqlClient → Microsoft.Data.SqlClient
// IdentityServer4 → Duende.IdentityServer
```

#### Scenario 4: Transitive Resolution (50+ vulnerabilities)
- Many vulnerabilities fixed by upgrading framework
- Some require explicit package references

---

## Testing Vulnerabilities

### Scan with Snyk
```bash
cd /path/to/vulnerable-dotnet-app
dotnet restore
snyk test
```

### Scan with dotnet list package
```bash
dotnet list package --vulnerable
```

### Expected Results
- **200+ open source vulnerabilities**
- **20 code vulnerabilities**
- Multiple critical, high, medium, and low severity issues

---

## Exposed Secrets (.env file)

The `.env` file contains 95+ lines of exposed secrets including:
- SQL Server credentials
- AWS and Azure access keys
- API keys (Stripe, PayPal, Twilio, SendGrid)
- JWT secrets
- OAuth credentials
- Application Insights keys
- Encryption keys
- Admin credentials

---

## OWASP Top 10 Coverage

- ✅ **A01:2021** - Broken Access Control
- ✅ **A02:2021** - Cryptographic Failures
- ✅ **A03:2021** - Injection
- ✅ **A04:2021** - Insecure Design
- ✅ **A05:2021** - Security Misconfiguration
- ✅ **A06:2021** - Vulnerable Components
- ✅ **A07:2021** - Identification Failures
- ✅ **A08:2021** - Software/Data Integrity
- ✅ **A09:2021** - Logging Failures
- ✅ **A10:2021** - SSRF

---

## License

MIT License - Educational and testing purposes only.
