# Vulnerable .NET/C# Application

**⚠️ WARNING: This application is intentionally vulnerable and should NEVER be deployed to production!**

This is an intentionally vulnerable .NET/C# ASP.NET Core application designed for testing security remediation tools, SAST/SCA scanners, and security training.

## 🎯 Purpose

This application demonstrates:
- **200+ open source dependency vulnerabilities** requiring complex remediation
- **20 code-level security vulnerabilities** covering OWASP Top 10
- Realistic vulnerable code patterns found in real-world .NET applications
- Various remediation scenarios (simple upgrades, breaking changes, package migrations)

## 📊 Vulnerability Summary

### Dependency Vulnerabilities (SCA)
- **23+ vulnerable NuGet packages** from 2019
- ASP.NET Core 2.2.0 (netcoreapp2.2) with extensive CVE-laden dependencies
- Newtonsoft.Json 12.0.2 with deserialization vulnerabilities
- Expected **200+ total vulnerabilities** across direct and transitive dependencies
- Mix of critical, high, medium, and low severity issues

**Key Vulnerable Packages:**
- `Microsoft.AspNetCore.App: 2.2.0` (DoS, CORS bypass, info disclosure)
- `Newtonsoft.Json: 12.0.2` (insecure deserialization, DoS)
- `System.Data.SqlClient: 4.6.1` (RCE vulnerabilities)
- `Microsoft.EntityFrameworkCore: 2.2.4` (SQL injection)
- `IdentityServer4: 2.5.0` (auth bypass, session fixation)
- `NLog: 4.6.5` (path traversal, log injection)
- `System.IdentityModel.Tokens.Jwt: 5.4.0` (algorithm confusion)
- `AWSSDK.*: 3.3.*` (multiple transitive vulnerabilities)
- `MongoDB.Driver: 2.8.1` (query injection)
- `Elasticsearch.Net: 6.8.1` (security issues)
- And 13+ more...

### Code Vulnerabilities (SAST)

**20 intentional code vulnerabilities** including:

1. **SQL Injection** (CWE-89) - Program.cs:120
2. **Command Injection** (CWE-78) - Program.cs:131-137
3. **Path Traversal** (CWE-22) - Program.cs:151
4. **Cross-Site Scripting** (CWE-79) - Program.cs:167
5. **SSRF** (CWE-918) - Program.cs:181
6. **Insecure Deserialization - BinaryFormatter** (CWE-502) - Program.cs:204
7. **XXE Injection** (CWE-611) - Program.cs:224
8. **Mass Assignment** (CWE-915) - Program.cs:248
9. **IDOR** (CWE-639) - Program.cs:262
10. **Missing Authentication** (CWE-306) - Program.cs:273
11. **Sensitive Data Exposure** (CWE-200) - Program.cs:281-288
12. **Open Redirect** (CWE-601) - Program.cs:298
13. **Weak Cryptography - MD5** (CWE-327) - Program.cs:310-313
14. **Insecure Randomness** (CWE-330) - Program.cs:323-324
15. **Hardcoded Credentials** (CWE-798) - Program.cs:27-32
16. **Information Exposure via Errors** (CWE-209) - Program.cs:354-358
17. **Missing Rate Limiting** (CWE-770) - Program.cs:371
18. **Sensitive Data in GET Parameters** (CWE-598) - Program.cs:389
19. **Debug Mode in Production** (CWE-11) - Program.cs:73
20. **Exposed Secrets** - .env file

Plus **95+ exposed secrets** in .env file

## 🚀 Setup

### Prerequisites
- .NET Core SDK 2.2 or higher
- Visual Studio 2019+ or VS Code (optional)

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/vulnerable-dotnet-app.git
cd vulnerable-dotnet-app

# Restore dependencies (expect warnings about vulnerabilities)
dotnet restore

# Build the application
dotnet build

# Run the application
dotnet run
```

### Access the Application
Open your browser to `http://localhost:5000` or `https://localhost:5001`

## 🔍 Testing Vulnerabilities

### Scan with Snyk
```bash
# Install Snyk CLI
npm install -g snyk

# Authenticate
snyk auth

# Test for vulnerabilities
snyk test

# Expected output: 200+ vulnerabilities
```

### Scan with dotnet CLI
```bash
# Check for vulnerable packages
dotnet list package --vulnerable

# Restore with vulnerability warnings
dotnet restore
```

### Available Vulnerable Endpoints

The application exposes multiple intentionally vulnerable endpoints:

- `POST /api/login` - SQL Injection
- `GET /api/exec?cmd=whoami` - Command Injection
- `GET /api/files?filename=test.txt` - Path Traversal
- `GET /api/search?query=test` - XSS
- `GET /api/proxy?url=http://example.com` - SSRF
- `POST /api/deserialize` - Insecure Deserialization (BinaryFormatter)
- `DELETE /api/admin/users/{id}` - Missing Authentication
- `GET /api/users/{id}` - IDOR
- `POST /api/parse-xml` - XXE Injection
- `POST /api/register` - Mass Assignment
- `GET /api/debug` - Sensitive Data Exposure
- `GET /api/redirect?url=evil.com` - Open Redirect
- `POST /api/hash` - Weak Cryptography (MD5)
- `GET /api/generate-token` - Insecure Randomness

## 📚 Documentation

- **[VULNERABILITIES.md](VULNERABILITIES.md)** - Detailed vulnerability catalog with CVEs, CWEs, and remediation guidance
- **.env** - Exposed secrets and credentials (intentionally vulnerable)

## 🛡️ Remediation Scenarios

This application demonstrates various remediation complexities:

### Simple Direct Upgrades (30-40 vulnerabilities)
```bash
# Example: Update Newtonsoft.Json
dotnet add package Newtonsoft.Json --version 13.0.3

# Update NLog
dotnet add package NLog --version 5.0.0
```

### Framework Major Version Upgrade (100+ vulnerabilities)
```bash
# ASP.NET Core 2.2 → 8.0 (Breaking changes)
# Update .csproj file:
<TargetFramework>net8.0</TargetFramework>

# Update all Microsoft packages
dotnet add package Microsoft.AspNetCore.App

# Must update application code for breaking API changes
```

### Package Migration (10-20 vulnerabilities)
```csharp
// System.Data.SqlClient → Microsoft.Data.SqlClient
// IdentityServer4 (deprecated) → Duende.IdentityServer
// BinaryFormatter → JSON.NET or MessagePack
```

### Transitive Dependency Resolution (50+ vulnerabilities)
- Many vulnerabilities fixed by upgrading framework
- Some require explicit package version overrides

## ⚠️ Security Notice

**DO NOT:**
- Deploy this application to production
- Expose this application to the internet
- Use any code patterns from this app in real applications
- Commit the .env file to version control (it's included here for educational purposes only)

**DO:**
- Use for security testing and tool validation
- Use for security training and education
- Run in isolated environments only
- Understand each vulnerability before testing

## 📖 Educational Use

This application is designed for:
- Testing SAST/SCA security scanners (Snyk, SonarQube, Checkmarx, Veracode, etc.)
- Security training and workshops
- Understanding vulnerability remediation complexity
- Practicing secure coding techniques
- Testing CI/CD security pipelines

## 🧪 Testing Individual Vulnerabilities

### SQL Injection
```bash
curl -X POST http://localhost:5000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin'\'' OR '\''1'\''='\''1'\''--", "password":"anything"}'
```

### Command Injection
```bash
curl "http://localhost:5000/api/exec?cmd=whoami"
```

### XXE Injection
```bash
curl -X POST http://localhost:5000/api/parse-xml \
  -H "Content-Type: application/xml" \
  -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
```

## 🤝 Contributing

This is an intentionally vulnerable application. "Fixes" that remove vulnerabilities are not accepted, as the vulnerabilities are the features!

However, contributions welcome for:
- Additional vulnerability examples
- Documentation improvements
- Additional remediation scenario examples

## 📄 License

MIT License - Educational and testing purposes only.

## ⚡ Quick Start for Security Testing

```bash
# 1. Restore dependencies
dotnet restore

# 2. Scan with dotnet
dotnet list package --vulnerable

# 3. Scan with Snyk
snyk test

# 4. Review vulnerabilities
cat VULNERABILITIES.md

# 5. Build and run
dotnet run

# 6. Test code vulnerabilities
curl http://localhost:5000/api/debug

# 7. Practice remediation
# Try fixing one vulnerability at a time and rescanning
```

---

**Remember**: This application is intentionally insecure. Use responsibly and only in controlled environments!
