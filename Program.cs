// Intentionally Vulnerable .NET/C# Application
// DO NOT USE IN PRODUCTION - FOR SECURITY TESTING ONLY

using System;
using System.IO;
using System.Text;
using System.Data;
using System.Data.SqlClient;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Xml;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
#pragma warning disable SYSLIB0011 // BinaryFormatter is obsolete
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace VulnerableDotNetApp
{
    // VULNERABILITY: Hardcoded secrets (CWE-798)
    public class Constants
    {
        public const string JwtSecret = "super_secret_jwt_key_12345";
        public const string AdminPassword = "admin123";
        public const string DbPassword = "password123";
        public const string ApiKey = "AKIA_FAKE_DOTNET_KEY_FOR_TESTING_ONLY";
    }

    // In-memory user store (simulating database)
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }
        public string Email { get; set; }
        public string Role { get; set; }
    }

    public class Program
    {
        private static List<User> users = new List<User>
        {
            new User { Id = 1, Username = "admin", Password = "hashed_password", Email = "admin@example.com", Role = "admin" },
            new User { Id = 2, Username = "user", Password = "hashed_password", Email = "user@example.com", Role = "user" }
        };

        public static void Main(string[] args)
        {
            CreateWebHostBuilder(args).Build().Run();
        }

        public static IWebHostBuilder CreateWebHostBuilder(string[] args) =>
            WebHost.CreateDefaultBuilder(args)
                .UseStartup<Startup>();
    }

    public class Startup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.AddMvc();
        }

        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {
            // VULNERABILITY: Debug mode enabled in production
            app.UseDeveloperExceptionPage();

            app.Run(async (context) =>
            {
                var path = context.Request.Path.Value;
                var method = context.Request.Method;

                // Home page
                if (path == "/" && method == "GET")
                {
                    await context.Response.WriteAsync(@"
                        <html>
                        <head><title>Vulnerable .NET App</title></head>
                        <body>
                            <h1>Intentionally Vulnerable .NET/C# Application</h1>
                            <p>This application contains numerous security vulnerabilities for testing purposes.</p>
                            <h2>Available Endpoints:</h2>
                            <ul>
                                <li>POST /api/login - SQL Injection</li>
                                <li>GET /api/exec?cmd=whoami - Command Injection</li>
                                <li>GET /api/files?filename=test.txt - Path Traversal</li>
                                <li>GET /api/search?query=test - XSS</li>
                                <li>GET /api/proxy?url=http://example.com - SSRF</li>
                                <li>POST /api/deserialize - Insecure Deserialization</li>
                                <li>DELETE /api/admin/users/{id} - Missing Authentication</li>
                                <li>GET /api/users/{id} - IDOR</li>
                                <li>POST /api/parse-xml - XXE Injection</li>
                                <li>POST /api/register - Mass Assignment</li>
                                <li>GET /api/debug - Sensitive Data Exposure</li>
                                <li>GET /api/redirect?url=http://example.com - Open Redirect</li>
                                <li>POST /api/hash - Weak Cryptography</li>
                                <li>GET /api/generate-token - Insecure Randomness</li>
                            </ul>
                        </body>
                        </html>");
                    return;
                }

                // VULNERABILITY: SQL Injection (CWE-89)
                if (path == "/api/login" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
                    dynamic data = JsonConvert.DeserializeObject(body);
                    string username = data?.username ?? "";
                    string password = data?.password ?? "";

                    // Vulnerable: String concatenation in SQL query
                    string query = $"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'";
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { query, vulnerable = true }));
                    return;
                }

                // VULNERABILITY: Command Injection (CWE-78)
                if (path.StartsWith("/api/exec") && method == "GET")
                {
                    string cmd = context.Request.Query["cmd"].ToString();

                    // Vulnerable: Direct execution of user input
                    var process = new Process();
                    process.StartInfo.FileName = "/bin/bash";
                    process.StartInfo.Arguments = $"-c \"{cmd}\"";
                    process.StartInfo.RedirectStandardOutput = true;
                    process.Start();
                    string output = process.StandardOutput.ReadToEnd();
                    process.WaitForExit();

                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true, output }));
                    return;
                }

                // VULNERABILITY: Path Traversal (CWE-22)
                if (path.StartsWith("/api/files") && method == "GET")
                {
                    string filename = context.Request.Query["filename"].ToString();

                    // Vulnerable: No sanitization of file path
                    try
                    {
                        string content = File.ReadAllText($"./uploads/{filename}");
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { content }));
                    }
                    catch (Exception ex)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = ex.Message }));
                    }
                    return;
                }

                // VULNERABILITY: Cross-Site Scripting (XSS) (CWE-79)
                if (path.StartsWith("/api/search") && method == "GET")
                {
                    string query = context.Request.Query["query"].ToString();

                    // Vulnerable: Reflects user input without sanitization
                    await context.Response.WriteAsync($"<h1>Search Results for: {query}</h1>");
                    return;
                }

                // VULNERABILITY: Server-Side Request Forgery (SSRF) (CWE-918)
                if (path.StartsWith("/api/proxy") && method == "GET")
                {
                    string url = context.Request.Query["url"].ToString();

                    // Vulnerable: No URL validation
                    try
                    {
                        using (var client = new HttpClient())
                        {
                            string content = await client.GetStringAsync(url);
                            await context.Response.WriteAsync(JsonConvert.SerializeObject(new { data = content }));
                        }
                    }
                    catch (Exception ex)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = ex.Message }));
                    }
                    return;
                }

                // VULNERABILITY: Insecure Deserialization (CWE-502)
                if (path == "/api/deserialize" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();

                    // Vulnerable: BinaryFormatter deserialization
                    try
                    {
                        byte[] bytes = Convert.FromBase64String(body);
                        var formatter = new BinaryFormatter();
                        using (var stream = new MemoryStream(bytes))
                        {
                            object obj = formatter.Deserialize(stream);
                            await context.Response.WriteAsync(JsonConvert.SerializeObject(new { result = obj.ToString() }));
                        }
                    }
                    catch (Exception ex)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = ex.Message }));
                    }
                    return;
                }

                // VULNERABILITY: XML External Entity (XXE) Injection (CWE-611)
                if (path == "/api/parse-xml" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();

                    // Vulnerable: XXE enabled
                    try
                    {
                        var doc = new XmlDocument();
                        doc.XmlResolver = new XmlUrlResolver(); // Enables XXE
                        doc.LoadXml(body);
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { parsed = true }));
                    }
                    catch (Exception ex)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = ex.Message }));
                    }
                    return;
                }

                // VULNERABILITY: Mass Assignment (CWE-915)
                if (path == "/api/register" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
                    dynamic data = JsonConvert.DeserializeObject(body);

                    // Vulnerable: Allows setting 'Role' field directly
                    var newUser = new User
                    {
                        Id = Program.users.Count + 1,
                        Username = data?.username ?? "",
                        Password = data?.password ?? "",
                        Email = data?.email ?? "",
                        Role = data?.role ?? "user" // Attacker can set role=admin
                    };

                    Program.users.Add(newUser);
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true, user = newUser }));
                    return;
                }

                // VULNERABILITY: Insecure Direct Object Reference (IDOR) (CWE-639)
                if (path.StartsWith("/api/users/") && method == "GET")
                {
                    int userId = int.Parse(path.Split('/').Last());

                    // Vulnerable: No authorization check
                    var user = Program.users.FirstOrDefault(u => u.Id == userId);
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { user }));
                    return;
                }

                // VULNERABILITY: Missing Authentication (CWE-306)
                if (path.StartsWith("/api/admin/users/") && method == "DELETE")
                {
                    int userId = int.Parse(path.Split('/').Last());

                    // Vulnerable: No authentication or authorization required
                    Program.users.RemoveAll(u => u.Id == userId);
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true, deleted = userId }));
                    return;
                }

                // VULNERABILITY: Sensitive Data Exposure (CWE-200)
                if (path == "/api/debug" && method == "GET")
                {
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new
                    {
                        jwtSecret = Constants.JwtSecret,
                        adminPassword = Constants.AdminPassword,
                        dbPassword = Constants.DbPassword,
                        apiKey = Constants.ApiKey,
                        users = Program.users
                    }));
                    return;
                }

                // VULNERABILITY: Open Redirect (CWE-601)
                if (path.StartsWith("/api/redirect") && method == "GET")
                {
                    string url = context.Request.Query["url"].ToString();

                    // Vulnerable: No validation of redirect URL
                    context.Response.Redirect(url);
                    return;
                }

                // VULNERABILITY: Weak Cryptography (CWE-327)
                if (path == "/api/hash" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
                    dynamic data = JsonConvert.DeserializeObject(body);
                    string password = data?.password ?? "";

                    // Vulnerable: Using MD5
                    using (var md5 = MD5.Create())
                    {
                        byte[] bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
                        string hash = BitConverter.ToString(bytes).Replace("-", "").ToLower();
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { hash, algorithm = "MD5" }));
                    }
                    return;
                }

                // VULNERABILITY: Insecure Randomness (CWE-330)
                if (path.StartsWith("/api/generate-token") && method == "GET")
                {
                    // Vulnerable: Using predictable Random
                    var random = new Random();
                    string token = random.Next().ToString();
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { token, algorithm = "Random()" }));
                    return;
                }

                // VULNERABILITY: Hardcoded Credentials (CWE-798)
                if (path == "/api/admin-login" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
                    dynamic data = JsonConvert.DeserializeObject(body);
                    string password = data?.password ?? "";

                    // Vulnerable: Hardcoded admin password
                    if (password == Constants.AdminPassword)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true, role = "admin" }));
                    }
                    else
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = false }));
                    }
                    return;
                }

                // VULNERABILITY: Information Exposure Through Error Messages (CWE-209)
                if (path.StartsWith("/api/database-connect") && method == "GET")
                {
                    // Vulnerable: Detailed error messages exposed
                    try
                    {
                        throw new Exception($"Connection failed: Access denied for user 'sa'@'localhost' using password '{Constants.DbPassword}'");
                    }
                    catch (Exception ex)
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = ex.Message, stackTrace = ex.StackTrace }));
                    }
                    return;
                }

                // VULNERABILITY: Missing Rate Limiting (CWE-770)
                if (path == "/api/brute-force-target" && method == "POST")
                {
                    var body = await new StreamReader(context.Request.Body).ReadToEndAsync();
                    dynamic data = JsonConvert.DeserializeObject(body);
                    string password = data?.password ?? "";

                    // Vulnerable: No rate limiting, allows brute force
                    if (password == "correct_password")
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true }));
                    }
                    else
                    {
                        await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = false }));
                    }
                    return;
                }

                // VULNERABILITY: Use of GET Request Method With Sensitive Query Strings (CWE-598)
                if (path.StartsWith("/api/reset-password") && method == "GET")
                {
                    string token = context.Request.Query["token"].ToString();
                    string newPassword = context.Request.Query["password"].ToString();

                    // Vulnerable: Sensitive data in GET parameters (appears in logs)
                    await context.Response.WriteAsync(JsonConvert.SerializeObject(new { success = true, token, password = newPassword }));
                    return;
                }

                await context.Response.WriteAsync(JsonConvert.SerializeObject(new { error = "Not found" }));
            });
        }
    }
}
