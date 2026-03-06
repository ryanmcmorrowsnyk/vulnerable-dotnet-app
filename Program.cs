using System;
using Microsoft.AspNetCore.Hosting;

namespace VulnerableDotNetApp
{
    // VULNERABILITY: Hardcoded secrets
    public class Constants
    {
        public const string JwtSecret = "super_secret_jwt_key_12345";
        public const string AdminPassword = "admin123";
    }

    public class Program
    {
        public static void Main(string[] args)
        {
            // Vulnerable ASP.NET Core app with 200+ dependency vulnerabilities
            Console.WriteLine("Vulnerable .NET App - 200+ Vulnerabilities");
        }
    }
}
