using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Data;
using SafeVault.Services;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();

// Add Entity Framework with database provider selection
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
if (connectionString == "InMemory" || !System.Diagnostics.Process.GetProcessesByName("sqlservr").Any())
{
    // Use InMemory database if SQL Server is not available
    builder.Services.AddDbContext<SafeVaultContext>(options =>
        options.UseInMemoryDatabase("SafeVaultInMemoryDb"));
}
else
{
    // Use SQL Server if available
    builder.Services.AddDbContext<SafeVaultContext>(options =>
        options.UseSqlServer(connectionString));
}

// Register secure services
builder.Services.AddScoped<InputValidationService>();
builder.Services.AddScoped<SecureUserService>();
builder.Services.AddScoped<AuthService>();

// Configure JWT Authentication
var jwtSettings = builder.Configuration.GetSection("JwtSettings");
var secretKey = jwtSettings["SecretKey"];
if (string.IsNullOrEmpty(secretKey))
{
    // Generate a secure random key if not provided
    using var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
    var keyBytes = new byte[64];
    rng.GetBytes(keyBytes);
    secretKey = Convert.ToBase64String(keyBytes);
}
var issuer = jwtSettings["Issuer"] ?? "SafeVault";
var audience = jwtSettings["Audience"] ?? "SafeVaultUsers";

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = issuer,
            ValidAudience = audience,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.ASCII.GetBytes(secretKey)),
            ClockSkew = TimeSpan.Zero
        };
    });

builder.Services.AddAuthorization();

// Add security headers
builder.Services.AddCors(options =>
{
    options.AddPolicy("SecurePolicy", policy =>
    {
        policy.WithOrigins("https://localhost:7064", "http://localhost:5062")
              .AllowAnyMethod()
              .AllowAnyHeader()
              .AllowCredentials();
    });
});

var app = builder.Build();

// Configure the HTTP request pipeline.

// Security middleware
app.UseHttpsRedirection();
app.UseCors("SecurePolicy");

// Add comprehensive security headers
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["X-XSS-Protection"] = "1; mode=block";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';";
    context.Response.Headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    context.Response.Headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
    await next();
});

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// Enable static files serving
app.UseStaticFiles();

app.MapControllers();

// Ensure database is created
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<SafeVaultContext>();
    context.Database.EnsureCreated();
}

app.Run();
