using NUnit.Framework;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Data;
using Microsoft.EntityFrameworkCore;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class AuthTests
    {
        private WebApplicationFactory<Program> _factory;
        private HttpClient _client;
        private SafeVaultContext _context;

        [SetUp]
        public void Setup()
        {
            _factory = new WebApplicationFactory<Program>()
                .WithWebHostBuilder(builder =>
                {
                    builder.ConfigureServices(services =>
                    {
                        // Remove all existing DbContext registrations
                        var descriptors = services.Where(d => d.ServiceType == typeof(DbContextOptions<SafeVaultContext>) || 
                                                           d.ServiceType == typeof(SafeVaultContext)).ToList();
                        foreach (var descriptor in descriptors)
                        {
                            services.Remove(descriptor);
                        }

                        // Add only InMemory database for testing
                        services.AddDbContext<SafeVaultContext>(options =>
                        {
                            options.UseInMemoryDatabase("AuthTestDatabase");
                        });
                    });
                });

            _client = _factory.CreateClient();
            
            using (var scope = _factory.Services.CreateScope())
            {
                _context = scope.ServiceProvider.GetRequiredService<SafeVaultContext>();
                _context.Database.EnsureCreated();
            }
        }

        [TearDown]
        public void TearDown()
        {
            _client?.Dispose();
            _factory?.Dispose();
        }

        [Test]
        public async Task TestUserRegistration_Success()
        {
            var registerRequest = new
            {
                Username = "testuser",
                Email = "test@example.com",
                Password = "SecurePass123!",
                ConfirmPassword = "SecurePass123!"
            };

            var json = JsonSerializer.Serialize(registerRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/register", content);
            var responseContent = await response.Content.ReadAsStringAsync();

            Assert.That(response.IsSuccessStatusCode, Is.True, $"Registration failed: {responseContent}");
            
            var authResponse = JsonSerializer.Deserialize<AuthResponse>(responseContent, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });

            Assert.That(authResponse, Is.Not.Null);
            Assert.That(authResponse.Username, Is.EqualTo("testuser"));
            Assert.That(authResponse.Email, Is.EqualTo("test@example.com"));
            Assert.That(authResponse.Role, Is.EqualTo("User"));
            Assert.That(authResponse.Token, Is.Not.Empty);
        }

        [Test]
        public async Task TestUserRegistration_WeakPassword()
        {
            var registerRequest = new
            {
                Username = "testuser",
                Email = "test@example.com",
                Password = "weak",
                ConfirmPassword = "weak"
            };

            var json = JsonSerializer.Serialize(registerRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/register", content);
            
            Assert.That(response.IsSuccessStatusCode, Is.False, "Registration should fail with weak password");
        }

        [Test]
        public async Task TestUserRegistration_DuplicateUser()
        {
            // First registration
            var registerRequest = new
            {
                Username = "testuser",
                Email = "test@example.com",
                Password = "SecurePass123!",
                ConfirmPassword = "SecurePass123!"
            };

            var json = JsonSerializer.Serialize(registerRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response1 = await _client.PostAsync("/api/auth/register", content);
            Assert.That(response1.IsSuccessStatusCode, Is.True, "First registration should succeed");

            // Second registration with same username
            var response2 = await _client.PostAsync("/api/auth/register", content);
            Assert.That(response2.IsSuccessStatusCode, Is.False, "Duplicate registration should fail");
        }

        [Test]
        public async Task TestUserLogin_Success()
        {
            // First register a user
            await RegisterTestUser();

            var loginRequest = new
            {
                Username = "testuser",
                Password = "SecurePass123!"
            };

            var json = JsonSerializer.Serialize(loginRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/login", content);
            var responseContent = await response.Content.ReadAsStringAsync();

            Assert.That(response.IsSuccessStatusCode, Is.True, $"Login failed: {responseContent}");
            
            var authResponse = JsonSerializer.Deserialize<AuthResponse>(responseContent, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });

            Assert.That(authResponse, Is.Not.Null);
            Assert.That(authResponse.Username, Is.EqualTo("testuser"));
            Assert.That(authResponse.Token, Is.Not.Empty);
        }

        [Test]
        public async Task TestUserLogin_InvalidCredentials()
        {
            var loginRequest = new
            {
                Username = "nonexistent",
                Password = "wrongpassword"
            };

            var json = JsonSerializer.Serialize(loginRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/login", content);
            
            Assert.That(response.IsSuccessStatusCode, Is.False, "Login should fail with invalid credentials");
        }

        [Test]
        public async Task TestPasswordHashing_Security()
        {
            using (var scope = _factory.Services.CreateScope())
            {
                var authService = scope.ServiceProvider.GetRequiredService<AuthService>();
                
                var registerRequest = new RegisterRequest
                {
                    Username = "hashtest",
                    Email = "hashtest@example.com",
                    Password = "SecurePass123!",
                    ConfirmPassword = "SecurePass123!"
                };

                var result = await authService.RegisterAsync(registerRequest);
                Assert.That(result, Is.Not.Null, "Registration should succeed");

                // Verify password is hashed (not stored in plain text)
                var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == "hashtest");
                Assert.That(user, Is.Not.Null);
                Assert.That(user.PasswordHash, Is.Not.EqualTo("SecurePass123!"), "Password should be hashed");
                Assert.That(user.PasswordHash.Length, Is.GreaterThan(50), "Hash should be substantial length");
            }
        }

        [Test]
        public async Task TestAdminAccess_Unauthorized()
        {
            // Try to access admin endpoint without authentication
            var response = await _client.GetAsync("/api/admin/dashboard");
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Unauthorized), 
                "Admin endpoint should require authentication");
        }

        [Test]
        public async Task TestAdminAccess_RegularUser()
        {
            // Register and login as regular user
            var token = await RegisterAndLoginUser("regularuser", "regular@example.com", "SecurePass123!");

            _client.DefaultRequestHeaders.Authorization = 
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

            var response = await _client.GetAsync("/api/admin/dashboard");
            
            Assert.That(response.StatusCode, Is.EqualTo(System.Net.HttpStatusCode.Forbidden), 
                "Regular user should not access admin endpoints");
        }

        [Test]
        public async Task TestAdminAccess_AdminUser()
        {
            // Create admin user directly in database
            await CreateAdminUser();

            var loginRequest = new
            {
                Username = "admin",
                Password = "AdminPass123!"
            };

            var json = JsonSerializer.Serialize(loginRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var loginResponse = await _client.PostAsync("/api/auth/login", content);
            var loginContent = await loginResponse.Content.ReadAsStringAsync();
            
            Assert.That(loginResponse.IsSuccessStatusCode, Is.True, $"Admin login failed: {loginContent}");
            
            var authResponse = JsonSerializer.Deserialize<AuthResponse>(loginContent, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });

            _client.DefaultRequestHeaders.Authorization = 
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", authResponse.Token);

            var response = await _client.GetAsync("/api/admin/dashboard");
            
            Assert.That(response.IsSuccessStatusCode, Is.True, "Admin should access admin endpoints");
        }

        [Test]
        public async Task TestAccountLockout_AfterFailedAttempts()
        {
            // Register a user
            await RegisterTestUser();

            // Attempt login with wrong password 5 times
            for (int i = 0; i < 5; i++)
            {
                var loginRequest = new
                {
                    Username = "testuser",
                    Password = "wrongpassword"
                };

                var json = JsonSerializer.Serialize(loginRequest);
                var content = new StringContent(json, Encoding.UTF8, "application/json");

                var response = await _client.PostAsync("/api/auth/login", content);
                Assert.That(response.IsSuccessStatusCode, Is.False, $"Login attempt {i + 1} should fail");
            }

            // Try correct password - should still fail due to lockout
            var correctLoginRequest = new
            {
                Username = "testuser",
                Password = "SecurePass123!"
            };

            var correctJson = JsonSerializer.Serialize(correctLoginRequest);
            var correctContent = new StringContent(correctJson, Encoding.UTF8, "application/json");

            var lockoutResponse = await _client.PostAsync("/api/auth/login", correctContent);
            Assert.That(lockoutResponse.IsSuccessStatusCode, Is.False, "Account should be locked after 5 failed attempts");
        }

        [Test]
        public async Task TestPasswordChange_Success()
        {
            var token = await RegisterAndLoginUser("changepass", "changepass@example.com", "SecurePass123!");

            _client.DefaultRequestHeaders.Authorization = 
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

            var changePasswordRequest = new
            {
                CurrentPassword = "SecurePass123!",
                NewPassword = "NewSecurePass456!",
                ConfirmNewPassword = "NewSecurePass456!"
            };

            var json = JsonSerializer.Serialize(changePasswordRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/change-password", content);
            
            Assert.That(response.IsSuccessStatusCode, Is.True, "Password change should succeed");
        }

        [Test]
        public async Task TestPasswordChange_WrongCurrentPassword()
        {
            var token = await RegisterAndLoginUser("wrongpass", "wrongpass@example.com", "SecurePass123!");

            _client.DefaultRequestHeaders.Authorization = 
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

            var changePasswordRequest = new
            {
                CurrentPassword = "WrongPassword",
                NewPassword = "NewSecurePass456!",
                ConfirmNewPassword = "NewSecurePass456!"
            };

            var json = JsonSerializer.Serialize(changePasswordRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync("/api/auth/change-password", content);
            
            Assert.That(response.IsSuccessStatusCode, Is.False, "Password change should fail with wrong current password");
        }

        // Helper methods
        private async Task<string> RegisterAndLoginUser(string username, string email, string password)
        {
            // Register
            var registerRequest = new
            {
                Username = username,
                Email = email,
                Password = password,
                ConfirmPassword = password
            };

            var registerJson = JsonSerializer.Serialize(registerRequest);
            var registerContent = new StringContent(registerJson, Encoding.UTF8, "application/json");
            await _client.PostAsync("/api/auth/register", registerContent);

            // Login
            var loginRequest = new
            {
                Username = username,
                Password = password
            };

            var loginJson = JsonSerializer.Serialize(loginRequest);
            var loginContent = new StringContent(loginJson, Encoding.UTF8, "application/json");
            var loginResponse = await _client.PostAsync("/api/auth/login", loginContent);
            var loginResponseContent = await loginResponse.Content.ReadAsStringAsync();
            
            var authResponse = JsonSerializer.Deserialize<AuthResponse>(loginResponseContent, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });

            return authResponse.Token;
        }

        private async Task RegisterTestUser()
        {
            var registerRequest = new
            {
                Username = "testuser",
                Email = "test@example.com",
                Password = "SecurePass123!",
                ConfirmPassword = "SecurePass123!"
            };

            var json = JsonSerializer.Serialize(registerRequest);
            var content = new StringContent(json, Encoding.UTF8, "application/json");
            await _client.PostAsync("/api/auth/register", content);
        }

        private async Task CreateAdminUser()
        {
            using (var scope = _factory.Services.CreateScope())
            {
                var context = scope.ServiceProvider.GetRequiredService<SafeVaultContext>();
                var validationService = scope.ServiceProvider.GetRequiredService<InputValidationService>();
                var authService = new AuthService(context, _factory.Services.GetRequiredService<IConfiguration>(), validationService);

                var adminUser = new User
                {
                    Username = "admin",
                    Email = "admin@safevault.com",
                    PasswordHash = BCrypt.Net.BCrypt.HashPassword("AdminPass123!", BCrypt.Net.BCrypt.GenerateSalt(12)),
                    Role = "Admin",
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                };

                context.Users.Add(adminUser);
                await context.SaveChangesAsync();
            }
        }
    }
}
