using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly AuthService _authService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(AuthService authService, ILogger<AuthController> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        // POST: api/auth/register
        [HttpPost("register")]
        public async Task<ActionResult<AuthResponse>> Register([FromBody] RegisterRequest request)
        {
            try
            {
                if (request == null || string.IsNullOrEmpty(request.Username) || 
                    string.IsNullOrEmpty(request.Email) || string.IsNullOrEmpty(request.Password))
                {
                    return BadRequest("All fields are required");
                }

                var result = await _authService.RegisterAsync(request);
                if (result == null)
                {
                    return BadRequest("Registration failed. User may already exist or password doesn't meet requirements.");
                }

                return Ok(result);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during user registration");
                return StatusCode(500, "Internal server error");
            }
        }

        // POST: api/auth/login
        [HttpPost("login")]
        public async Task<ActionResult<AuthResponse>> Login([FromBody] LoginRequest request)
        {
            try
            {
                if (request == null || string.IsNullOrEmpty(request.Username) || 
                    string.IsNullOrEmpty(request.Password))
                {
                    return BadRequest("Username and password are required");
                }

                var result = await _authService.LoginAsync(request);
                if (result == null)
                {
                    return Unauthorized("Invalid credentials or account locked");
                }

                return Ok(result);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during user login");
                return StatusCode(500, "Internal server error");
            }
        }

        // POST: api/auth/change-password
        [HttpPost("change-password")]
        [Authorize]
        public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request)
        {
            try
            {
                if (request == null || string.IsNullOrEmpty(request.CurrentPassword) || 
                    string.IsNullOrEmpty(request.NewPassword))
                {
                    return BadRequest("All password fields are required");
                }

                var userId = GetCurrentUserId();
                if (userId == null)
                {
                    return Unauthorized("User not found");
                }

                var success = await _authService.ChangePasswordAsync(userId.Value, request);
                if (!success)
                {
                    return BadRequest("Password change failed. Current password may be incorrect or new password doesn't meet requirements.");
                }

                return Ok(new { message = "Password changed successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during password change");
                return StatusCode(500, "Internal server error");
            }
        }

        // GET: api/auth/profile
        [HttpGet("profile")]
        [Authorize]
        public async Task<IActionResult> GetProfile()
        {
            try
            {
                var userId = GetCurrentUserId();
                if (userId == null)
                {
                    return Unauthorized("User not found");
                }

                var user = await _authService.GetUserByIdAsync(userId.Value);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                // Return user profile without sensitive information
                var profile = new
                {
                    user.UserID,
                    user.Username,
                    user.Email,
                    user.Role,
                    user.IsActive,
                    user.CreatedAt,
                    user.LastLoginAt
                };

                return Ok(profile);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving user profile");
                return StatusCode(500, "Internal server error");
            }
        }

        // POST: api/auth/update-role
        [HttpPost("update-role")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> UpdateUserRole([FromBody] UpdateRoleRequest request)
        {
            try
            {
                if (request == null || request.UserId <= 0 || string.IsNullOrEmpty(request.NewRole))
                {
                    return BadRequest("User ID and new role are required");
                }

                var adminUserId = GetCurrentUserId();
                if (adminUserId == null)
                {
                    return Unauthorized("Admin user not found");
                }

                var success = await _authService.UpdateUserRoleAsync(request.UserId, request.NewRole, adminUserId.Value);
                if (!success)
                {
                    return BadRequest("Failed to update user role. User may not exist or you don't have permission.");
                }

                return Ok(new { message = "User role updated successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error updating user role");
                return StatusCode(500, "Internal server error");
            }
        }

        // Helper method to get current user ID from JWT token
        private int? GetCurrentUserId()
        {
            var userIdClaim = User.FindFirst("UserId");
            if (userIdClaim != null && int.TryParse(userIdClaim.Value, out int userId))
            {
                return userId;
            }
            return null;
        }
    }

    // Request DTO for role updates
    public class UpdateRoleRequest
    {
        public int UserId { get; set; }
        public string NewRole { get; set; } = string.Empty;
    }
}
