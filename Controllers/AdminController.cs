using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize(Roles = "Admin")]
    public class AdminController : ControllerBase
    {
        private readonly SafeVaultContext _context;
        private readonly ILogger<AdminController> _logger;

        public AdminController(SafeVaultContext context, ILogger<AdminController> logger)
        {
            _context = context;
            _logger = logger;
        }

        // GET: api/admin/dashboard
        [HttpGet("dashboard")]
        public async Task<IActionResult> GetDashboard()
        {
            try
            {
                var totalUsers = await _context.Users.CountAsync();
                var activeUsers = await _context.Users.CountAsync(u => u.IsActive);
                var adminUsers = await _context.Users.CountAsync(u => u.Role == "Admin");
                var recentLogins = await _context.Users
                    .Where(u => u.LastLoginAt.HasValue && u.LastLoginAt > DateTime.UtcNow.AddDays(-7))
                    .CountAsync();

                var dashboard = new
                {
                    TotalUsers = totalUsers,
                    ActiveUsers = activeUsers,
                    AdminUsers = adminUsers,
                    RecentLogins = recentLogins,
                    SystemStatus = "Healthy"
                };

                return Ok(dashboard);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving admin dashboard");
                return StatusCode(500, "Internal server error");
            }
        }

        // GET: api/admin/users
        [HttpGet("users")]
        public async Task<IActionResult> GetAllUsers(int pageNumber = 1, int pageSize = 10)
        {
            try
            {
                if (pageNumber < 1) pageNumber = 1;
                if (pageSize < 1 || pageSize > 100) pageSize = 10;

                var totalCount = await _context.Users.CountAsync();
                
                var users = await _context.Users
                    .OrderBy(u => u.Username)
                    .Skip((pageNumber - 1) * pageSize)
                    .Take(pageSize)
                    .Select(u => new
                    {
                        u.UserID,
                        u.Username,
                        u.Email,
                        u.Role,
                        u.IsActive,
                        u.CreatedAt,
                        u.LastLoginAt,
                        u.FailedLoginAttempts,
                        IsLocked = u.LockedUntil.HasValue && u.LockedUntil > DateTime.UtcNow
                    })
                    .ToListAsync();

                Response.Headers["X-Total-Count"] = totalCount.ToString();
                Response.Headers["X-Page-Number"] = pageNumber.ToString();
                Response.Headers["X-Page-Size"] = pageSize.ToString();

                return Ok(users);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving all users");
                return StatusCode(500, "Internal server error");
            }
        }

        // GET: api/admin/users/{id}
        [HttpGet("users/{id}")]
        public async Task<IActionResult> GetUser(int id)
        {
            try
            {
                var user = await _context.Users
                    .Where(u => u.UserID == id)
                    .Select(u => new
                    {
                        u.UserID,
                        u.Username,
                        u.Email,
                        u.Role,
                        u.IsActive,
                        u.CreatedAt,
                        u.LastLoginAt,
                        u.FailedLoginAttempts,
                        IsLocked = u.LockedUntil.HasValue && u.LockedUntil > DateTime.UtcNow,
                        LockedUntil = u.LockedUntil
                    })
                    .FirstOrDefaultAsync();

                if (user == null)
                {
                    return NotFound("User not found");
                }

                return Ok(user);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // PUT: api/admin/users/{id}/activate
        [HttpPut("users/{id}/activate")]
        public async Task<IActionResult> ActivateUser(int id)
        {
            try
            {
                var user = await _context.Users.FindAsync(id);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                user.IsActive = true;
                user.LockedUntil = null;
                user.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();

                return Ok(new { message = "User activated successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error activating user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // PUT: api/admin/users/{id}/deactivate
        [HttpPut("users/{id}/deactivate")]
        public async Task<IActionResult> DeactivateUser(int id)
        {
            try
            {
                var user = await _context.Users.FindAsync(id);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                user.IsActive = false;
                await _context.SaveChangesAsync();

                return Ok(new { message = "User deactivated successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error deactivating user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // PUT: api/admin/users/{id}/unlock
        [HttpPut("users/{id}/unlock")]
        public async Task<IActionResult> UnlockUser(int id)
        {
            try
            {
                var user = await _context.Users.FindAsync(id);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                user.LockedUntil = null;
                user.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();

                return Ok(new { message = "User unlocked successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error unlocking user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // PUT: api/admin/users/{id}/role
        [HttpPut("users/{id}/role")]
        public async Task<IActionResult> UpdateUserRole(int id, [FromBody] UpdateRoleRequest request)
        {
            try
            {
                if (request == null || string.IsNullOrEmpty(request.NewRole))
                {
                    return BadRequest("New role is required");
                }

                var user = await _context.Users.FindAsync(id);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                // Prevent changing your own role
                var currentUserId = GetCurrentUserId();
                if (currentUserId == id)
                {
                    return BadRequest("Cannot change your own role");
                }

                user.Role = request.NewRole;
                await _context.SaveChangesAsync();

                return Ok(new { message = "User role updated successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error updating user role for user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // DELETE: api/admin/users/{id}
        [HttpDelete("users/{id}")]
        public async Task<IActionResult> DeleteUser(int id)
        {
            try
            {
                var user = await _context.Users.FindAsync(id);
                if (user == null)
                {
                    return NotFound("User not found");
                }

                // Prevent deleting yourself
                var currentUserId = GetCurrentUserId();
                if (currentUserId == id)
                {
                    return BadRequest("Cannot delete your own account");
                }

                _context.Users.Remove(user);
                await _context.SaveChangesAsync();

                return Ok(new { message = "User deleted successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error deleting user {UserId}", id);
                return StatusCode(500, "Internal server error");
            }
        }

        // GET: api/admin/audit-log
        [HttpGet("audit-log")]
        public async Task<IActionResult> GetAuditLog(int pageNumber = 1, int pageSize = 20)
        {
            try
            {
                if (pageNumber < 1) pageNumber = 1;
                if (pageSize < 1 || pageSize > 100) pageSize = 20;

                // This would typically come from an audit log table
                // For now, we'll return user activity data
                var recentActivity = await _context.Users
                    .Where(u => u.LastLoginAt.HasValue)
                    .OrderByDescending(u => u.LastLoginAt)
                    .Take(pageSize)
                    .Select(u => new
                    {
                        UserId = u.UserID,
                        Username = u.Username,
                        Action = "Login",
                        Timestamp = u.LastLoginAt,
                        Details = $"User {u.Username} logged in"
                    })
                    .ToListAsync();

                return Ok(recentActivity);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving audit log");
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
}
