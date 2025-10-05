using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services
{
    public class SecureUserService
    {
        private readonly SafeVaultContext _context;
        private readonly InputValidationService _validationService;

        public SecureUserService(SafeVaultContext context, InputValidationService validationService)
        {
            _context = context;
            _validationService = validationService;
        }

        // Secure user creation with parameterized queries
        public async Task<User?> CreateUserAsync(string username, string email)
        {
            // Validate and sanitize inputs
            if (!InputValidationService.IsValidUsername(username) || !InputValidationService.IsValidEmail(email))
            {
                return null;
            }

            // Sanitize inputs to prevent XSS
            username = InputValidationService.SanitizeInput(username);
            email = InputValidationService.SanitizeInput(email);

            // Check if user already exists (using parameterized query)
            var existingUser = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == username || u.Email == email);

            if (existingUser != null)
            {
                return null; // User already exists
            }

            // Create new user with sanitized data
            var user = new User
            {
                Username = username,
                Email = email,
                CreatedAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            return user;
        }

        // Secure user retrieval by ID (parameterized query)
        public async Task<User?> GetUserByIdAsync(int userId)
        {
            return await _context.Users
                .FirstOrDefaultAsync(u => u.UserID == userId);
        }

        // Secure user retrieval by username (parameterized query)
        public async Task<User?> GetUserByUsernameAsync(string username)
        {
            // Sanitize input
            username = InputValidationService.SanitizeInput(username);
            
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Username == username);
        }

        // Secure user search with parameterized query
        public async Task<List<User>> SearchUsersAsync(string searchTerm)
        {
            // Sanitize search term to prevent SQL injection
            searchTerm = InputValidationService.SanitizeForSql(searchTerm);
            
            // Use parameterized query with LIKE for safe searching
            return await _context.Users
                .Where(u => u.Username.Contains(searchTerm) || u.Email.Contains(searchTerm))
                .ToListAsync();
        }

        // Secure user update with parameterized queries
        public async Task<bool> UpdateUserAsync(int userId, string? username = null, string? email = null)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null)
                return false;

            bool hasChanges = false;

            if (!string.IsNullOrEmpty(username))
            {
                if (!InputValidationService.IsValidUsername(username))
                    return false;
                
                username = InputValidationService.SanitizeInput(username);
                
                // Check if username is already taken by another user
                var existingUser = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == username && u.UserID != userId);
                
                if (existingUser != null)
                    return false;

                user.Username = username;
                hasChanges = true;
            }

            if (!string.IsNullOrEmpty(email))
            {
                if (!InputValidationService.IsValidEmail(email))
                    return false;
                
                email = InputValidationService.SanitizeInput(email);
                
                // Check if email is already taken by another user
                var existingUser = await _context.Users
                    .FirstOrDefaultAsync(u => u.Email == email && u.UserID != userId);
                
                if (existingUser != null)
                    return false;

                user.Email = email;
                hasChanges = true;
            }

            if (hasChanges)
            {
                await _context.SaveChangesAsync();
            }

            return hasChanges;
        }

        // Secure user deletion
        public async Task<bool> DeleteUserAsync(int userId)
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null)
                return false;

            _context.Users.Remove(user);
            await _context.SaveChangesAsync();
            return true;
        }

        // Get all users with pagination for security
        public async Task<(List<User> Users, int TotalCount)> GetUsersAsync(int pageNumber = 1, int pageSize = 10)
        {
            var totalCount = await _context.Users.CountAsync();
            
            var users = await _context.Users
                .OrderBy(u => u.Username)
                .Skip((pageNumber - 1) * pageSize)
                .Take(pageSize)
                .ToListAsync();

            return (users, totalCount);
        }
    }
}
