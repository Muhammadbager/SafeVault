using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Services
{
    public class InputValidationService
    {
        // HTML encoding to prevent XSS
        public static string HtmlEncode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;
                
            return HttpUtility.HtmlEncode(input);
        }

        // SQL injection prevention - remove dangerous characters
        public static string SanitizeForSql(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove or escape dangerous SQL characters
            var dangerousChars = new[] { "'", "\"", ";", "--", "/*", "*/", "xp_", "sp_", "exec", "execute", "select", "insert", "update", "delete", "drop", "create", "alter" };
            
            string sanitized = input.ToLower();
            foreach (var dangerous in dangerousChars)
            {
                sanitized = sanitized.Replace(dangerous, "");
            }
            
            return sanitized.Trim();
        }

        // XSS prevention - remove script tags and dangerous HTML
        public static string SanitizeForXss(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove script tags and their content
            var scriptPattern = @"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>";
            input = Regex.Replace(input, scriptPattern, "", RegexOptions.IgnoreCase);

            // Remove javascript: protocols
            input = Regex.Replace(input, @"javascript:", "", RegexOptions.IgnoreCase);

            // Remove on* event handlers
            input = Regex.Replace(input, @"\bon\w+\s*=", "", RegexOptions.IgnoreCase);

            // Remove dangerous HTML tags
            var dangerousTags = new[] { "iframe", "object", "embed", "form", "input", "button" };
            foreach (var tag in dangerousTags)
            {
                var pattern = $@"<{tag}\b[^>]*>.*?</{tag}>";
                input = Regex.Replace(input, pattern, "", RegexOptions.IgnoreCase);
            }

            return input.Trim();
        }

        // Validate email format
        public static bool IsValidEmail(string email)
        {
            if (string.IsNullOrEmpty(email))
                return false;

            var emailPattern = @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$";
            return Regex.IsMatch(email, emailPattern);
        }

        // Validate username format
        public static bool IsValidUsername(string username)
        {
            if (string.IsNullOrEmpty(username))
                return false;

            // Username should be 3-50 characters, alphanumeric with underscores and hyphens
            var usernamePattern = @"^[a-zA-Z0-9_-]{3,50}$";
            return Regex.IsMatch(username, usernamePattern);
        }

        // Comprehensive input sanitization
        public static string SanitizeInput(string input, bool allowHtml = false)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // First, HTML encode to prevent XSS
            input = HtmlEncode(input);

            // If HTML is not allowed, remove all HTML tags
            if (!allowHtml)
            {
                input = Regex.Replace(input, @"<[^>]*>", "");
            }

            // Remove null bytes and control characters
            input = Regex.Replace(input, @"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "");

            return input.Trim();
        }
    }
}
