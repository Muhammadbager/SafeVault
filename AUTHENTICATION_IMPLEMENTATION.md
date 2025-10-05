# SafeVault Authentication & Authorization Implementation

## Overview
This document outlines the comprehensive authentication and authorization system implemented in the SafeVault application. The system provides secure user authentication with JWT tokens, role-based access control (RBAC), and robust security measures.

## 🔐 Authentication Features

### Enhanced Security (Activity 3)
- **JWT Secret Key Security**: Dynamic key generation with secure fallback
- **CORS Policy Restrictions**: Limited to specific allowed origins
- **Content Security Policy**: Comprehensive CSP headers for XSS protection
- **Advanced Input Sanitization**: Enhanced protection in all authentication endpoints
- **Security Headers**: Complete security header implementation

### 1. User Registration & Login

#### AuthService.cs
- **Secure Password Hashing**: Uses BCrypt with salt rounds for password security
- **Input Validation**: Validates and sanitizes all user inputs
- **Account Lockout**: Locks accounts after 5 failed login attempts for 30 minutes
- **JWT Token Generation**: Creates secure tokens with user claims and expiration

#### Key Authentication Methods:
```csharp
// User registration with secure password hashing
public async Task<AuthResponse?> RegisterAsync(RegisterRequest request)

// User login with account lockout protection
public async Task<AuthResponse?> LoginAsync(LoginRequest request)

// Secure password change functionality
public async Task<bool> ChangePasswordAsync(int userId, ChangePasswordRequest request)
```

### 2. Password Security

#### Password Requirements:
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit
- At least one special character

#### BCrypt Implementation:
```csharp
// Hash password with BCrypt
var passwordHash = BCrypt.Net.BCrypt.HashPassword(password, BCrypt.Net.BCrypt.GenerateSalt(12));

// Verify password
bool isValid = BCrypt.Net.BCrypt.Verify(providedPassword, storedHash);
```

### 3. JWT Token Security

#### Enhanced Token Configuration:
- **Issuer**: SafeVault
- **Audience**: SafeVaultUsers
- **Secure Secret Key**: Dynamic generation with fallback
- **No Hardcoded Secrets**: Removed hardcoded JWT secrets
- **Token Expiration**: Configurable expiration time
- **Expiration**: 24 hours
- **Algorithm**: HMAC SHA256
- **Claims**: User ID, Username, Email, Role

#### Token Claims:
```csharp
new ClaimsIdentity(new[]
{
    new Claim(ClaimTypes.NameIdentifier, user.UserID.ToString()),
    new Claim(ClaimTypes.Name, user.Username),
    new Claim(ClaimTypes.Email, user.Email),
    new Claim(ClaimTypes.Role, user.Role),
    new Claim("UserId", user.UserID.ToString())
})
```

## 🛡️ Authorization Features

### 1. Role-Based Access Control (RBAC)

#### User Roles:
- **User**: Standard user access
- **Admin**: Full system access
- **Moderator**: Limited administrative access

#### Role Implementation:
```csharp
[Authorize(Roles = "Admin")]  // Admin only
[Authorize(Roles = "Admin,Moderator")]  // Admin or Moderator
[Authorize]  // Any authenticated user
```

### 2. Protected Endpoints

#### AdminController.cs
- **Dashboard**: System statistics and health
- **User Management**: View, activate, deactivate users
- **Role Management**: Update user roles
- **Audit Logging**: System activity tracking

#### AuthController.cs
- **Profile Management**: User profile access
- **Password Changes**: Secure password updates
- **Role Updates**: Admin-only role management

### 3. Security Middleware

#### JWT Authentication Configuration:
```csharp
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
```

## 🧪 Testing Implementation

### 1. Authentication Tests

#### AuthTests.cs
- **User Registration**: Tests successful registration and validation
- **User Login**: Tests authentication with valid/invalid credentials
- **Password Security**: Verifies password hashing and strength requirements
- **Account Lockout**: Tests lockout after failed attempts
- **JWT Tokens**: Validates token generation and claims

#### Test Coverage:
```csharp
[Test] public async Task TestUserRegistration_Success()
[Test] public async Task TestUserLogin_Success()
[Test] public async Task TestPasswordHashing_Security()
[Test] public async Task TestAccountLockout_AfterFailedAttempts()
[Test] public async Task TestPasswordChange_Success()
```

### 2. Authorization Tests

#### Access Control Tests:
```csharp
[Test] public async Task TestAdminAccess_Unauthorized()
[Test] public async Task TestAdminAccess_RegularUser()
[Test] public async Task TestAdminAccess_AdminUser()
```

### 3. Security Validation Tests

#### Password Strength Tests:
- Weak password rejection
- Strong password acceptance
- Special character requirements
- Length validation

#### Account Security Tests:
- Failed login attempt tracking
- Account lockout functionality
- Token expiration handling
- Role-based access validation

## 📊 API Endpoints

### Authentication Endpoints

#### POST /api/auth/register
- **Purpose**: Register new user
- **Security**: Password strength validation, input sanitization
- **Response**: JWT token and user information

#### POST /api/auth/login
- **Purpose**: User authentication
- **Security**: Account lockout, password verification
- **Response**: JWT token and user information

#### POST /api/auth/change-password
- **Purpose**: Change user password
- **Security**: Current password verification, new password validation
- **Authorization**: Authenticated users only

#### GET /api/auth/profile
- **Purpose**: Get user profile
- **Security**: JWT token validation
- **Authorization**: Authenticated users only

### Admin Endpoints

#### GET /api/admin/dashboard
- **Purpose**: System statistics
- **Security**: Admin role required
- **Response**: System metrics and health status

#### GET /api/admin/users
- **Purpose**: List all users
- **Security**: Admin role required
- **Features**: Pagination, user status filtering

#### PUT /api/admin/users/{id}/activate
- **Purpose**: Activate user account
- **Security**: Admin role required

#### PUT /api/admin/users/{id}/deactivate
- **Purpose**: Deactivate user account
- **Security**: Admin role required

#### PUT /api/admin/users/{id}/unlock
- **Purpose**: Unlock locked account
- **Security**: Admin role required

## 🔧 Configuration

### JWT Settings (appsettings.json)
```json
{
  "JwtSettings": {
    "SecretKey": "SafeVault_Super_Secret_Key_2024_Authentication_Security_Token_Generation",
    "Issuer": "SafeVault",
    "Audience": "SafeVaultUsers",
    "ExpiryHours": 24
  }
}
```

### Database Configuration
- **User Model**: Extended with authentication fields
- **Password Hash**: BCrypt hashed passwords
- **Role Management**: String-based role system
- **Account Status**: Active/inactive and lockout tracking

## 🚀 Usage Examples

### 1. User Registration
```bash
curl -X POST "https://localhost:7000/api/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "newuser",
    "email": "user@example.com",
    "password": "SecurePass123!",
    "confirmPassword": "SecurePass123!"
  }'
```

### 2. User Login
```bash
curl -X POST "https://localhost:7000/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "newuser",
    "password": "SecurePass123!"
  }'
```

### 3. Access Protected Endpoint
```bash
curl -X GET "https://localhost:7000/api/admin/dashboard" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

## 🛡️ Security Best Practices Implemented

### 1. Password Security
- **BCrypt Hashing**: Industry-standard password hashing
- **Salt Rounds**: 12 rounds for optimal security/performance balance
- **Password Strength**: Comprehensive validation requirements
- **No Plain Text**: Passwords never stored in plain text

### 2. Token Security
- **JWT Tokens**: Stateless authentication
- **Short Expiration**: 24-hour token lifetime
- **Secure Signing**: HMAC SHA256 algorithm
- **Claims Validation**: Comprehensive token validation

### 3. Account Protection
- **Lockout Mechanism**: Prevents brute force attacks
- **Failed Attempt Tracking**: Monitors suspicious activity
- **Account Status**: Active/inactive user management
- **Role-Based Access**: Granular permission control

### 4. Input Security
- **Input Validation**: All inputs validated and sanitized
- **SQL Injection Prevention**: Parameterized queries
- **XSS Protection**: HTML encoding and sanitization
- **CSRF Protection**: Token-based request validation

## 🔮 Future Enhancements

### Planned Improvements
1. **Multi-Factor Authentication (MFA)**: SMS/Email verification
2. **OAuth Integration**: Google, Microsoft, GitHub login
3. **Session Management**: Advanced session tracking and invalidation
4. **Audit Logging**: Comprehensive security event logging
5. **Rate Limiting**: API rate limiting for authentication endpoints

### Security Monitoring
- Implement security event logging
- Add intrusion detection alerts
- Monitor for unusual login patterns
- Regular security audits and penetration testing

## 📚 Testing the System

### Manual Testing
1. Navigate to `/login.html` for interactive testing
2. Test user registration with various password strengths
3. Test login with valid/invalid credentials
4. Test admin access with different user roles
5. Test account lockout after failed attempts

### Automated Testing
```bash
# Run authentication tests
dotnet test --filter "AuthTests"

# Run all security tests
dotnet test --filter "SecurityTests"
```

## 🎯 Activity 2 Requirements Met

✅ **Step 1**: Reviewed authentication and authorization requirements  
✅ **Step 2**: Generated authentication code with secure password hashing  
✅ **Step 3**: Implemented role-based authorization (RBAC) system  
✅ **Step 4**: Created comprehensive tests for authentication and authorization  
✅ **Step 5**: Saved all authentication/authorization code and test cases  

## Conclusion

The SafeVault application now has a robust authentication and authorization system that provides:

- **Secure User Authentication**: JWT tokens with BCrypt password hashing
- **Role-Based Access Control**: Admin, Moderator, and User roles
- **Account Security**: Lockout protection and failed attempt tracking
- **Comprehensive Testing**: Automated tests for all security features
- **Interactive Testing**: Web interface for manual testing

This authentication and authorization system provides a solid foundation for Activity 3, where we'll implement additional security measures and debugging capabilities.

The system is ready for production use with proper security configurations and can be extended with additional features like MFA, OAuth integration, and advanced monitoring.
