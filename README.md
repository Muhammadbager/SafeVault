# SafeVault - Secure Web Application

A secure web application designed to manage sensitive data with comprehensive protection against common vulnerabilities including SQL injection and Cross-Site Scripting (XSS).

## 🔒 Security Features

- **SQL Injection Prevention**: Parameterized queries and input sanitization
- **XSS Protection**: HTML encoding and script tag removal
- **Input Validation**: Comprehensive validation for all user inputs
- **Security Headers**: Multiple security headers for enhanced protection
- **JWT Authentication**: Secure token-based authentication
- **BCrypt Password Hashing**: Industry-standard password security
- **Role-Based Access Control (RBAC)**: Admin, Moderator, and User roles
- **Account Lockout Protection**: Prevents brute force attacks
- **Comprehensive Testing**: Automated tests for security vulnerabilities

## 🚀 Getting Started

### Prerequisites
- .NET 9.0 SDK
- SQL Server LocalDB (or SQL Server)
- Visual Studio 2022 or VS Code

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd SafeVault
   ```

2. **Restore dependencies**
   ```bash
   dotnet restore
   ```

3. **Update database connection string** (if needed)
   ```json
   {
     "ConnectionStrings": {
       "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=SafeVaultDb;Trusted_Connection=true;MultipleActiveResultSets=true"
     }
   }
   ```

4. **Run the application**
   ```bash
   dotnet run
   ```

5. **Access the application**
   - API: `http://localhost:5062`
   - Login Form: `http://localhost:5062/login.html`
   - Web Form: `http://localhost:5062/webform.html`

## 🧪 Testing Security Features

### Run Security Tests
```bash
dotnet test --filter "SecurityTests"
```

### Manual Testing
1. Navigate to `/login.html` for authentication testing
2. Navigate to `/webform.html` for input validation testing
3. Try malicious inputs to test security measures:
   - **SQL Injection**: `admin'; DROP TABLE Users; --`
   - **XSS Attack**: `<script>alert('XSS')</script>`
   - **Invalid Email**: `not-an-email`
   - **Weak Passwords**: Test password strength requirements

## 📁 Project Structure

```
SafeVault/
├── Controllers/
│   ├── UsersController.cs          # Secure API endpoints
│   ├── AuthController.cs          # Authentication endpoints
│   └── AdminController.cs         # Admin-only endpoints
├── Data/
│   └── SafeVaultContext.cs        # Database context with security
├── Models/
│   ├── User.cs                     # User model with authentication
│   └── AuthModels.cs              # Authentication DTOs
├── Services/
│   ├── InputValidationService.cs  # Input validation and sanitization
│   ├── SecureUserService.cs      # Secure database operations
│   └── AuthService.cs            # Authentication and authorization
├── Tests/
│   ├── SecurityTests.cs           # Security vulnerability tests
│   ├── AuthTests.cs              # Authentication and authorization tests
│   └── AdvancedSecurityTests.cs  # Advanced security testing suite
├── wwwroot/
│   ├── webform.html               # Input validation test form
│   └── login.html                 # Authentication test interface
├── Program.cs                     # Application configuration
├── SECURITY_IMPLEMENTATION.md     # Security implementation guide
└── AUTHENTICATION_IMPLEMENTATION.md # Authentication system guide
```

## 🔧 API Endpoints

### Authentication API
- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - User login
- `POST /api/auth/change-password` - Change password (authenticated)
- `GET /api/auth/profile` - Get user profile (authenticated)

### Users API
- `GET /api/users` - Get all users (paginated)
- `GET /api/users/{id}` - Get user by ID
- `GET /api/users/username/{username}` - Get user by username
- `POST /api/users` - Create new user
- `PUT /api/users/{id}` - Update user
- `DELETE /api/users/{id}` - Delete user
- `GET /api/users/search?term={term}` - Search users

### Admin API (Admin role required)
- `GET /api/admin/dashboard` - System statistics
- `GET /api/admin/users` - List all users
- `GET /api/admin/users/{id}` - Get user details
- `PUT /api/admin/users/{id}/activate` - Activate user
- `PUT /api/admin/users/{id}/deactivate` - Deactivate user
- `PUT /api/admin/users/{id}/unlock` - Unlock user account
- `PUT /api/admin/users/{id}/role` - Update user role
- `DELETE /api/admin/users/{id}` - Delete user
- `GET /api/admin/audit-log` - System audit log

### Example API Usage

**Register User**
```bash
curl -X POST "http://localhost:5062/api/auth/register" \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "email": "test@example.com", "password": "SecurePass123!", "confirmPassword": "SecurePass123!"}'
```

**Login User**
```bash
curl -X POST "http://localhost:5062/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username": "testuser", "password": "SecurePass123!"}'
```

**Access Admin Dashboard (with JWT token)**
```bash
curl -X GET "http://localhost:5062/api/admin/dashboard" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

## 🛡️ Security Implementation

### Input Validation
- Email format validation
- Username format validation (alphanumeric, underscores, hyphens only)
- Length restrictions
- Character set restrictions

### SQL Injection Prevention
- Parameterized queries through Entity Framework Core
- Input sanitization
- Dangerous character removal
- SQL keyword filtering

### XSS Prevention
- HTML encoding of user inputs
- Script tag removal
- Event handler removal
- Dangerous HTML tag filtering

### Security Headers
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Content-Security-Policy: default-src 'self'...`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `Permissions-Policy: geolocation=(), microphone=(), camera=()`
- `Referrer-Policy: strict-origin-when-cross-origin`

## 🧪 Test Coverage

The application includes comprehensive security tests:

- ✅ SQL Injection Prevention Tests
- ✅ XSS Attack Prevention Tests
- ✅ Input Validation Tests
- ✅ Parameterized Query Tests
- ✅ Security Header Tests
- ✅ Error Handling Tests

## 📚 Documentation

- [Security Implementation Guide](SECURITY_IMPLEMENTATION.md) - Detailed security documentation
- [Authentication Implementation Guide](AUTHENTICATION_IMPLEMENTATION.md) - Authentication and authorization system
- [Security Audit Report](SECURITY_AUDIT_REPORT.md) - Comprehensive security vulnerability assessment
- [Final Security Summary](FINAL_SECURITY_SUMMARY.md) - Complete security implementation overview

## 🔮 Future Enhancements

- Multi-Factor Authentication (MFA)
- OAuth Integration (Google, Microsoft, GitHub)
- Advanced Session Management
- Rate Limiting
- Enhanced Audit Logging
- Data Encryption at Rest
- Content Security Policy (CSP) Headers
- Advanced Security Monitoring

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Implement security improvements
4. Add comprehensive tests
5. Submit a pull request

## 📄 License

This project is part of a Microsoft Full Stack development learning path focusing on secure coding practices.

## 🆘 Support

For questions about security implementation or testing, refer to the [Security Implementation Guide](SECURITY_IMPLEMENTATION.md) or create an issue in the repository.
