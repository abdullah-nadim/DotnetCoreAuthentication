using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace DotnetCoreAuthentication.Services
{
    public class SignInManager
    {
        private readonly IHttpContextAccessor _contextAccessor;
        private readonly string _jwtKey;

        public SignInManager(IHttpContextAccessor contextAccessor, string jwtKey)
        {
            _contextAccessor = contextAccessor;
            _jwtKey = jwtKey;
        }

        // ✅ Hybrid Sign-In (Cookie + JWT)
        public async Task<(string JwtToken, DateTime Expiry)> SignInAsync(string username, string role, bool rememberMe = false)
        {
            var claims = new List<Claim>
        {
            new Claim(ClaimTypes.Name, username),
            new Claim(ClaimTypes.Role, role)
        };

            // 🔹 COOKIE AUTH
            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            var principal = new ClaimsPrincipal(identity);

            var authProperties = new AuthenticationProperties
            {
                IsPersistent = rememberMe,
                ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1)
            };

            await _contextAccessor.HttpContext!.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                principal,
                authProperties);

            // 🔹 JWT AUTH
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtKey));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                claims: claims,
                expires: DateTime.UtcNow.AddHours(1),
                signingCredentials: creds);

            var jwtToken = new JwtSecurityTokenHandler().WriteToken(token);

            // save JWT in HTTP-only cookie
            _contextAccessor.HttpContext.Response.Cookies.Append("AccessToken", jwtToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = true,
                    Expires = DateTime.UtcNow.AddHours(1)
                });

            return (jwtToken, token.ValidTo);
        }

        // 🚪 Sign out (removes both)
        public async Task SignOutAsync()
        {
            await _contextAccessor.HttpContext!.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            _contextAccessor.HttpContext.Response.Cookies.Delete("AccessToken");
        }

        // 🔍 Check authentication
        public bool IsSignedIn()
        {
            return _contextAccessor.HttpContext?.User?.Identity?.IsAuthenticated ?? false;
        }

        public string? GetCurrentUsername() =>
            _contextAccessor.HttpContext?.User?.Identity?.Name;

        public string? GetUserRole() =>
            _contextAccessor.HttpContext?.User?.FindFirstValue(ClaimTypes.Role);
    }
}

