using DotnetCoreAuthentication.Services;
using DotnetCoreAuthentication.Models;
using DotnetCoreAuthentication.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace DotnetCoreAuthentication.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly SignInManager _signInManager;
        private readonly IUserService _userService;

        public AuthController(SignInManager signInManager, IUserService userService)
        {
            _signInManager = signInManager;
            _userService = userService;
        }

        // For browsers navigating directly via GET – redirect to Razor login page
        [HttpGet("login")]
        public IActionResult LoginPage()
        {
            return Redirect("/Account/Login");
        }

        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] LoginRequest request)
        {
            var isValid = await _userService.ValidateCredentialsAsync(request.Username, request.Password);
            if (!isValid) return Unauthorized("Invalid credentials");

            var user = await _userService.FindByUsernameAsync(request.Username);
            var (jwt, expiry) = await _signInManager.SignInAsync(user!.Username, user.Role, request.RememberMe);
            return Ok(new { message = "Login successful", token = jwt, expires = expiry });
        }

        [Authorize]
        [HttpGet("me")]
        public IActionResult Me()
        {
            var username = _signInManager.GetCurrentUsername();
            var role = _signInManager.GetUserRole();
            return Ok(new { username, role });
        }

        [HttpPost("logout")]
        public async Task<IActionResult> Logout()
        {
            await _signInManager.SignOutAsync();
            return Ok("Logged out successfully");
        }

        // Request a password reset token (demo: returns token in response)
        [HttpPost("forgot")]
        public async Task<IActionResult> Forgot([FromBody] string username)
        {
            var generated = await _userService.GenerateResetTokenAsync(username);
            if (generated == null) return Ok();
            return Ok(new { message = "Reset token generated", token = generated.Value.Token, expires = generated.Value.ExpiryUtc });
        }

        // Reset password with token
        public class ResetPasswordRequest
        {
            public string Username { get; set; } = string.Empty;
            public string Token { get; set; } = string.Empty;
            public string NewPassword { get; set; } = string.Empty;
        }

        [HttpPost("reset")]
        public async Task<IActionResult> Reset([FromBody] ResetPasswordRequest request)
        {
            var ok = await _userService.ResetPasswordAsync(request.Username, request.Token, request.NewPassword);
            if (!ok) return BadRequest("Invalid or expired token");
            return Ok("Password reset successful");
        }
    }
}
