using DotnetCoreAuthentication.Models;
using Microsoft.AspNetCore.Identity;
using System.Collections.Concurrent;

namespace DotnetCoreAuthentication.Services
{
    public interface IUserService
    {
        Task<AppUser> RegisterAsync(string username, string email, string password);
        Task<bool> ValidateCredentialsAsync(string username, string password);
        Task<AppUser?> FindByUsernameAsync(string username);
        Task<bool> ChangePasswordAsync(string username, string currentPassword, string newPassword);
        Task<(string Token, DateTime ExpiryUtc)?> GenerateResetTokenAsync(string username);
        Task<bool> ResetPasswordAsync(string username, string token, string newPassword);
    }

    public class UserService : IUserService
    {
        private readonly IPasswordHasher<AppUser> _passwordHasher;
        private readonly ConcurrentDictionary<string, AppUser> _users = new(StringComparer.OrdinalIgnoreCase);

        public UserService(IPasswordHasher<AppUser> passwordHasher)
        {
            _passwordHasher = passwordHasher;
            // Seed admin and manager
            var admin = new AppUser
            {
                Id = Guid.NewGuid().ToString(),
                Username = "admin",
                Email = "admin@example.com",
                Role = "Admin",
            };
            admin.PasswordHash = _passwordHasher.HashPassword(admin, "1234");
            _users[admin.Username] = admin;

            var manager = new AppUser
            {
                Id = Guid.NewGuid().ToString(),
                Username = "manager",
                Email = "manager@example.com",
                Role = "Manager",
            };
            manager.PasswordHash = _passwordHasher.HashPassword(manager, "1234");
            _users[manager.Username] = manager;
        }

        public async Task<AppUser> RegisterAsync(string username, string email, string password)
        {
            if (_users.ContainsKey(username))
                throw new InvalidOperationException("User already exists");

            var user = new AppUser
            {
                Id = Guid.NewGuid().ToString(),
                Username = username,
                Email = email,
                PasswordHash = _passwordHasher.HashPassword(new AppUser(), password),
                CreatedAt = DateTime.UtcNow,
                IsActive = true,
                Role = "User"
            };
            _users[user.Username] = user;
            return user;
        }

        public async Task<bool> ValidateCredentialsAsync(string username, string password)
        {
            _users.TryGetValue(username, out var user);
            if (user == null || !user.IsActive)
                return false;
            var result = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
            return result != PasswordVerificationResult.Failed;
        }

        public Task<AppUser?> FindByUsernameAsync(string username)
        {
            _users.TryGetValue(username, out var user);
            return Task.FromResult(user);
        }

        public async Task<bool> ChangePasswordAsync(string username, string currentPassword, string newPassword)
        {
            _users.TryGetValue(username, out var user);
            if (user == null) return false;

            if (_passwordHasher.VerifyHashedPassword(user, user.PasswordHash, currentPassword) == PasswordVerificationResult.Failed)
                return false;

            user.PasswordHash = _passwordHasher.HashPassword(user, newPassword);
            user.UpdatedAt = DateTime.UtcNow;
            _users[user.Username] = user;
            return true;
        }

        public async Task<(string Token, DateTime ExpiryUtc)?> GenerateResetTokenAsync(string username)
        {
            _users.TryGetValue(username, out var user);
            if (user == null) return null;
            var token = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
            var expiry = DateTime.UtcNow.AddMinutes(15);
            user.ResetToken = token;
            user.ResetTokenExpiryUtc = expiry;
            _users[user.Username] = user;
            return (token, expiry);
        }

        public async Task<bool> ResetPasswordAsync(string username, string token, string newPassword)
        {
            _users.TryGetValue(username, out var user);
            if (user == null || string.IsNullOrEmpty(user.ResetToken) || user.ResetTokenExpiryUtc < DateTime.UtcNow)
                return false;
            if (!string.Equals(user.ResetToken, token, StringComparison.Ordinal))
                return false;
            user.PasswordHash = _passwordHasher.HashPassword(user, newPassword);
            user.ResetToken = null;
            user.ResetTokenExpiryUtc = null;
            _users[user.Username] = user;
            return true;
        }
    }
}


