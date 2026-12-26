namespace SafeVault.Models;

public static class Roles
{
    public const string User = "user";
    public const string Admin = "admin";
}

public record User(int Id, string Username, string Email, string PasswordHash, string Role, DateTime CreatedAt);

public record UserSummary(int Id, string Username, string Email, string Role);

public record RegisterRequest(string? Username, string? Email, string? Password);

public record LoginRequest(string? Username, string? Password);
