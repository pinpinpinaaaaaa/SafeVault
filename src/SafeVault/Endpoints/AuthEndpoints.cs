using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Security;

namespace SafeVault.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this WebApplication app)
    {
        var auth = app.MapGroup("/api/auth");

        auth.MapPost("/register", async (RegisterRequest request, IUserRepository users) =>
        {
            var errors = InputValidator.ValidateRegistration(request.Username, request.Email, request.Password);
            if (errors.Count > 0)
            {
                return Results.ValidationProblem(errors);
            }

            if (await users.ExistsAsync(request.Username!, request.Email!))
            {
                return Results.Conflict(new { error = "Username or email is already registered." });
            }

            var id = await users.CreateAsync(request.Username!, request.Email!, PasswordHasher.Hash(request.Password!), Roles.User);
            return Results.Created($"/api/users/{id}", new UserSummary(id, request.Username!, request.Email!, Roles.User));
        });

        auth.MapPost("/login", async (LoginRequest request, IUserRepository users, HttpContext context) =>
        {
            if (!InputValidator.IsValidUsername(request.Username) || string.IsNullOrEmpty(request.Password))
            {
                return Results.Unauthorized();
            }

            var user = await users.GetByUsernameAsync(request.Username!);
            if (user is null || !PasswordHasher.Verify(request.Password, user.PasswordHash))
            {
                return Results.Unauthorized();
            }

            var identity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.Role, user.Role)
            ], CookieAuthenticationDefaults.AuthenticationScheme);

            await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
            return Results.Ok(new { message = "Logged in.", username = user.Username, role = user.Role });
        }).RequireRateLimiting("login");

        auth.MapPost("/logout", async (HttpContext context) =>
        {
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.NoContent();
        });
    }
}
