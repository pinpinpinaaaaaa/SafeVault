using System.Security.Claims;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Endpoints;

public static class UserEndpoints
{
    public static void MapUserEndpoints(this WebApplication app)
    {
        app.MapGet("/api/users/me", (ClaimsPrincipal user) => Results.Ok(new
        {
            id = user.FindFirstValue(ClaimTypes.NameIdentifier),
            username = user.Identity?.Name,
            role = user.FindFirstValue(ClaimTypes.Role)
        })).RequireAuthorization();

        app.MapGet("/api/users/search", async (string? term, IUserRepository users) =>
        {
            if (string.IsNullOrWhiteSpace(term) || term.Length > 30)
            {
                return Results.BadRequest(new { error = "Search term must be 1 to 30 characters." });
            }

            return Results.Ok(await users.SearchAsync(term));
        }).RequireAuthorization();

        app.MapGet("/api/admin/users", async (IUserRepository users) => Results.Ok(await users.GetAllAsync()))
            .RequireAuthorization(AuthorizationSetup.AdminOnly);

        app.MapPost("/submit", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var username = form["username"].ToString();
            var email = form["email"].ToString();

            var valid = InputValidator.IsValidUsername(username) && InputValidator.IsValidEmail(email);
            var message = valid
                ? $"Thank you, {InputValidator.EncodeForHtml(username)}. We will contact you at {InputValidator.EncodeForHtml(email)}."
                : "Invalid input. Please enter a valid username and email address.";

            var html = $"""
                <!DOCTYPE html>
                <html lang="en">
                <head><meta charset="utf-8"><title>SafeVault</title><link rel="stylesheet" href="/styles.css"></head>
                <body><main class="card"><h1>SafeVault</h1><p>{message}</p><a href="/">Back</a></main></body>
                </html>
                """;

            return Results.Content(html, "text/html; charset=utf-8", statusCode: valid ? 200 : 400);
        });
    }
}
