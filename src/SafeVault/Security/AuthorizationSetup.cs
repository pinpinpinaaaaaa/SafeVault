using SafeVault.Models;

namespace SafeVault.Security;

public static class AuthorizationSetup
{
    public const string AdminOnly = "AdminOnly";

    public static IServiceCollection AddSafeVaultAuthorization(this IServiceCollection services)
    {
        services.AddAuthorizationBuilder()
            .AddPolicy(AdminOnly, policy => policy.RequireAuthenticatedUser().RequireRole(Roles.Admin));
        return services;
    }
}
