using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Models;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthorization
{
    private IAuthorizationService _authorization = null!;

    [SetUp]
    public void SetUp()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSafeVaultAuthorization();
        _authorization = services.BuildServiceProvider().GetRequiredService<IAuthorizationService>();
    }

    [Test]
    public async Task AdminOnly_AllowsAdminRole()
    {
        var result = await _authorization.AuthorizeAsync(CreateUser(Roles.Admin), AuthorizationSetup.AdminOnly);

        Assert.IsTrue(result.Succeeded);
    }

    [Test]
    public async Task AdminOnly_DeniesRegularUser()
    {
        var result = await _authorization.AuthorizeAsync(CreateUser(Roles.User), AuthorizationSetup.AdminOnly);

        Assert.IsFalse(result.Succeeded);
    }

    [Test]
    public async Task AdminOnly_DeniesAnonymousUser()
    {
        var result = await _authorization.AuthorizeAsync(new ClaimsPrincipal(new ClaimsIdentity()), AuthorizationSetup.AdminOnly);

        Assert.IsFalse(result.Succeeded);
    }

    [Test]
    public async Task AdminOnly_DeniesForgedRoleWithoutAuthentication()
    {
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, Roles.Admin)]));

        var result = await _authorization.AuthorizeAsync(unauthenticated, AuthorizationSetup.AdminOnly);

        Assert.IsFalse(result.Succeeded);
    }

    private static ClaimsPrincipal CreateUser(string role) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, "tester"), new Claim(ClaimTypes.Role, role)], "TestAuth"));
}
