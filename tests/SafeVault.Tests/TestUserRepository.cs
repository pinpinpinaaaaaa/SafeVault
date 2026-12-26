using Microsoft.Data.Sqlite;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestUserRepository
{
    private const string ConnectionString = "Data Source=SafeVaultTests;Mode=Memory;Cache=Shared";
    private SqliteConnection _keepAlive = null!;
    private UserRepository _repository = null!;

    [SetUp]
    public async Task SetUp()
    {
        _keepAlive = new SqliteConnection(ConnectionString);
        _keepAlive.Open();
        _repository = new UserRepository(() => new SqliteConnection(ConnectionString));
        await _repository.EnsureCreatedAsync();
        await _repository.CreateAsync("alice", "alice@mail.com", PasswordHasher.Hash("Str0ng!Pass"), Roles.User);
        await _repository.CreateAsync("bob", "bob@mail.com", PasswordHasher.Hash("Str0ng!Pass"), Roles.Admin);
    }

    [TearDown]
    public void TearDown() => _keepAlive.Dispose();

    [Test]
    public async Task TestForSQLInjection_LoginLookupReturnsNoUser()
    {
        var user = await _repository.GetByUsernameAsync("' OR '1'='1");

        Assert.IsNull(user);
    }

    [Test]
    public async Task TestForSQLInjection_SearchDoesNotReturnAllUsers()
    {
        var results = await _repository.SearchAsync("' OR 1=1 --");

        Assert.AreEqual(0, results.Count);
    }

    [Test]
    public async Task TestForSQLInjection_DropTablePayloadIsStoredAsPlainText()
    {
        await _repository.SearchAsync("x'; DROP TABLE Users; --");

        var all = await _repository.GetAllAsync();
        Assert.AreEqual(2, all.Count);
    }

    [Test]
    public async Task Search_TreatsWildcardsAsLiteralCharacters()
    {
        var results = await _repository.SearchAsync("%");

        Assert.AreEqual(0, results.Count);
    }

    [Test]
    public async Task Search_FindsMatchingUser()
    {
        var results = await _repository.SearchAsync("ali");

        Assert.AreEqual(1, results.Count);
        Assert.AreEqual("alice", results[0].Username);
    }

    [Test]
    public async Task GetByUsername_ReturnsStoredRoleAndHash()
    {
        var user = await _repository.GetByUsernameAsync("bob");

        Assert.IsNotNull(user);
        Assert.AreEqual(Roles.Admin, user!.Role);
        Assert.IsTrue(PasswordHasher.Verify("Str0ng!Pass", user.PasswordHash));
    }
}
