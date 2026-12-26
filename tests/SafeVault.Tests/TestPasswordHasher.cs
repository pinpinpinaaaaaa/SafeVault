using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestPasswordHasher
{
    [Test]
    public void Hash_DoesNotStorePlainTextPassword()
    {
        var hash = PasswordHasher.Hash("Str0ng!Pass");

        Assert.IsFalse(hash.Contains("Str0ng!Pass"));
    }

    [Test]
    public void Hash_UsesUniqueSaltForSamePassword()
    {
        Assert.AreNotEqual(PasswordHasher.Hash("Str0ng!Pass"), PasswordHasher.Hash("Str0ng!Pass"));
    }

    [Test]
    public void Verify_AcceptsCorrectPassword()
    {
        var hash = PasswordHasher.Hash("Str0ng!Pass");

        Assert.IsTrue(PasswordHasher.Verify("Str0ng!Pass", hash));
    }

    [Test]
    public void Verify_RejectsWrongPassword()
    {
        var hash = PasswordHasher.Hash("Str0ng!Pass");

        Assert.IsFalse(PasswordHasher.Verify("Wr0ng!Pass", hash));
    }

    [Test]
    public void Verify_RejectsMalformedHash()
    {
        Assert.IsFalse(PasswordHasher.Verify("Str0ng!Pass", "not-a-valid-hash"));
    }
}
