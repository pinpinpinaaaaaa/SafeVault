using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    [TestCase("' OR '1'='1")]
    [TestCase("admin'--")]
    [TestCase("x'; DROP TABLE Users;--")]
    [TestCase("1 UNION SELECT * FROM Users")]
    public void TestForSQLInjection_UsernameIsRejected(string maliciousInput)
    {
        Assert.IsFalse(InputValidator.IsValidUsername(maliciousInput));
    }

    [TestCase("<script>alert('xss')</script>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    [TestCase("john<b>doe")]
    public void TestForXSS_UsernameIsRejected(string maliciousInput)
    {
        Assert.IsFalse(InputValidator.IsValidUsername(maliciousInput));
    }

    [Test]
    public void TestForXSS_EmailWithMarkupIsRejected()
    {
        Assert.IsFalse(InputValidator.IsValidEmail("<script>alert(1)</script>@mail.com"));
    }

    [Test]
    public void TestForXSS_OutputIsHtmlEncoded()
    {
        var encoded = InputValidator.EncodeForHtml("<script>alert('xss')</script>");

        Assert.IsFalse(encoded.Contains("<script>"));
        Assert.IsTrue(encoded.Contains("&lt;script&gt;"));
    }

    [TestCase("devina_basam")]
    [TestCase("user123")]
    public void ValidUsername_IsAccepted(string username)
    {
        Assert.IsTrue(InputValidator.IsValidUsername(username));
    }

    [TestCase("devina@mail.com", true)]
    [TestCase("not-an-email", false)]
    [TestCase("devina@localhost", false)]
    [TestCase("devina @mail.com", false)]
    public void Email_IsValidatedCorrectly(string email, bool expected)
    {
        Assert.AreEqual(expected, InputValidator.IsValidEmail(email));
    }

    [TestCase("Str0ng!Pass", true)]
    [TestCase("password", false)]
    [TestCase("Short1!", false)]
    [TestCase("NoSymbol123", false)]
    public void Password_StrengthIsEnforced(string password, bool expected)
    {
        Assert.AreEqual(expected, InputValidator.IsStrongPassword(password));
    }

    [Test]
    public void Registration_ReturnsErrorsForEveryInvalidField()
    {
        var errors = InputValidator.ValidateRegistration("<script>", "bad-email", "weak");

        Assert.AreEqual(3, errors.Count);
        Assert.IsTrue(errors.ContainsKey("username"));
        Assert.IsTrue(errors.ContainsKey("email"));
        Assert.IsTrue(errors.ContainsKey("password"));
    }
}
