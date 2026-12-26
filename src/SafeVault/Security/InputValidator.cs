using System.Net.Mail;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace SafeVault.Security;

public static partial class InputValidator
{
    [GeneratedRegex("^[A-Za-z0-9_]{3,30}$")]
    private static partial Regex UsernamePattern();

    public static bool IsValidUsername(string? username) =>
        username is not null && UsernamePattern().IsMatch(username);

    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 254 || email.Any(char.IsWhiteSpace) || ContainsMarkup(email))
        {
            return false;
        }

        try
        {
            var address = new MailAddress(email);
            return address.Address == email && address.Host.Contains('.');
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool IsStrongPassword(string? password) =>
        password is { Length: >= 8 and <= 128 }
        && password.Any(char.IsUpper)
        && password.Any(char.IsLower)
        && password.Any(char.IsDigit)
        && password.Any(c => !char.IsLetterOrDigit(c));

    public static bool ContainsMarkup(string? input) =>
        input is not null && input.IndexOfAny(['<', '>']) >= 0;

    public static string EncodeForHtml(string? input) => HtmlEncoder.Default.Encode(input ?? string.Empty);

    public static Dictionary<string, string[]> ValidateRegistration(string? username, string? email, string? password)
    {
        var errors = new Dictionary<string, string[]>();

        if (!IsValidUsername(username))
        {
            errors["username"] = ["Username must be 3 to 30 characters and contain only letters, numbers or underscores."];
        }

        if (!IsValidEmail(email))
        {
            errors["email"] = ["Email must be a valid email address."];
        }

        if (!IsStrongPassword(password))
        {
            errors["password"] = ["Password must be 8 to 128 characters and include upper and lower case letters, a number and a symbol."];
        }

        return errors;
    }
}
