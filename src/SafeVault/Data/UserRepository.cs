using System.Data.Common;
using System.Globalization;
using SafeVault.Models;

namespace SafeVault.Data;

public interface IUserRepository
{
    Task EnsureCreatedAsync();
    Task<User?> GetByUsernameAsync(string username);
    Task<bool> ExistsAsync(string username, string email);
    Task<int> CreateAsync(string username, string email, string passwordHash, string role);
    Task<IReadOnlyList<UserSummary>> SearchAsync(string term);
    Task<IReadOnlyList<UserSummary>> GetAllAsync();
}

public class UserRepository : IUserRepository
{
    private readonly Func<DbConnection> _connectionFactory;

    public UserRepository(Func<DbConnection> connectionFactory) => _connectionFactory = connectionFactory;

    public async Task EnsureCreatedAsync()
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "database.sql"));
        await command.ExecuteNonQueryAsync();
    }

    public async Task<User?> GetByUsernameAsync(string username)
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT UserID, Username, Email, PasswordHash, Role, CreatedAt FROM Users WHERE Username = @username";
        AddParameter(command, "@username", username);

        await using var reader = await command.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
        {
            return null;
        }

        return new User(
            reader.GetInt32(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetString(4),
            DateTime.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    public async Task<bool> ExistsAsync(string username, string email)
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Users WHERE Username = @username OR Email = @email";
        AddParameter(command, "@username", username);
        AddParameter(command, "@email", email);
        return Convert.ToInt64(await command.ExecuteScalarAsync()) > 0;
    }

    public async Task<int> CreateAsync(string username, string email, string passwordHash, string role)
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Users (Username, Email, PasswordHash, Role, CreatedAt)
            VALUES (@username, @email, @passwordHash, @role, @createdAt);
            SELECT last_insert_rowid();
            """;
        AddParameter(command, "@username", username);
        AddParameter(command, "@email", email);
        AddParameter(command, "@passwordHash", passwordHash);
        AddParameter(command, "@role", role);
        AddParameter(command, "@createdAt", DateTime.UtcNow.ToString("O"));
        return Convert.ToInt32(await command.ExecuteScalarAsync());
    }

    public async Task<IReadOnlyList<UserSummary>> SearchAsync(string term)
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT UserID, Username, Email, Role FROM Users
            WHERE Username LIKE @pattern ESCAPE '\'
            ORDER BY Username
            LIMIT 50
            """;
        AddParameter(command, "@pattern", $"%{EscapeLike(term)}%");
        return await ReadSummariesAsync(command);
    }

    public async Task<IReadOnlyList<UserSummary>> GetAllAsync()
    {
        await using var connection = await OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT UserID, Username, Email, Role FROM Users ORDER BY UserID";
        return await ReadSummariesAsync(command);
    }

    private async Task<DbConnection> OpenAsync()
    {
        var connection = _connectionFactory();
        await connection.OpenAsync();
        return connection;
    }

    private static void AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }

    private static string EscapeLike(string value) =>
        value.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_");

    private static async Task<IReadOnlyList<UserSummary>> ReadSummariesAsync(DbCommand command)
    {
        var results = new List<UserSummary>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            results.Add(new UserSummary(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        }

        return results;
    }
}
