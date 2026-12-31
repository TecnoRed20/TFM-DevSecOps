using Microsoft.EntityFrameworkCore;
using TfmApi.Domain;

namespace TfmApi.Infrastructure;

public static class DbSeeder
{
    public static async Task EnsureSeededAsync(AppDbContext db, PasswordHasher hasher, string adminPassword, string userPassword)
    {
        // Crea esquema (idempotente) si está disponible
        await db.Database.EnsureCreatedAsync();

        if (!await db.Users.AnyAsync())
        {
            db.Users.Add(new User
            {
                Email = "admin@tfm.local",
                PasswordHash = hasher.Hash(adminPassword),
                Role = "admin"
            });
            db.Users.Add(new User
            {
                Email = "alice@tfm.local",
                PasswordHash = hasher.Hash(userPassword),
                Role = "user"
            });
        }

        if (!await db.Tickets.AnyAsync())
        {
            db.Tickets.AddRange(
                new Ticket { Title = "Welcome ticket", Severity = "low",  Status = "open" },
                new Ticket { Title = "Replace deps",   Severity = "high", Status = "open" });
        }

        await db.SaveChangesAsync();
    }
}
