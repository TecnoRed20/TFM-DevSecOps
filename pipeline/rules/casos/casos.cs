// Casos de las reglas propias para C#. `espera:` marca la línea siguiente.
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;

public static class Casos
{
    public static void Ejecutar(AppDbContext db, string term)
    {
        // espera: tfm-efcore-sqli-fromsqlraw
        var a = db.Tickets.FromSqlRaw($"SELECT * FROM Tickets WHERE Title = '{term}'");
        // espera: tfm-efcore-sqli-fromsqlraw
        var b = db.Tickets.FromSqlRaw("SELECT * FROM Tickets WHERE Title = '" + term + "'");
        // espera: tfm-efcore-sqli-fromsqlraw
        db.Database.ExecuteSqlRaw($"DELETE FROM Tickets WHERE Title = '{term}'");

        var c = db.Tickets.FromSqlRaw("SELECT * FROM Tickets WHERE Title = {0}", term);
        var d = db.Tickets.FromSqlInterpolated($"SELECT * FROM Tickets WHERE Title = {term}");
        var e = db.Tickets.FromSqlRaw("SELECT * FROM Tickets");

        // espera: tfm-csharp-weak-hash
        using var f = MD5.Create();
        using var g = SHA256.Create();

        // espera: tfm-hardcoded-jwt-secret
        var jwtSecret = "valor-sintetico-solo-para-esta-prueba";
        var jwtKey = Environment.GetEnvironmentVariable("JWT_SECRET");
    }
}
