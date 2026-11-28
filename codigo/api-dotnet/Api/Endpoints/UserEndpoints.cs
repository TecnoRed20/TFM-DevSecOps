using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TfmApi.Infrastructure;

namespace TfmApi.Endpoints;

public static class UserEndpoints
{
    public static IEndpointRouteBuilder MapUserEndpoints(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/v1/users").RequireAuthorization();

        g.MapGet("/me", (ClaimsPrincipal user) =>
        {
            var email = user.FindFirstValue(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub) ?? "anonymous";
            var role  = user.FindFirstValue(ClaimTypes.Role) ?? "user";
            return Results.Ok(new { email, role });
        });

        g.MapGet("/{id:int}", async (int id, AppDbContext db) =>
        {
            var u = await db.Users.AsNoTracking()
                       .Where(x => x.Id == id)
                       .Select(x => new { x.Id, x.Email, x.Role, x.CreatedAt })
                       .FirstOrDefaultAsync();
            return u is null ? Results.NotFound() : Results.Ok(u);
        }).RequireAuthorization("admin");

        return app;
    }
}
