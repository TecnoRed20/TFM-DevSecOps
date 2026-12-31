using FluentValidation;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using TfmApi.Infrastructure;

namespace TfmApi.Endpoints;

public static class AuthEndpoints
{
    public sealed record LoginDto(string Email, string Password);
    public sealed record LoginResponse(string Token, string Role);

    public sealed class LoginValidator : AbstractValidator<LoginDto>
    {
        public LoginValidator()
        {
            RuleFor(x => x.Email).NotEmpty().EmailAddress().MaximumLength(256);
            RuleFor(x => x.Password).NotEmpty().MaximumLength(256);
        }
    }

    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/v1/auth").RequireRateLimiting("auth");

        g.MapPost("/login", async (LoginDto dto, AppDbContext db, PasswordHasher hasher, JwtTokenService jwt, IValidator<LoginDto> validator) =>
        {
            var validation = await validator.ValidateAsync(dto);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToDictionary());
            // EF Core parametriza la query; NO concatenamos cadenas.
            var user = await db.Users.FirstOrDefaultAsync(u => u.Email == dto.Email);
            if (user is null || !hasher.Verify(dto.Password, user.PasswordHash))
            {
                return Results.Problem(statusCode: 401, title: "Invalid credentials");
            }
            var token = jwt.IssueToken(user.Email, user.Role);
            return Results.Ok(new LoginResponse(token, user.Role));
        })
        .WithName("Login")
        .Produces<LoginResponse>(StatusCodes.Status200OK)
        .ProducesProblem(StatusCodes.Status401Unauthorized);

        return app;
    }
}
