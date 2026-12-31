// =========================================================================
// TFM DevSecOps multi-stack — API .NET 8 (Minimal API)
// =========================================================================
// Servicio principal: CRUD de Tickets + auth JWT.
// Diseñado para ser SEGURO POR DEFECTO en `main`. Las vulnerabilidades viven
// en evaluation/seeds y solo se aplican en copias desechables.
// =========================================================================
using System.Text;
using System.Threading.RateLimiting;
using FluentValidation;
using FluentValidation.AspNetCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using Serilog.Formatting.Compact;
using TfmApi.Endpoints;
using TfmApi.Infrastructure;

if (args.Contains("--healthcheck", StringComparer.Ordinal))
{
    using var healthClient = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
    try
    {
        using var healthResponse = await healthClient.GetAsync("http://127.0.0.1:5080/healthz");
        return healthResponse.IsSuccessStatusCode ? 0 : 1;
    }
    catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException)
    {
        return 1;
    }
}

// ---- Logging --------------------------------------------------------------
Log.Logger = new LoggerConfiguration()
    .WriteTo.Console(new CompactJsonFormatter())
    .Enrich.FromLogContext()
    .CreateLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);
    builder.Host.UseSerilog();

    // ---- Configuration validation -------------------------------------
    string GetJwtSecret()
    {
        var secret = builder.Configuration["Jwt:Secret"]
            ?? Environment.GetEnvironmentVariable("JWT_SECRET")
            ?? throw new InvalidOperationException("JWT secret not configured (env JWT_SECRET).");
        if (Encoding.UTF8.GetByteCount(secret) < 32)
        {
            throw new InvalidOperationException("JWT secret must contain at least 32 bytes.");
        }
        return secret;
    }

    var jwtIssuer   = builder.Configuration["Jwt:Issuer"]   ?? "tfm-issuer";
    var jwtAudience = builder.Configuration["Jwt:Audience"] ?? "tfm-audience";
    var webOrigin   = builder.Configuration["WebOrigin"]    ?? "http://localhost:8080";

    // ---- DI -----------------------------------------------------------
    builder.Services.AddDbContext<AppDbContext>(opt =>
    {
        var cs = builder.Configuration.GetConnectionString("Default");
        if (string.IsNullOrEmpty(cs))
        {
            if (!builder.Environment.IsDevelopment())
            {
                throw new InvalidOperationException("A persistent database connection is required outside Development.");
            }
            opt.UseInMemoryDatabase("tfm");
        }
        else
        {
            opt.UseSqlServer(cs);
        }
    });

    builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
        .AddJwtBearer(o =>
        {
            o.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer            = true,
                ValidateAudience          = true,
                ValidateLifetime          = true,
                ValidateIssuerSigningKey  = true,
                ValidIssuer               = jwtIssuer,
                ValidAudience             = jwtAudience,
                IssuerSigningKey          = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(GetJwtSecret())),
                ClockSkew                 = TimeSpan.FromSeconds(30),
            };
        });

    builder.Services.AddAuthorization(o =>
    {
        o.AddPolicy("admin", p => p.RequireRole("admin"));
    });

    builder.Services.AddSingleton<JwtTokenService>(_ =>
        new JwtTokenService(GetJwtSecret(), jwtIssuer, jwtAudience));
    builder.Services.AddSingleton<PasswordHasher>();
    builder.Services.AddValidatorsFromAssemblyContaining<Program>();
    builder.Services.AddFluentValidationAutoValidation();

    builder.Services.AddRateLimiter(o =>
    {
        o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
        o.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(
            ctx.Connection.RemoteIpAddress?.ToString() ?? "anonymous",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 5, Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0, AutoReplenishment = true,
            }));
    });

    builder.Services.AddCors(o => o.AddPolicy("default", p =>
        p.WithOrigins(webOrigin).AllowAnyHeader().WithMethods("GET", "POST", "PUT", "DELETE")));

    builder.Services.AddProblemDetails();
    builder.Services.AddHealthChecks().AddDbContextCheck<AppDbContext>();
    builder.Services.AddEndpointsApiExplorer();
    builder.Services.AddSwaggerGen();

    var app = builder.Build();
    _ = GetJwtSecret();

    if (!app.Environment.IsDevelopment())
    {
        app.UseHsts();
        app.UseHttpsRedirection();
    }
    app.UseExceptionHandler();
    app.UseStatusCodePages();
    app.UseCors("default");
    app.UseRateLimiter();
    app.UseAuthentication();
    app.UseAuthorization();

    // Security headers middleware (lightweight; doesn't replace nginx in prod)
    app.Use(async (ctx, next) =>
    {
        ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
        ctx.Response.Headers["X-Frame-Options"]        = "DENY";
        ctx.Response.Headers["Referrer-Policy"]        = "strict-origin-when-cross-origin";
        await next();
    });

    app.UseSwagger();
    app.UseSwaggerUI();

    app.MapHealthChecks("/healthz");
    app.MapHealthChecks("/readyz");
    app.MapAuthEndpoints();
    app.MapTicketEndpoints();
    app.MapUserEndpoints();

    // Los datos de demostración solo se crean si se pide y con contraseñas externas.
    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        if (app.Configuration.GetValue("SEED_DEMO_DATA", app.Environment.IsDevelopment()))
        {
            await DbSeeder.EnsureSeededAsync(db, app.Services.GetRequiredService<PasswordHasher>(),
                app.Configuration["DEMO_ADMIN_PASSWORD"] ?? throw new InvalidOperationException("DEMO_ADMIN_PASSWORD is required."),
                app.Configuration["DEMO_USER_PASSWORD"] ?? throw new InvalidOperationException("DEMO_USER_PASSWORD is required."));
        }
        else
        {
            await db.Database.EnsureCreatedAsync();
        }
    }

    Log.Information("API starting up");
    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "API terminated unexpectedly");
    return 1;
}
finally
{
    Log.CloseAndFlush();
}

return 0;

// Make Program visible for WebApplicationFactory<Program>
public partial class Program { }
