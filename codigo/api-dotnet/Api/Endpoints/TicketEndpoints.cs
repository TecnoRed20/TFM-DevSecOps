using FluentValidation;
using Microsoft.EntityFrameworkCore;
using TfmApi.Domain;
using TfmApi.Infrastructure;

namespace TfmApi.Endpoints;

public static class TicketEndpoints
{
    public sealed record CreateTicketDto(string Title, string? Description, string Severity);
    public sealed record UpdateTicketDto(string? Title, string? Description, string? Severity, string? Status);

    public sealed class CreateTicketValidator : AbstractValidator<CreateTicketDto>
    {
        private static readonly string[] AllowedSeverities = ["low", "medium", "high", "critical"];
        public CreateTicketValidator()
        {
            RuleFor(x => x.Title).NotEmpty().MaximumLength(200);
            RuleFor(x => x.Description).MaximumLength(4000);
            RuleFor(x => x.Severity).Must(s => AllowedSeverities.Contains(s))
                .WithMessage($"severity must be one of: {string.Join(',', AllowedSeverities)}");
        }
    }

    public sealed class UpdateTicketValidator : AbstractValidator<UpdateTicketDto>
    {
        public UpdateTicketValidator()
        {
            RuleFor(ticket => ticket.Title).NotEmpty().MaximumLength(200).When(ticket => ticket.Title is not null);
            RuleFor(ticket => ticket.Description).MaximumLength(4000);
            RuleFor(ticket => ticket.Severity).Must(severity => severity is null or "low" or "medium" or "high" or "critical");
            RuleFor(ticket => ticket.Status).Must(status => status is null or "open" or "in_progress" or "closed");
        }
    }

    public static IEndpointRouteBuilder MapTicketEndpoints(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/v1/tickets").RequireAuthorization();

        g.MapGet("/", async (AppDbContext db, string? status, string? severity, int page = 1, int size = 20) =>
        {
            page = Math.Clamp(page, 1, 1000);
            size = Math.Clamp(size, 1, 100);

            var q = db.Tickets.AsNoTracking().AsQueryable();
            if (!string.IsNullOrEmpty(status))   q = q.Where(t => t.Status   == status);
            if (!string.IsNullOrEmpty(severity)) q = q.Where(t => t.Severity == severity);

            var data = await q.OrderByDescending(t => t.CreatedAt)
                              .Skip((page - 1) * size).Take(size).ToListAsync();
            var total = await q.CountAsync();
            return Results.Ok(new { items = data, total, page, size });
        });

        g.MapGet("/{id:int}", async (int id, AppDbContext db) =>
            await db.Tickets.FindAsync(id) is { } t ? Results.Ok(t) : Results.NotFound());

        g.MapPost("/", async (CreateTicketDto dto, AppDbContext db, IValidator<CreateTicketDto> validator) =>
        {
            var validation = await validator.ValidateAsync(dto);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToDictionary());
            var t = new Ticket
            {
                Title = dto.Title,
                Description = dto.Description,
                Severity = dto.Severity,
                Status = "open",
                CreatedAt = DateTime.UtcNow,
            };
            db.Tickets.Add(t);
            await db.SaveChangesAsync();
            return Results.Created($"/api/v1/tickets/{t.Id}", t);
        });

        g.MapPut("/{id:int}", async (int id, UpdateTicketDto dto, AppDbContext db, IValidator<UpdateTicketDto> validator) =>
        {
            var validation = await validator.ValidateAsync(dto);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToDictionary());
            var t = await db.Tickets.FindAsync(id);
            if (t is null) return Results.NotFound();
            if (dto.Title is not null)       t.Title       = dto.Title;
            if (dto.Description is not null) t.Description = dto.Description;
            if (dto.Severity is not null)    t.Severity    = dto.Severity;
            if (dto.Status is not null)      t.Status      = dto.Status;
            await db.SaveChangesAsync();
            return Results.Ok(t);
        });

        g.MapDelete("/{id:int}", async (int id, AppDbContext db) =>
        {
            var t = await db.Tickets.FindAsync(id);
            if (t is null) return Results.NotFound();
            db.Tickets.Remove(t);
            await db.SaveChangesAsync();
            return Results.NoContent();
        }).RequireAuthorization("admin");

        return app;
    }
}
