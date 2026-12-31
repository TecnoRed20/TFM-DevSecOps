using System.Net;
using System.Net.Http.Json;
using FluentAssertions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace TfmApi.Tests;

public sealed class ApiSmokeTests : IClassFixture<TestAppFactory>
{
    private readonly HttpClient _client;
    public ApiSmokeTests(TestAppFactory f) => _client = f.CreateClient();

    [Fact]
    public async Task Healthz_Returns_Ok()
    {
        var r = await _client.GetAsync("/healthz");
        r.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task GetTickets_Without_Auth_Returns_401()
    {
        var r = await _client.GetAsync("/api/v1/tickets");
        r.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Login_Default_Admin_Then_List_Tickets()
    {
        var login = await _client.PostAsJsonAsync("/api/v1/auth/login",
            new { Email = "admin@tfm.local", Password = "ChangeMe_Admin!1" });
        login.StatusCode.Should().Be(HttpStatusCode.OK);
        var body = await login.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        body!["token"].Should().NotBeNullOrEmpty();
        var token = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(body["token"]);
        token.Claims.Should().Contain(claim => claim.Type == "role" && claim.Value == "admin");

        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", body["token"]);

        var list = await _client.GetAsync("/api/v1/tickets");
        list.StatusCode.Should().Be(HttpStatusCode.OK);
        var adminAction = await _client.DeleteAsync("/api/v1/tickets/0");
        adminAction.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task RejectInvalidTicketPayload()
    {
        var login = await _client.PostAsJsonAsync("/api/v1/auth/login",
            new { Email = "admin@tfm.local", Password = "ChangeMe_Admin!1" });
        login.EnsureSuccessStatusCode();
        var credentials = await login.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", credentials!["token"]);
        var response = await _client.PostAsJsonAsync("/api/v1/tickets",
            new { Title = "", Severity = "invalid" });
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task RejectInvalidLoginPayload()
    {
        var response = await _client.PostAsJsonAsync("/api/v1/auth/login", new { Email = "invalid", Password = "" });
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task RejectInvalidTicketUpdate()
    {
        var login = await _client.PostAsJsonAsync("/api/v1/auth/login",
            new { Email = "admin@tfm.local", Password = "ChangeMe_Admin!1" });
        login.EnsureSuccessStatusCode();
        var credentials = await login.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        _client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", credentials!["token"]);
        var response = await _client.PutAsJsonAsync("/api/v1/tickets/1", new { Status = "invalid" });
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}

public sealed class TestAppFactory : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, c) =>
        {
            c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Jwt:Secret"] = "synthetic-test-secret-not-for-deployment-32+bytes",
                ["ConnectionStrings:Default"] = "", // In-memory
                ["DEMO_ADMIN_PASSWORD"] = "ChangeMe_Admin!1",
                ["DEMO_USER_PASSWORD"] = "ChangeMe_User!1"
            });
        });
    }
}
