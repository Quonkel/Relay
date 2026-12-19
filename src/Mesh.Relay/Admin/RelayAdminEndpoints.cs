using System.Globalization;
using System.Text.Json;
using Mesh.Relay.Messages;
using Mesh.Relay.Storage;
using Mesh.Shared;

namespace Mesh.Relay.Admin;

/// <summary>
/// Mesh Admin's HTTPS JSON endpoint under <see cref="RelayAdminApi.BasePath"/>, separate from the user
/// hub. MESH_RELAY_ADMINS=true maps it; otherwise every admin call answers 404. Requests are signed by
/// a Mesh Admin key on the admin list (<see cref="RelayAdminAuthenticator"/>); failed authentication
/// answers 401 without a reason.
/// </summary>
public static class RelayAdminEndpoints
{
    public const int MaxBodyBytes = 256 * 1024;

    /// <summary>The oldest Mesh Admin API level this Relay serves; older ones are told to update (426).</summary>
    public const int MinimumClientVersion = 1;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static IServiceCollection AddRelayAdminEndpoint(this IServiceCollection services, IRelayAdminReplayGuard? replay = null)
    {
        if (replay is null)
            services.AddSingleton<IRelayAdminReplayGuard>(provider =>
                new InMemoryRelayAdminReplayGuard(provider.GetRequiredService<TimeProvider>()));
        else
            services.AddSingleton(replay);
        services.AddSingleton<RelayAdminAuthenticator>();
        services.AddSingleton<RelayAdminOperationCache>();
        return services;
    }

    public static IEndpointRouteBuilder MapRelayAdminEndpoints(this IEndpointRouteBuilder app, bool enabled)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (!enabled) return app;
        var admin = app.MapGroup(RelayAdminApi.BasePath);

        admin.MapGet("/status", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted,
            (call, _) => Task.FromResult(Ok(call.Center.Status(call.Admin)))));

        admin.MapPost("/accounts", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, async (call, ct) =>
            Ok(await call.Center.AccountsAsync(
                call.Read<RelayAdminAccountsRequest>() ?? new RelayAdminAccountsRequest(new RelayAdminScope()), ct)
                .ConfigureAwait(false))));

        admin.MapPost("/totals", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, async (call, ct) =>
            Ok(await call.Center.TotalsAsync(call.Read<RelayAdminTotalsRequest>()?.Scope, ct).ConfigureAwait(false))));

        admin.MapPost("/media-bandwidth", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var request = call.Read<RelayAdminMediaRequest>() ?? throw new ArgumentException("No request.");
            return ChangeAsync(call, request.OperationId, () => call.Center.SetMediaBandwidthAsync(call.Admin, request, ct));
        }));

        admin.MapPost("/sync-bandwidth", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var request = call.Read<RelayAdminSyncRequest>() ?? throw new ArgumentException("No request.");
            return ChangeAsync(call, request.OperationId, () => call.Center.SetSyncBandwidthAsync(call.Admin, request, ct));
        }));

        admin.MapPost("/inbox", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var request = call.Read<RelayAdminInboxRequest>() ?? throw new ArgumentException("No request.");
            return ChangeAsync(call, request.OperationId, () => call.Center.SetInboxAsync(call.Admin, request, ct));
        }));

        admin.MapPost("/delete", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var request = call.Read<RelayAdminDeleteRequest>() ?? throw new ArgumentException("No request.");
            return ChangeAsync(call, request.OperationId, () => call.Center.DeleteAsync(call.Admin, request, ct));
        }));

        admin.MapPost("/audit", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, async (call, ct) =>
            Ok(await call.Center.AuditAsync(
                call.Read<RelayAdminAuditRequest>() ?? new RelayAdminAuditRequest(new RelayAdminScope()), ct)
                .ConfigureAwait(false))));

        admin.MapGet("/admins", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, async (call, ct) =>
            Ok(await call.Center.ListAdminsAsync(ct).ConfigureAwait(false))));

        admin.MapPost("/admins", (HttpContext context, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var request = call.Read<RelayAdminAddRequest>() ?? throw new ArgumentException("No request.");
            return ChangeAsync(call, request.OperationId, () => call.Center.AddAdminAsync(call.Admin, request, ct));
        }));

        admin.MapDelete("/admins/{fingerprint}", (HttpContext context, string fingerprint, CancellationToken aborted) => HandleAsync(context, aborted, (call, ct) =>
        {
            var operationId = context.Request.Query["operationId"].ToString();
            return ChangeAsync(call, operationId,
                () => call.Center.RemoveAdminAsync(call.Admin, operationId, fingerprint, ct));
        }));

        return app;
    }

    // Every route takes more than the HttpContext, so it is not mistaken for a RequestDelegate whose
    // IResult would be dropped.
    private static async Task<IResult> HandleAsync(
        HttpContext context, CancellationToken ct, Func<AdminCall, CancellationToken, Task<IResult>> action)
    {
        var services = context.RequestServices;
        var authenticator = services.GetRequiredService<RelayAdminAuthenticator>();
        var client = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (authenticator.IsLimited(client)) return Results.StatusCode(StatusCodes.Status429TooManyRequests);
        if (int.TryParse(context.Request.Headers[RelayAdminApi.VersionHeader].ToString(), NumberStyles.Integer,
                CultureInfo.InvariantCulture, out var level) && level < MinimumClientVersion)
            return Results.Json(new RelayAdminError("This Relay needs a newer Mesh Admin."), Json,
                statusCode: StatusCodes.Status426UpgradeRequired);

        byte[] body;
        try
        {
            body = await ReadBodyAsync(context.Request, ct).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        var admin = await authenticator.AuthenticateAsync(context.Request, body, ct).ConfigureAwait(false);
        if (admin is null)
        {
            authenticator.RecordFailure(client);
            return Results.Unauthorized();
        }

        try
        {
            return await action(new AdminCall(admin, services.GetRequiredService<RelayAdminCenter>(), body, context), ct)
                .ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            return Results.Json(new RelayAdminError(ex.Message), Json, statusCode: StatusCodes.Status400BadRequest);
        }
        catch (JsonException)
        {
            return Results.Json(new RelayAdminError("Invalid request."), Json, statusCode: StatusCodes.Status400BadRequest);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(RelayAdminEndpoints))
                .LogError(ex, "admin request {Method} {Path} failed", context.Request.Method, context.Request.Path);
            return Results.Json(new RelayAdminError("The Relay could not complete the request."), Json,
                statusCode: StatusCodes.Status500InternalServerError);
        }
    }

    /// <summary>Runs a change once per operation id; a repeat gets the first answer and changes nothing.</summary>
    private static async Task<IResult> ChangeAsync<T>(AdminCall call, string? operationId, Func<Task<T>> change)
        where T : notnull
    {
        if (!MessagesV2Protocol.IsValidId(operationId)) throw new ArgumentException("An operation id is required.");
        var cache = call.Context.RequestServices.GetRequiredService<RelayAdminOperationCache>();
        var key = RelayAdminOperationCache.Key(call.Admin.Fingerprint, operationId!, call.Context.Request.Method,
            call.Context.Request.Path.ToUriComponent(), call.Body);
        if (cache.TryGet(key, out var cached) && cached is not null) return Ok(cached);
        var result = await change().ConfigureAwait(false);
        cache.Set(key, result);
        return Ok(result);
    }

    private static IResult Ok(object value) => Results.Json(value, Json);

    private static async Task<byte[]> ReadBodyAsync(HttpRequest request, CancellationToken ct)
    {
        if (request.ContentLength > MaxBodyBytes) throw new InvalidDataException();
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxBodyBytes) throw new InvalidDataException();
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private sealed record AdminCall(StoredAdmin Admin, RelayAdminCenter Center, byte[] Body, HttpContext Context)
    {
        public T? Read<T>() where T : class
            => Body.Length == 0 ? null : JsonSerializer.Deserialize<T>(Body, Json);
    }
}
