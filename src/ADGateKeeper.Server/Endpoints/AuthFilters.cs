using ADGateKeeper.Server.Services;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.Server.Endpoints;

public static class EndpointAuthExtensions
{
    public const string AdminUserItemKey = "ADGateKeeper.AdminUser";

    public static RouteGroupBuilder RequireAgentApiKey(this RouteGroupBuilder group)
    {
        return group.AddEndpointFilter(async (context, next) =>
        {
            var auth = context.HttpContext.RequestServices.GetRequiredService<AuthService>();
            if (!await auth.ValidateApiKeyAsync(context.HttpContext, context.HttpContext.RequestAborted))
            {
                return Results.Json(new { error = "Invalid or missing X-Api-Key header." }, statusCode: StatusCodes.Status401Unauthorized);
            }
            return await next(context);
        });
    }

    public static RouteGroupBuilder RequireAdminJwt(this RouteGroupBuilder group)
    {
        return group.AddEndpointFilter(async (context, next) =>
        {
            var auth = context.HttpContext.RequestServices.GetRequiredService<AuthService>();
            var user = await auth.ValidateAdminTokenAsync(context.HttpContext, context.HttpContext.RequestAborted);
            if (user is null)
            {
                return Results.Json(new { error = "Unauthorized. Valid enabled admin bearer token required." }, statusCode: StatusCodes.Status401Unauthorized);
            }
            context.HttpContext.Items[AdminUserItemKey] = user;
            return await next(context);
        });
    }

    public static RouteHandlerBuilder RequirePermission(
        this RouteHandlerBuilder builder,
        Func<AdminPermissionsDto, bool> check,
        string permissionLabel)
    {
        return builder.AddEndpointFilter(async (context, next) =>
        {
            var user = context.HttpContext.GetAdminUser();
            if (!check(user.Permissions))
            {
                return Results.Json(
                    new { error = $"Forbidden. Missing required permission: {permissionLabel}." },
                    statusCode: StatusCodes.Status403Forbidden);
            }
            return await next(context);
        });
    }

    public static AuthenticatedAdminContext GetAdminUser(this HttpContext ctx) =>
        ctx.Items[AdminUserItemKey] as AuthenticatedAdminContext ?? new AuthenticatedAdminContext { Username = string.Empty, Role = "None" };
}
