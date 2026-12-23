using ADGateKeeper.Server;

var (app, bootstrap) = await ServerBootstrap.CreateAsync(args);

var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("ADGateKeeper.Server");
logger.LogInformation("ADGateKeeper Central Server v{Version} starting...", ADGateKeeper.Shared.ProductVersion.Current);
if (!string.IsNullOrWhiteSpace(bootstrap.GeneratedInitialApiKey))
{
    logger.LogInformation("=================================================================");
    logger.LogInformation("INITIAL AGENT API KEY: {Key}", bootstrap.GeneratedInitialApiKey);
    if (bootstrap.CreatedDefaultAdmin)
    {
        logger.LogInformation("INITIAL ADMIN LOGIN  : {User} (default password if unset: Admin@12345!)", bootstrap.DefaultAdminUsername);
    }
    logger.LogInformation("=================================================================");
}

await app.RunAsync();
