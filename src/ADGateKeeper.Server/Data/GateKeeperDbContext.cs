using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace ADGateKeeper.Server.Data;

public sealed class GateKeeperDbContext : DbContext
{
    public GateKeeperDbContext(DbContextOptions<GateKeeperDbContext> options) : base(options) { }

    public DbSet<UserSession> Sessions => Set<UserSession>();
    public DbSet<PolicyRule> PolicyRules => Set<PolicyRule>();
    public DbSet<AgentNode> Agents => Set<AgentNode>();
    public DbSet<AgentCommand> Commands => Set<AgentCommand>();
    public DbSet<AuditLogEntry> AuditLogs => Set<AuditLogEntry>();
    public DbSet<AdminUser> AdminUsers => Set<AdminUser>();
    public DbSet<ApiKeyRecord> ApiKeys => Set<ApiKeyRecord>();
    public DbSet<ServerSettingsEntity> Settings => Set<ServerSettingsEntity>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        // SQLite stores DateTime without timezone info and reads it back as DateTimeKind.Unspecified.
        // Force Utc kind so System.Text.Json always emits ISO-8601 trailing 'Z' across all timezones.
        configurationBuilder.Properties<DateTime>().HaveConversion<UtcDateTimeConverter>();
        configurationBuilder.Properties<DateTime?>().HaveConversion<NullableUtcDateTimeConverter>();
    }

    private sealed class UtcDateTimeConverter : ValueConverter<DateTime, DateTime>
    {
        public UtcDateTimeConverter() : base(
            v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(),
            v => DateTime.SpecifyKind(v, DateTimeKind.Utc))
        { }
    }

    private sealed class NullableUtcDateTimeConverter : ValueConverter<DateTime?, DateTime?>
    {
        public NullableUtcDateTimeConverter() : base(
            v => v.HasValue ? (v.Value.Kind == DateTimeKind.Utc ? v.Value : v.Value.ToUniversalTime()) : null,
            v => v.HasValue ? DateTime.SpecifyKind(v.Value, DateTimeKind.Utc) : null)
        { }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<UserSession>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.NormalizedUsername, x.Status });
            e.HasIndex(x => new { x.MachineName, x.WindowsSessionId, x.Status });
            e.HasIndex(x => x.LastHeartbeatAtUtc);
            e.Property(x => x.Username).HasMaxLength(256);
            e.Property(x => x.NormalizedUsername).HasMaxLength(256);
            e.Property(x => x.MachineName).HasMaxLength(128);
            e.Property(x => x.IpAddress).HasMaxLength(64);
        });

        modelBuilder.Entity<PolicyRule>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.Scope, x.IsEnabled, x.Priority });
            e.Property(x => x.Name).HasMaxLength(160);
            e.Property(x => x.Target).HasMaxLength(256);
        });

        modelBuilder.Entity<AgentNode>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.MachineName).IsUnique();
            e.Property(x => x.MachineName).HasMaxLength(128);
        });

        modelBuilder.Entity<AgentCommand>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.MachineName, x.Status });
            e.Property(x => x.MachineName).HasMaxLength(128);
        });

        modelBuilder.Entity<AuditLogEntry>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).ValueGeneratedOnAdd();
            e.HasIndex(x => x.TimestampUtc);
            e.HasIndex(x => x.EventType);
            e.HasIndex(x => x.Username);
        });

        modelBuilder.Entity<AdminUser>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.Username).IsUnique();
            e.Property(x => x.Username).HasMaxLength(128);
        });

        modelBuilder.Entity<ApiKeyRecord>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.KeyHash).IsUnique();
            e.Property(x => x.KeyHash).HasMaxLength(128);
        });

        modelBuilder.Entity<ServerSettingsEntity>(e =>
        {
            e.HasKey(x => x.Id);
        });
    }
}
