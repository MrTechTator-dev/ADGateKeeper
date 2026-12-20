using System.Collections.Concurrent;
using System.Threading.Channels;
using ADGateKeeper.Shared.Contracts;
using ADGateKeeper.Shared.Security;

namespace ADGateKeeper.Server.Services;

public sealed class RealtimeEventBus
{
    private readonly ConcurrentDictionary<Guid, Channel<RealtimeEventDto>> _dashboardSubscribers = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Guid, Channel<AgentCommandDto>>> _agentSubscribers = new(StringComparer.OrdinalIgnoreCase);

    public (Guid SubscriptionId, ChannelReader<RealtimeEventDto> Reader) SubscribeDashboard()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<RealtimeEventDto>(new BoundedChannelOptions(100)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        _dashboardSubscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void UnsubscribeDashboard(Guid subscriptionId)
    {
        if (_dashboardSubscribers.TryRemove(subscriptionId, out var ch))
            ch.Writer.TryComplete();
    }

    public void PublishDashboardEvent(string eventName, object? data = null)
    {
        var evt = new RealtimeEventDto
        {
            EventName = eventName,
            TimestampUtc = DateTime.UtcNow,
            Data = data
        };

        foreach (var (_, ch) in _dashboardSubscribers)
        {
            ch.Writer.TryWrite(evt);
        }
    }

    public (Guid SubscriptionId, ChannelReader<AgentCommandDto> Reader) SubscribeAgent(string machineName)
    {
        var norm = IdentityNormalizer.NormalizeMachine(machineName);
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<AgentCommandDto>(new BoundedChannelOptions(50)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

        var bag = _agentSubscribers.GetOrAdd(norm, _ => new ConcurrentDictionary<Guid, Channel<AgentCommandDto>>());
        bag[id] = channel;
        return (id, channel.Reader);
    }

    public void UnsubscribeAgent(string machineName, Guid subscriptionId)
    {
        var norm = IdentityNormalizer.NormalizeMachine(machineName);
        if (_agentSubscribers.TryGetValue(norm, out var bag) && bag.TryRemove(subscriptionId, out var ch))
        {
            ch.Writer.TryComplete();
            if (bag.IsEmpty)
                _agentSubscribers.TryRemove(norm, out _);
        }
    }

    public bool IsAgentStreamConnected(string machineName)
    {
        var norm = IdentityNormalizer.NormalizeMachine(machineName);
        return _agentSubscribers.TryGetValue(norm, out var bag) && !bag.IsEmpty;
    }

    public void PushCommandToAgent(string machineName, AgentCommandDto command)
    {
        var norm = IdentityNormalizer.NormalizeMachine(machineName);
        if (_agentSubscribers.TryGetValue(norm, out var bag))
        {
            foreach (var (_, ch) in bag)
            {
                ch.Writer.TryWrite(command);
            }
        }
    }
}
